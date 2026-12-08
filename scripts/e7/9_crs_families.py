#!/usr/bin/env python3
# ══════════════════════════════════════════════════════════════════════════════════
#  9_crs_families.py — CRS-based attack (sub)families for leave-one-family-out (E7)
#
#  Step 1  replay : every attack record of D2-CC is sent through OWASP CRS 3.3.9 at PL4
#                   (same request form as the PL1–PL4 measurement: GET ?q=…, POST form
#                   for texts > 1,500 chars) and ALL matched rule IDs are read from the
#                   JSON audit log (correlated through the X-Sample-Id header).
#  Step 2  assign : deterministic family per record (see ASSIGNMENT below) + report.
#
#  ASSIGNMENT (per class; the class is always the source label, CRS never relabels):
#    in-class rules  = 941xxx (XSS), 942xxx (SQLi), 932xxx (cmd_exec), 930xxx (path traversal),
#                      without libinjection (941100, 942100) and the generic character-
#                      anomaly rules (942420–942432, 942460)
#    family          = in-class rule with the lowest paranoia level, then the lowest
#                      frequency in the class (= most specific signature), then lowest ID;
#                      only rules that remain primary for ≥ MIN_FAMILY records are families
#                      (iterated until stable)
#    <class>:libinjection   only the libinjection rule of the class matched
#    <class>:ostalo         in-class rules matched, but none forms a family of ≥ MIN_FAMILY
#    <class>:konflikt       only rules of OTHER attack classes matched (label vs CRS conflict)
#    <class>:crs_nevidljiv  no attack-payload rule (930–944, generic counters ignored) matched at PL4;
#                           with --data it is split into structural subtypes <class>:bez_pravila_<subtype>
#                           (path traversal: enkodovani_traversal / neobican_traversal / apsolutna_putanja / ostalo,
#                            cmd_exec: shell_operator / gola_komanda, xss: utf7 / ton_sonda_hes / enkodovano / ostalo)
#
#  USAGE
#    # CRS must already run with a JSON audit log written to a file you can read and truncate:
#    #   SecAuditEngine On / SecAuditLogFormat JSON / SecAuditLogParts ABHZ / SecAuditLog <path>
#    #   docker: -e MODSEC_AUDIT_ENGINE=On -e MODSEC_AUDIT_LOG_FORMAT=JSON -e MODSEC_AUDIT_LOG_PARTS=ABHZ
#    #           -e MODSEC_AUDIT_LOG=/var/log/modsec/audit.json -v $PWD/auditlog:/var/log/modsec
#    #           -e BLOCKING_PARANOIA=4 -e DETECTION_PARANOIA=4 -e PARANOIA=4 -e ANOMALY_INBOUND=5
#    python3 9_crs_families.py replay --data waf_dataset_D2CC.parquet --audit-log auditlog/audit.json --out crs_pl4
#    python3 9_crs_families.py assign --rules crs_pl4 --out crs_families_D2CC_PL4
#    # quick preview on a stratified sample:   replay ... --per-class 5000
# ══════════════════════════════════════════════════════════════════════════════════
import argparse, glob, hashlib, json, os, re, time
from concurrent.futures import ThreadPoolExecutor
import numpy as np, pandas as pd

ATTACK_CLASSES = ["xss", "sql_injection", "cmd_exec", "path_traversal"]
CLASS_PREFIX = {"xss": "941", "sql_injection": "942", "cmd_exec": "932", "path_traversal": "930"}
PAYLOAD_PREFIXES = ("930", "931", "932", "933", "934", "941", "942", "943", "944")
LIBINJECTION = {"941100", "942100"}
GENERIC = {"942420", "942421", "942430", "942431", "942432", "942460"}   # character-count anomaly rules
HEADERS = {"User-Agent": ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
                          "(KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36"),
           "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
           "Accept-Language": "en-US,en;q=0.9"}
ILLEGAL_XLSX = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f]")


def norm_key(s: str) -> str:
    """Same group key as the evaluation notebook (lower-case, collapsed whitespace, MD5)."""
    return hashlib.md5(" ".join(s.lower().split()).encode("utf-8", "ignore")).hexdigest()


# ─────────────────────────────────────────────────────────────────────────────────
# STEP 1: replay through CRS and read matched rules from the audit log
# ─────────────────────────────────────────────────────────────────────────────────
def read_audit(path):
    """{sample_id: (status, [rule ids])} from a JSON (one object per line) audit log."""
    out = {}
    if not os.path.exists(path):
        return out
    with open(path, encoding="utf-8", errors="replace") as fh:
        for line in fh:
            line = line.strip()
            if not line.startswith("{"):
                continue
            try:
                t = json.loads(line)["transaction"]
            except Exception:
                continue
            hdr = {k.lower(): v for k, v in (t.get("request", {}).get("headers") or {}).items()}
            sid = hdr.get("x-sample-id")
            if sid is None:
                continue
            rules = sorted({str(m.get("details", {}).get("ruleId", "")) for m in t.get("messages", []) or []} - {""})
            out[int(sid)] = (int(t.get("response", {}).get("http_code", -1) or -1), rules)
    return out


def start_container(a):
    """--auto: (re)start the CRS container at PL4 with a JSON audit log in the folder of --audit-log."""
    import subprocess
    d = os.path.dirname(os.path.abspath(a.audit_log))
    os.makedirs(d, exist_ok=True); os.chmod(d, 0o777)
    subprocess.run(["docker", "rm", "-f", a.container], capture_output=True)
    env = {"BACKEND": a.backend, "PARANOIA": a.pl, "BLOCKING_PARANOIA": a.pl, "DETECTION_PARANOIA": a.pl,
           "EXECUTING_PARANOIA": a.pl, "ANOMALY_INBOUND": 5, "MODSEC_AUDIT_ENGINE": "On",
           "MODSEC_AUDIT_LOG_FORMAT": "JSON", "MODSEC_AUDIT_LOG_TYPE": "Serial", "MODSEC_AUDIT_LOG_PARTS": "ABHZ",
           "MODSEC_AUDIT_LOG": "/var/log/modsec/" + os.path.basename(a.audit_log)}
    cmd = ["docker", "run", "-d", "--name", a.container, "-p", "8080:8080", "-v", f"{d}:/var/log/modsec"]
    for k, v in env.items():
        cmd += ["-e", f"{k}={v}"]
    r = subprocess.run(cmd + [a.image], capture_output=True, text=True)
    if r.returncode:
        raise SystemExit(f"✗ docker run failed: {r.stderr[:300]}")
    time.sleep(5)
    v = subprocess.run(["docker", "exec", a.container, "sh", "-c",
                        "grep -rhoE 'OWASP_CRS/[0-9.]+|ver\\.[0-9]+\\.[0-9]+\\.[0-9]+' /etc/modsecurity.d /opt/owasp-crs 2>/dev/null | sort -u | head -3"],
                       capture_output=True, text=True).stdout.split()
    print(f"✓ container {a.container} started ({a.image}), PL{a.pl}; CRS version in image: {v or 'unknown'}")
    print("  → the paper uses CRS 3.3.9; if this is not 3.3.9, stop and pass --image with the Table 5 image.")


def replay(a):
    import requests
    from requests.adapters import HTTPAdapter
    from urllib3.util.retry import Retry
    sess = requests.Session()
    ad = HTTPAdapter(pool_connections=a.workers, pool_maxsize=a.workers,
                     max_retries=Retry(total=2, backoff_factor=0.2, status_forcelist=[503, 504]))
    sess.mount("http://", ad); sess.headers.update(HEADERS)
    os.makedirs(os.path.dirname(os.path.abspath(a.audit_log)), exist_ok=True)
    if a.auto:
        start_container(a)

    def send(item):
        i, text = item
        h = {"X-Sample-Id": str(i)}
        try:
            if len(text) <= 1500:
                r = sess.get(a.url, params={"q": text}, headers=h, timeout=15)
            else:
                r = sess.post(a.url.replace("/get", "/post"), data={"q": text}, headers=h, timeout=15)
            return i, r.status_code
        except Exception:
            return i, -1

    # self-check: the audit log must contain rule IDs for a known payload
    chk = {}
    for _ in range(60 if a.auto else 1):           # the container needs a few seconds to start
        open(a.audit_log, "a").close(); open(a.audit_log, "w").close()
        os.chmod(a.audit_log, 0o666)               # the container's nginx user (uid 101) must be able to write it
        send((-1, "<script>alert(1)</script>")); send((-2, "hello world")); time.sleep(1.5)
        chk = read_audit(a.audit_log)
        if -1 in chk:
            break
    if (-1 not in chk or not any(r.startswith("941") for r in chk[-1][1])) and a.auto:
        import subprocess
        sh = lambda c: subprocess.run(["docker", "exec", a.container, "sh", "-c", c], capture_output=True, text=True).stdout
        print("── diagnostics ──")
        print(sh("grep -rhiE '^\\s*SecAudit' /etc/modsecurity.d/ /etc/nginx/ 2>/dev/null | sort -u"))
        print(sh("ls -la /var/log/modsec/ 2>&1; id"))
        print(subprocess.run(["docker", "logs", "--tail", "15", a.container], capture_output=True, text=True).stderr[-2500:])
    if -1 not in chk or not any(r.startswith("941") for r in chk[-1][1]):
        raise SystemExit(f"✗ audit-log self-check failed: {chk}.\n  Without --auto the running CRS container must already write a JSON audit log to {a.audit_log}."
                         "\n  Run without --no-auto (the script restarts the container at PL4 with the audit log).")
    print(f"✓ audit log OK: XSS probe → {chk[-1]}, benign probe → {chk.get(-2)}")

    df = pd.read_parquet(a.data, columns=["text", "label", "source"])
    df["label"] = df["label"].replace({"file_inclusion": "path_traversal", "lfi": "path_traversal"})
    df["text"] = df["text"].fillna("").astype(str)
    df = df[df["label"].isin(ATTACK_CLASSES) & (df["text"].str.strip().str.len() > 0)].reset_index(drop=True)
    if a.per_class:
        df = pd.concat([g.sample(min(a.per_class, len(g)), random_state=42) for _, g in df.groupby("label")])
        df = df.reset_index(drop=True)
    df["_k"] = df["text"].map(norm_key)
    df["rid"] = np.arange(len(df))
    os.makedirs(a.out, exist_ok=True)
    print(f"Attack records to replay: {len(df):,}  {df['label'].value_counts().to_dict()}")

    nchunks = (len(df) + a.chunk - 1) // a.chunk
    for c in range(nchunks):
        part = os.path.join(a.out, f"part_{c:04d}.parquet")
        if os.path.exists(part):
            continue
        sub = df.iloc[c * a.chunk:(c + 1) * a.chunk]
        open(a.audit_log, "w").close()
        t0 = time.time()
        with ThreadPoolExecutor(max_workers=a.workers) as ex:
            st = dict(ex.map(send, zip(sub["rid"], sub["text"]), chunksize=16))
        time.sleep(2.0)
        au = read_audit(a.audit_log)
        miss = [i for i in sub["rid"] if i not in au]
        if miss:                                   # retry once (lost connections / not yet flushed)
            with ThreadPoolExecutor(max_workers=a.workers) as ex:
                st.update(dict(ex.map(send, [(i, df.at[i, "text"]) for i in miss], chunksize=16)))
            time.sleep(2.0); au = read_audit(a.audit_log)
        res = sub[["rid", "_k", "label", "source"]].copy()
        res["status"] = [au.get(i, (st.get(i, -1), None))[0] for i in sub["rid"]]
        res["rules"] = [";".join(au[i][1]) if i in au else None for i in sub["rid"]]
        res.to_parquet(part, index=False)
        el = time.time() - t0
        print(f"  chunk {c + 1}/{nchunks}: {len(sub):,} in {el:.0f}s ({len(sub) / max(el, 1e-9):.0f} req/s), "
              f"missing in audit log: {int(res['rules'].isna().sum())}", flush=True)
    print("✓ replay finished →", a.out)


# ─────────────────────────────────────────────────────────────────────────────────
# STEP 2: assign families
# ─────────────────────────────────────────────────────────────────────────────────
ENC = re.compile(r"%(c0|c1|e0|f0|f8|25|u[0-9a-f]{4}|bg|qf)|\\\\x[0-9a-f]{2}|&#|0x5c", re.I)


def blind_subtype(c, s):
    """Deterministic structural subtype for records that no attack-content rule matches."""
    if c == "path_traversal":
        if ENC.search(s): return "enkodovani_traversal"
        if re.search(r"\.\.[/\\]|\.{3,}", s): return "neobican_traversal"
        if re.match(r"^\s*(/|[a-z]:[\\/]|\\\\)", s, re.I): return "apsolutna_putanja"
        return "ostalo"
    if c == "cmd_exec":
        return "shell_operator" if re.search(r"[;|`]|&&|\$\(|\$\{", s) else "gola_komanda"
    if c == "xss":
        if "+AD" in s: return "utf7"
        if re.search(r"[0-9a-f]{32}", s): return "ton_sonda_hes"
        return "enkodovano" if ENC.search(s) else "ostalo"
    return "ostalo"


def assign(a):
    here = os.path.dirname(os.path.abspath(__file__))
    meta = json.load(open(a.rule_meta or os.path.join(here, "crs339_rules.json")))
    pl = lambda r: meta.get(r, {}).get("pl", 9)
    if not os.path.exists(a.rules):
        cand = [d for d in glob.glob("*") if os.path.isdir(d) and glob.glob(os.path.join(d, "part_*.parquet"))]
        raise SystemExit(f"✗ '{a.rules}' does not exist — run the replay step first (its --out is the --rules here)."
                         f"\n  Finished replay folders here: {cand or 'none'}")
    files = sorted(glob.glob(os.path.join(a.rules, "part_*.parquet"))) if os.path.isdir(a.rules) else [a.rules]
    if not files:
        raise SystemExit(f"✗ no part_*.parquet in '{a.rules}' — the replay did not finish a single chunk.")
    df = pd.concat([pd.read_parquet(f) for f in files], ignore_index=True)
    n_missing = int(df["rules"].isna().sum())
    df = df[df["rules"].notna()].reset_index(drop=True)
    R = [set(s.split(";")) - {""} - GENERIC for s in df["rules"]]   # generic counters never define a family
    fam = np.empty(len(df), dtype=object); prim = np.full(len(df), "", dtype=object)

    for c in ATTACK_CLASSES:
        idx = np.where(df["label"].values == c)[0]
        pre = CLASS_PREFIX[c]
        inr = {i: {r for r in R[i] if r.startswith(pre)} - LIBINJECTION - GENERIC for i in idx}
        freq = pd.Series([r for i in idx for r in inr[i]]).value_counts()
        elig = set(freq[freq >= a.min_family].index)
        while True:                                # keep only rules that stay primary for ≥ MIN records
            key = lambda r: (pl(r), freq[r], r)
            pr = {i: min(inr[i] & elig, key=key) for i in idx if inr[i] & elig}
            cnt = pd.Series(list(pr.values())).value_counts() if pr else pd.Series(dtype=int)
            drop = {r for r in elig if cnt.get(r, 0) < a.min_family}
            if not drop:
                break
            elig -= drop
        for i in idx:
            if i in pr:
                fam[i], prim[i] = f"{c}:{pr[i]}", pr[i]
            elif inr[i]:
                fam[i] = f"{c}:ostalo"
            elif R[i] & LIBINJECTION and any(r.startswith(pre) for r in R[i]):
                fam[i] = f"{c}:libinjection"
            elif any(r.startswith(PAYLOAD_PREFIXES) for r in R[i]):
                fam[i] = f"{c}:konflikt"
            else:
                fam[i] = f"{c}:crs_nevidljiv"
    df["family"] = fam; df["primary_rule"] = prim
    df["family_kind"] = df["family"].str.split(":").str[1].where(df["primary_rule"] == "", "rule")

    # records without any attack-content rule: split into deterministic structural subtypes (needs the texts)
    tk = None
    if a.data:
        txt = pd.read_parquet(a.data, columns=["text"])["text"].astype(str)
        tk = pd.Series(txt.values, index=txt.map(norm_key).values)
        tk = tk[~tk.index.duplicated()]
        if a.split_blind:
            m = df["family_kind"] == "crs_nevidljiv"
            sub = [blind_subtype(c, t) for c, t in zip(df.loc[m, "label"], df.loc[m, "_k"].map(tk).fillna(""))]
            df.loc[m, "family"] = [f"{c}:bez_pravila_{st}" for c, st in zip(df.loc[m, "label"], sub)]
    df["rules_payload"] = [";".join(sorted(r for r in s if r.startswith(PAYLOAD_PREFIXES))) for s in R]

    sz = df.groupby(["label", "family", "family_kind", "primary_rule"]).size().rename("n").reset_index()
    sz["share_of_class"] = sz["n"] / sz.groupby("label")["n"].transform("sum")
    sz["pl"] = sz["primary_rule"].map(lambda r: meta.get(r, {}).get("pl") if r else None)
    sz["crs_msg"] = sz["primary_rule"].map(lambda r: meta.get(r, {}).get("msg", "") if r else "")
    sz["holdout"] = (sz["n"] >= a.min_family) & ~sz["family_kind"].isin(["ostalo", "konflikt"])
    # how many OTHER records would be removed from training under strict LoFO (rule in their rule set)
    allR = pd.Series(R)
    sz["strict_removed_other"] = [int(allR.map(lambda s, r=r: r in s).sum()) - n if r else 0
                                  for r, n in zip(sz["primary_rule"], sz["n"])]
    sz = sz.sort_values(["label", "n"], ascending=[True, False])
    df["holdout"] = df["family"].isin(set(sz.loc[sz["holdout"], "family"]))

    out_pq = a.out + ".parquet"
    df[["_k", "label", "source", "status", "rules", "rules_payload", "family", "family_kind",
        "primary_rule", "holdout"]].to_parquet(out_pq, index=False)

    # manual-review sample: 20 per hold-out family (+ texts, if the corpus is given)
    smp = df[df["holdout"] | df["family_kind"].isin(["konflikt"])].groupby("family", group_keys=False) \
        .apply(lambda g: g.sample(min(20, len(g)), random_state=7))
    if tk is not None:
        smp["text"] = smp["_k"].map(tk).str[:500]
    smp["rucna_oznaka"] = ""; smp["komentar"] = ""

    # one CSV per family: <out>_Family/F01_xss_941170.csv … + _index.csv
    if tk is not None:
        fdir = a.out + "_Family"; os.makedirs(fdir, exist_ok=True)
        for f_old in glob.glob(os.path.join(fdir, "F*.csv")):
            os.remove(f_old)
        df["text"] = df["_k"].map(tk)
        df["crs_msg"] = df["primary_rule"].map(lambda r: meta.get(r, {}).get("msg", "") if r else "")
        idx_rows = []
        for j, r in enumerate(sz.itertuples(index=False), 1):
            tag = r.primary_rule if r.primary_rule else r.family_kind
            fn = f"F{j:02d}_{r.label}_{tag}.csv"
            g = df[df["family"] == r.family]
            g[["text", "label", "source", "family", "primary_rule", "crs_msg", "rules_payload", "status"]] \
                .to_csv(os.path.join(fdir, fn), index=False, encoding="utf-8")
            idx_rows.append(dict(file=fn, family=r.family, label=r.label, kind=r.family_kind, rule=r.primary_rule,
                                 pl=r.pl, n=r.n, share_of_class=round(r.share_of_class, 4), holdout=r.holdout,
                                 crs_msg=r.crs_msg))
        pd.DataFrame(idx_rows).to_csv(os.path.join(fdir, "_index.csv"), index=False, encoding="utf-8")
        df.drop(columns=["text", "crs_msg"], inplace=True)
        print(f"✓ {len(idx_rows)} family CSV files → {fdir}/ (list: _index.csv)")
    else:
        print("ℹ add --data <corpus parquet> to also write one CSV per family with the payload texts")
    xs = lambda d: d.apply(lambda col: col.map(lambda v: ILLEGAL_XLSX.sub("�", v) if isinstance(v, str) else v))
    with pd.ExcelWriter(a.out + "_report.xlsx", engine="openpyxl") as xw:
        xs(sz).to_excel(xw, sheet_name="FAMILIES", index=False)
        pd.crosstab(df["label"], df["family_kind"]).to_excel(xw, sheet_name="KIND_BY_CLASS")
        xs(smp.drop(columns=["rules"], errors="ignore")).to_excel(xw, sheet_name="SAMPLE_MANUAL_REVIEW", index=False)
        pd.DataFrame(dict(parameter=["min_family", "libinjection", "generic", "records", "missing_in_audit"],
                          value=[a.min_family, ";".join(sorted(LIBINJECTION)), ";".join(sorted(GENERIC)),
                                 len(df), n_missing])).to_excel(xw, sheet_name="PARAMS", index=False)
    pd.set_option("display.width", 200)
    print(sz[["label", "family", "n", "share_of_class", "pl", "holdout", "strict_removed_other", "crs_msg"]]
          .to_string(index=False))
    print(f"\n✓ {out_pq}  |  {a.out}_report.xlsx  |  hold-out families: {int(sz['holdout'].sum())}"
          f"  |  records missing in audit log: {n_missing}")


def meta(a):
    """Rule metadata (paranoia level, message) from a CRS rules directory — use if your CRS is not 3.3.9."""
    out = {}
    for f in sorted(glob.glob(os.path.join(a.crs_rules_dir, "REQUEST-9[34]*.conf"))):
        for blk in re.split(r"\n(?=Sec(?:Rule|Action) )", open(f, encoding="utf-8").read()):
            m = re.search(r"\bid:(\d+)", blk); g = re.search(r"msg:'([^']*)'", blk)
            if m and g:
                t = re.search(r"paranoia-level/(\d)", blk)
                out[m.group(1)] = dict(pl=int(t.group(1)) if t else 1, msg=g.group(1))
    json.dump(out, open(a.out, "w"), indent=0); print(f"✓ {len(out)} rules → {a.out}")


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    sp = ap.add_subparsers(dest="cmd", required=True)
    r = sp.add_parser("replay")
    r.add_argument("--data", required=True); r.add_argument("--audit-log", default="auditlog/audit.json")
    r.add_argument("--out", default="crs_pl4"); r.add_argument("--url", default="http://localhost:8080/get")
    r.add_argument("--workers", type=int, default=24); r.add_argument("--chunk", type=int, default=50_000)
    r.add_argument("--per-class", type=int, default=None)
    r.add_argument("--no-auto", dest="auto", action="store_false",
                   help="do NOT restart the container (it must already write a JSON audit log to --audit-log)")
    r.add_argument("--image", default="owasp/modsecurity-crs:nginx"); r.add_argument("--container", default="modsec-crs")
    r.add_argument("--backend", default="http://172.17.0.1:8081"); r.add_argument("--pl", default="4")
    s = sp.add_parser("assign")
    s.add_argument("--rules", required=True); s.add_argument("--out", default="crs_families_D2CC_PL4")
    s.add_argument("--data", default=None, help="corpus parquet, only to put texts into the review sample")
    s.add_argument("--min-family", type=int, default=1000); s.add_argument("--rule-meta", default=None)
    s.add_argument("--no-split-blind", dest="split_blind", action="store_false",
                   help="keep one <class>:crs_nevidljiv group instead of structural subtypes")
    m = sp.add_parser("meta")
    m.add_argument("--crs-rules-dir", required=True); m.add_argument("--out", default="crs_rules.json")
    a = ap.parse_args()
    {"replay": replay, "assign": assign, "meta": meta}[a.cmd](a)
