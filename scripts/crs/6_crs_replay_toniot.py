#!/usr/bin/env python3
# ══════════════════════════════════════════════════════════════════════════════
#  CRS REPLAY OF ToN-IoT HTTP RECORDS (Zeek http.log-style CSV)
#
#  Reads DATA/benign.csv, DATA/xss.csv, DATA/sql_injection.csv exactly like the
#  FINAL_19 pipeline (lower-cased columns; benign.csv keeps ONLY ToN-IoT rows,
#  uid != "-", because Zaker rows are handled separately), rebuilds each HTTP
#  request (method, raw URI, Host, User-Agent, Referer — the same fields that
#  were preserved for the Zaker replay) and sends it through the pinned OWASP CRS
#  container. Identical requests are replayed once and mapped back to all rows.
#
#  WHAT IT IS FOR
#   • all decisions come ONLY from OWASP CRS (blocked = HTTP 403; attack type =
#     CRS rule family from the audit log). No custom regex or heuristics.
#   • attacks: MEASUREMENT ONLY. The paper deliberately does not filter
#     campaign-labelled attacks with CRS (CRS is the independent reference).
#   • benign ToN-IoT rows: screened like Zaker / Common Crawl — a CRS-passed
#     benign file is written (toniot_benign_crs_pl{N}_clean.parquet).
#
#  USAGE
#    python3 6_crs_replay_toniot.py --auto                 # PL1
#    python3 6_crs_replay_toniot.py --auto --limit 5000    # quick check
#    python3 6_crs_replay_toniot.py --auto --pls 1,2,3,4   # all levels (measurement)
#
#  OUTPUT (--out-dir, default results/crs_toniot_replay/)
#    toniot_crs_decisions_pl{N}.parquet     one row per DISTINCT replayed request (+ n_rows)
#    toniot_benign_crs_pl{N}_clean.parquet  benign ToN-IoT rows that CRS let through
#    toniot_crs_report.xlsx                 SUMMARY, BY_CLASS, LABEL_VS_CRS_FAMILY, FP_BY_FAMILY,
#                                           TOP_RULES_BENIGN, TOP_RULES_ATTACK, BENIGN_BLOCKED,
#                                           MISSED_ATTACKS, MANUAL_REVIEW, COLUMNS_USED, PARAMETERS
#    toniot_crs_summary.csv, toniot_crs_manifest.json
# ══════════════════════════════════════════════════════════════════════════════
import argparse, datetime, hashlib, http.client, json, os, re, subprocess, threading, time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import numpy as np, pandas as pd

ap = argparse.ArgumentParser(description="Replay ToN-IoT HTTP records through OWASP CRS")
ap.add_argument("--data-dir", default="ToNData")
ap.add_argument("--files", default="benign.csv:benign,xss.csv:xss,sql_injection.csv:sql_injection",
                help="file:label pairs (same as TONIOT_FILES in FINAL_19)")
ap.add_argument("--out-dir", default="results1/crs_toniot_replay")
ap.add_argument("--crs-host", default="localhost")
ap.add_argument("--crs-port", type=int, default=8080)
ap.add_argument("--container", default="modsec-crs")
ap.add_argument("--backend", default="http://172.17.0.1:8081")
ap.add_argument("--image", default="owasp/modsecurity-crs:nginx@sha256:d5075e29201de332751b1a691186944ae0af1f4d9dda37275daa342d18117902")
ap.add_argument("--pls", default="1")
ap.add_argument("--anomaly", type=int, default=5)
ap.add_argument("--workers", type=int, default=24)
ap.add_argument("--auto", action="store_true")
ap.add_argument("--audit-log", default=None)
ap.add_argument("--yes", action="store_true")
ap.add_argument("--keep-container", action="store_true")
ap.add_argument("--limit", type=int, default=None, help="random sample of N rows (smoke test)")
ap.add_argument("--max-examples", type=int, default=5000)
ap.add_argument("--review-per-family", type=int, default=33)
ap.add_argument("--seed", type=int, default=42)
args = ap.parse_args()

OUT = Path(args.out_dir); OUT.mkdir(parents=True, exist_ok=True)
PLS = [int(x) for x in args.pls.split(",") if x.strip()]
FILES = [tuple(x.split(":")) for x in args.files.split(",") if x.strip()]

# ── column detection (Zeek http.log names first, then common variants) ───────
CANDIDATES = {
    "uri":        ["uri", "url", "request", "payload", "http_uri"],
    "method":     ["method", "http_method", "http_request_method"],
    "host":       ["host", "http_host", "id.resp_h", "dst_ip", "id_resp_h"],
    "user_agent": ["user_agent", "http_user_agent", "useragent", "user-agent"],
    "referrer":   ["referrer", "referer", "http_referrer", "http_referer"],
    "uid":        ["uid"],
}
MISSING = {"", "-", "(empty)", "nan", "none", "null"}
def pick(cols, key):
    return next((c for c in CANDIDATES[key] if c in cols), None)
def clean(v):
    v = "" if v is None else str(v).strip()
    return "" if v.lower() in MISSING else v

# ── load ─────────────────────────────────────────────────────────────────────
frames, used = [], []
for fname, label in FILES:
    fp = Path(args.data_dir) / fname
    if not fp.exists(): print(f"⚠ not found: {fp}"); continue
    df = pd.read_csv(fp, low_memory=False, dtype=str)
    df.columns = [c.strip().lower() for c in df.columns]
    n_file = len(df)
    col = {k: pick(df.columns, k) for k in CANDIDATES}
    if col["uri"] is None: col["uri"] = df.columns[0]
    n_zaker = 0
    if label == "benign" and col["uid"]:
        z = df[col["uid"]].fillna("-") == "-"; n_zaker = int(z.sum()); df = df[~z]   # Zaker rows → separate pipeline
    out = pd.DataFrame({"file": fname, "label": label,
                        "uri": df[col["uri"]].map(clean).values,
                        "method": (df[col["method"]].map(clean) if col["method"] else pd.Series("", index=df.index)).values,
                        "host": (df[col["host"]].map(clean) if col["host"] else pd.Series("", index=df.index)).values,
                        "user_agent": (df[col["user_agent"]].map(clean) if col["user_agent"] else pd.Series("", index=df.index)).values,
                        "referrer": (df[col["referrer"]].map(clean) if col["referrer"] else pd.Series("", index=df.index)).values})
    out = out[out.uri.str.len() >= 3]
    used.append(dict(file=fname, label=label, rows_in_file=n_file, zaker_rows_skipped=n_zaker, rows_used=len(out),
                     **{f"col_{k}": (v or "—") for k, v in col.items()}))
    frames.append(out)
    print(f"{fname}: {n_file:,} rows → {len(out):,} used ({n_zaker:,} Zaker rows skipped) | columns: "
          + ", ".join(f"{k}={v}" for k, v in col.items() if v))
rows = pd.concat(frames, ignore_index=True)
if args.limit: rows = rows.sample(n=min(args.limit, len(rows)), random_state=args.seed).reset_index(drop=True)
rows["method"] = rows.method.str.upper().replace("", "GET")

# ── request target / host, distinct requests ─────────────────────────────────
ABS_URL = re.compile(r"^[A-Za-z][A-Za-z0-9+.-]*://([^/?#]*)(.*)$", re.S)
def wire(t):
    out, ch_ = [], False
    for ch in t:
        o = ord(ch)
        if o <= 0x20 or o == 0x7F or o > 0x7E or ch == "#":
            out.append("".join("%%%02X" % b for b in ch.encode("utf-8", "surrogatepass"))); ch_ = True
        else: out.append(ch)
    return "".join(out), ch_
def target_host(uri, host):
    m = ABS_URL.match(uri)
    if m: h, rest = m.group(1).rsplit("@", 1)[-1], m.group(2)
    else: h, rest = host or "localhost", uri
    if not rest.startswith("/"): rest = "/" + rest
    t, enc = wire(rest); h, _ = wire(h)
    return t, h, enc
th = [target_host(u, h) for u, h in zip(rows.uri, rows.host)]
rows["target"] = [x[0] for x in th]; rows["host_hdr"] = [x[1] for x in th]; rows["target_encoded"] = [x[2] for x in th]
KEYCOLS = ["method", "target", "host_hdr", "user_agent", "referrer"]
rows["req_id"] = rows.groupby(KEYCOLS, sort=False).ngroup()
req = rows.drop_duplicates("req_id").set_index("req_id").sort_index()[KEYCOLS + ["target_encoded"]]
print(f"\nRows: {len(rows):,} | distinct requests to replay: {len(req):,} | targets minimally encoded: {int(req.target_encoded.sum()):,}")
print(rows.groupby(["label", "method"]).size().unstack(fill_value=0).to_string())

# ── sending ─────────────────────────────────────────────────────────────────
_tl = threading.local()
def _conn():
    c = getattr(_tl, "c", None)
    if c is None: c = _tl.c = http.client.HTTPConnection(args.crs_host, args.crs_port, timeout=20)
    return c
def send(i, method, target, host, ua, ref, tag=True):
    for attempt in range(3):
        try:
            c = _conn()
            c.putrequest(method, target, skip_host=True, skip_accept_encoding=True)
            c.putheader("Host", host)
            if ua:
                try: c.putheader("User-Agent", ua)
                except ValueError: pass
            if ref:
                try: c.putheader("Referer", ref)
                except ValueError: pass
            if tag: c.putheader("X-Sample-Id", str(i))
            c.endheaders()
            r = c.getresponse(); r.read()
            if (r.getheader("Connection") or "").lower() == "close": c.close(); _tl.c = None
            return r.status
        except (http.client.InvalidURL, UnicodeEncodeError, ValueError):
            return -2
        except Exception:
            try: _tl.c.close()
            except Exception: pass
            _tl.c = None; time.sleep(0.2 * (attempt + 1))
    return -1
def crs_healthy(timeout=90):
    for _ in range(timeout):
        time.sleep(1)
        a = send(0, "GET", "/?q=hello", "localhost", "", "", False)
        b = send(0, "GET", "/?q=%3Cscript%3Ealert(1)%3C/script%3E", "localhost", "", "", False)
        if a not in (-1, -2, 403) and b == 403: return True
    return False
def docker(*a): return subprocess.run(["docker", *a], capture_output=True, text=True)
def docker_run_cmd(pl):
    return ["run", "-d", "--name", args.container, "-p", f"{args.crs_port}:8080",
            "-e", f"BACKEND={args.backend}", "-e", f"BLOCKING_PARANOIA={pl}", "-e", f"DETECTION_PARANOIA={pl}",
            "-e", f"ANOMALY_INBOUND={args.anomaly}", "-e", "MODSEC_AUDIT_ENGINE=RelevantOnly",
            "-e", "MODSEC_AUDIT_LOG_FORMAT=JSON", "-e", "MODSEC_AUDIT_LOG_TYPE=Serial",
            "-e", "MODSEC_AUDIT_LOG=/dev/stdout", args.image]

# ── audit log parsing ───────────────────────────────────────────────────────
RX_ID, RX_SCORE = re.compile(r'\[id "(\d+)"\]'), re.compile(r"Total Score: (\d+)")
RX_REQ, RX_HOST = re.compile(r'request: "([A-Z]+) (.*?) HTTP/[\d.]+"'), re.compile(r'host: "([^"]*)"')
IGNORE = ("949", "959", "980", "901", "905")
FAMILIES = [("913", "security scanner (913xxx)"), ("942", "SQL injection (942xxx)"), ("941", "XSS (941xxx)"),
            ("932", "remote command execution (932xxx)"), ("933", "PHP injection (933xxx)"),
            ("930", "path traversal / LFI (930xxx)"), ("931", "remote file inclusion (931xxx)"),
            ("934", "generic injection (934xxx)"), ("943", "session fixation (943xxx)"),
            ("944", "Java attack (944xxx)"), ("921", "HTTP protocol attack (921xxx)")]
def family(ids):
    ids = [r for r in ids if not r.startswith(IGNORE)]
    for p, name in FAMILIES:
        if any(r.startswith(p) for r in ids): return name
    if any(r.startswith(("920", "911")) for r in ids): return "protocol enforcement (920xxx/911xxx)"
    return "rule not recorded" if not ids else "other (" + ",".join(sorted(set(ids))[:3]) + ")"
KEY = {}
for i, (m, t, h) in enumerate(zip(req.method, req.target, req.host_hdr)): KEY.setdefault((m, t, h), []).append(i)
def read_audit(lines):
    rules, score, nj, ne = {}, {}, 0, 0
    for ln in lines:
        ln = ln.strip()
        if ln.startswith("{"):
            try: tx = json.loads(ln).get("transaction", {})
            except Exception: continue
            h = {k.lower(): v for k, v in (tx.get("request", {}).get("headers") or {}).items()}
            sid = h.get("x-sample-id")
            if sid is None or not str(sid).isdigit(): continue
            sid = int(sid); nj += 1
            for m in tx.get("messages", []) or []:
                rid = str((m.get("details") or {}).get("ruleId", "")).strip()
                if rid: rules.setdefault(sid, []).append(rid)
                mm = RX_SCORE.search(m.get("message", "") or "")
                if mm: score[sid] = max(score.get(sid, 0), int(mm.group(1)))
        elif "ModSecurity" in ln and '[id "' in ln:
            rq, hs = RX_REQ.search(ln), RX_HOST.search(ln)
            if not rq: continue
            for sid in KEY.get((rq.group(1), rq.group(2), hs.group(1) if hs else None), []):
                ne += 1
                if sid in rules and nj: continue
                rules.setdefault(sid, []).extend(RX_ID.findall(ln))
                mm = RX_SCORE.search(ln)
                if mm: score[sid] = max(score.get(sid, 0), int(mm.group(1)))
    print(f"  log: {len(lines):,} lines | JSON audit records: {nj:,} | error-log matches: {ne:,}")
    return rules, score

# ── replay per paranoia level ───────────────────────────────────────────────
summary, per_pl = [], {}
for pl in PLS:
    print(f"\n{'='*64}\n  PARANOIA LEVEL {pl}\n{'='*64}")
    if args.auto:
        docker("rm", "-f", args.container)
        r = docker(*docker_run_cmd(pl))
        if r.returncode: print(f"  docker run failed: {r.stderr[:300]}"); continue
    else:
        print("  MANUAL MODE — start the container with:\n    docker " + " ".join(docker_run_cmd(pl)))
        if not args.yes: input("  Container running? Press ENTER ...")
    if not crs_healthy(): print("  CRS not healthy — skipping"); continue
    print("  ✓ CRS ready")
    t_scan = datetime.datetime.now(datetime.timezone.utc)
    st = np.full(len(req), -1, dtype=np.int32); t0 = time.time()
    with ThreadPoolExecutor(max_workers=args.workers) as ex:
        for i, s in enumerate(ex.map(lambda a: send(*a), zip(range(len(req)), req.method, req.target, req.host_hdr,
                                                            req.user_agent, req.referrer), chunksize=64)):
            st[i] = s
            if (i + 1) % 20000 == 0 or i + 1 == len(req):
                print(f"    {i+1:,}/{len(req):,} ({(i+1)/max(time.time()-t0,1e-9):.0f} req/s)", flush=True)
    if args.auto:
        time.sleep(2)
        lr = docker("logs", "--since", t_scan.strftime("%Y-%m-%dT%H:%M:%SZ"), args.container)
        lines = lr.stdout.splitlines() + lr.stderr.splitlines()
    elif args.audit_log and os.path.exists(args.audit_log):
        lines = open(args.audit_log, encoding="utf-8", errors="ignore").read().splitlines()
    else:
        lines = []; print("  ⚠ no audit log — rule ids empty")
    RU, SC = read_audit(lines)

    R = req.copy()
    R["status"] = st; R["blocked"] = st == 403
    R["rule_ids"] = [",".join(sorted(set(x for x in RU.get(i, []) if not x.startswith(IGNORE)))) for i in range(len(R))]
    R["anomaly_score"] = [SC.get(i, np.nan) for i in range(len(R))]
    R["family"] = [family(RU.get(i, [])) if (R.blocked.iat[i] or RU.get(i)) else "" for i in range(len(R))]
    R["outcome"] = np.select([st == -2, st == -1, R.blocked, np.isin(st, [400, 413, 414]) & (R.rule_ids == "")],
                             ["unparseable request", "network error", "blocked by CRS (403)", "rejected by nginx before CRS"], "passed")
    # map back to rows
    L = rows.join(R[["status", "blocked", "rule_ids", "anomaly_score", "family", "outcome"]], on="req_id")
    meta = L.groupby("req_id").agg(n_rows=("uri", "size"), label=("label", "first"), labels=("label", lambda s: ",".join(sorted(set(s)))),
                                   uri=("uri", "first"))
    D = R.join(meta); D.reset_index().to_parquet(OUT / f"toniot_crs_decisions_pl{pl}.parquet", index=False)
    clean_b = L[(L.label == "benign") & (L.outcome == "passed")][["file", "label", "uri", "method", "host", "user_agent", "referrer"]]
    clean_b.to_parquet(OUT / f"toniot_benign_crs_pl{pl}_clean.parquet", index=False)
    per_pl[pl] = (D, L)

    v = ~L.status.isin([-1, -2]); b = (L.label == "benign") & v; a = (L.label != "benign") & v
    vu = ~D.status.isin([-1, -2]); bu = (D.label == "benign") & vu; au = (D.label != "benign") & vu
    row = dict(PL=pl, rows=len(L), distinct_requests=len(D), benign_rows=int((L.label == "benign").sum()),
               attack_rows=int((L.label != "benign").sum()),
               FPR_benign_rows=float(L.blocked[b].mean()) if b.any() else np.nan,
               FPR_benign_distinct=float(D.blocked[bu].mean()) if bu.any() else np.nan,
               recall_attack_rows=float(L.blocked[a].mean()) if a.any() else np.nan,
               recall_attack_distinct=float(D.blocked[au].mean()) if au.any() else np.nan)
    for c in sorted(L.label.unique()):
        if c == "benign": continue
        m = (L.label == c) & v; md = (D.label == c) & vu
        row[f"recall_{c}_rows"] = float(L.blocked[m].mean()) if m.any() else np.nan
        row[f"recall_{c}_distinct"] = float(D.blocked[md].mean()) if md.any() else np.nan
    row.update(benign_rows_retained=len(clean_b), unparseable=int((L.status == -2).sum()), network_errors=int((L.status == -1).sum()),
               nginx_rejections=int((L.outcome == "rejected by nginx before CRS").sum()),
               blocked_rule_not_recorded=int(((L.family == "rule not recorded") & L.blocked).sum()))
    summary.append(row)
    print(f"  PL{pl}: FPR(benign rows)={row['FPR_benign_rows']:.4f}  recall(attack rows)={row['recall_attack_rows']:.4f}  "
          f"benign kept={len(clean_b):,}  unparseable={row['unparseable']:,}  errors={row['network_errors']:,}")
    print("        " + "  ".join(f"{k[7:]}={x:.4f}" for k, x in row.items() if k.startswith("recall_") and k.endswith("_rows") and k != "recall_attack_rows"))

if args.auto and not args.keep_container: docker("rm", "-f", args.container)
if not summary: raise SystemExit("No paranoia level completed.")

# ── report ──────────────────────────────────────────────────────────────────
ILLEGAL = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f]")
safe = lambda s: ILLEGAL.sub("\uFFFD", s)[:32000] if isinstance(s, str) else s
S = pd.DataFrame(summary); S.to_csv(OUT / "toniot_crs_summary.csv", index=False)
T = {k: [] for k in ["BY_CLASS", "LABEL_VS_CRS_FAMILY", "FP_BY_FAMILY", "TOP_RULES_BENIGN", "TOP_RULES_ATTACK",
                     "BENIGN_BLOCKED", "MISSED_ATTACKS", "MANUAL_REVIEW"]}
for pl, (D, L) in per_pl.items():
    v = ~L.status.isin([-1, -2])
    g = L[v].groupby("label").agg(rows=("uri", "size"), blocked_rows=("blocked", "sum")).reset_index()
    gu = D[~D.status.isin([-1, -2])].groupby("label").agg(distinct=("uri", "size"), blocked_distinct=("blocked", "sum")).reset_index()
    g = g.merge(gu, on="label"); g["rate_rows"] = g.blocked_rows / g.rows; g["rate_distinct"] = g.blocked_distinct / g.distinct
    g.insert(0, "PL", pl); T["BY_CLASS"].append(g)
    # campaign label vs attack family assigned by CRS rules (rows; '' = CRS did not match any rule)
    fam = L[v].assign(crs_family=L.family.replace("", "no rule matched (passed)"))
    g = pd.crosstab(fam.label, fam.crs_family, margins=True, margins_name="total").reset_index()
    g.insert(0, "PL", pl); T["LABEL_VS_CRS_FAMILY"].append(g)
    Db = D[(D.label == "benign") & ~D.status.isin([-1, -2])]
    fp = Db[Db.blocked]
    g = fp.groupby("family").agg(distinct=("uri", "size"), rows=("n_rows", "sum")).reset_index()
    g["share_of_benign_rows"] = g.rows / max(int(Db.n_rows.sum()), 1); g.insert(0, "PL", pl)
    T["FP_BY_FAMILY"].append(g.sort_values("rows", ascending=False))
    for name, part in [("TOP_RULES_BENIGN", Db), ("TOP_RULES_ATTACK", D[(D.label != "benign") & ~D.status.isin([-1, -2])])]:
        ex = part[part.rule_ids != ""].assign(rule=lambda x: x.rule_ids.str.split(",")).explode("rule")
        if len(ex):
            g = ex.groupby("rule").agg(distinct=("uri", "size"), rows=("n_rows", "sum"), blocked=("blocked", "sum"),
                                       example=("uri", "first")).reset_index().sort_values("rows", ascending=False)
            g.insert(0, "PL", pl); T[name].append(g)
    cols = ["label", "family", "rule_ids", "anomaly_score", "status", "method", "host_hdr", "uri", "n_rows"]
    f = fp[cols]; f = f.sample(min(len(f), args.max_examples), random_state=args.seed) if len(f) else f
    f.insert(0, "PL", pl); T["BENIGN_BLOCKED"].append(f)
    mi = D[(D.label != "benign") & ~D.blocked & ~D.status.isin([-1, -2])][cols]
    if len(mi) > args.max_examples:
        mi = pd.concat([x.sample(min(len(x), args.max_examples // 4), random_state=args.seed)
                        for _, x in mi.groupby("label")])
    mi.insert(0, "PL", pl); T["MISSED_ATTACKS"].append(mi)
    if len(fp):
        rv = pd.concat([x.sample(min(len(x), args.review_per_family), random_state=args.seed) for _, x in fp.groupby("family")])
        rv = rv[cols].assign(manual_label="", comment=""); rv.insert(0, "PL", pl); T["MANUAL_REVIEW"].append(rv)

cat = lambda l: pd.concat(l, ignore_index=True) if l else pd.DataFrame()
with pd.ExcelWriter(OUT / "toniot_crs_report.xlsx", engine="openpyxl") as xw:
    S.to_excel(xw, sheet_name="SUMMARY", index=False)
    for name in T:
        x = cat(T[name])
        for c in ("uri", "example"):
            if c in x.columns: x[c] = x[c].map(safe)
        x.to_excel(xw, sheet_name=name, index=False)
    pd.DataFrame(used).to_excel(xw, sheet_name="COLUMNS_USED", index=False)
    pd.DataFrame([dict(parameter=k, value=str(v)) for k, v in vars(args).items()]).to_excel(xw, sheet_name="PARAMETERS", index=False)

sha = lambda p: hashlib.sha256(open(p, "rb").read()).hexdigest()
outs = [OUT / "toniot_crs_report.xlsx", OUT / "toniot_crs_summary.csv"] + \
       [OUT / f"toniot_crs_decisions_pl{p}.parquet" for p in per_pl] + [OUT / f"toniot_benign_crs_pl{p}_clean.parquet" for p in per_pl]
json.dump(dict(created=datetime.datetime.now().isoformat(timespec="seconds"), image=args.image, paranoia_levels=list(per_pl),
               anomaly_inbound=args.anomaly, request="method, raw URI, Host, User-Agent, Referer (same fields as Zaker replay)",
               files=used, n_rows=len(rows), n_distinct_requests=len(req), sha256={p.name: sha(p) for p in outs}),
          open(OUT / "toniot_crs_manifest.json", "w"), indent=2)

print("\nSUMMARY:"); print(S.round(4).T.to_string())
print(f"\n✓ Report: {OUT/'toniot_crs_report.xlsx'} | benign kept: {OUT}/toniot_benign_crs_pl*_clean.parquet | manifest: {OUT/'toniot_crs_manifest.json'}")
