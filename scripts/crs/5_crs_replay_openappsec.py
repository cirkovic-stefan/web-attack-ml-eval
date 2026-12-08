#!/usr/bin/env python3
# ══════════════════════════════════════════════════════════════════════════════
#  CRS REPLAY OF FULL OPENAPPSEC REQUESTS (Legitimate + Malicious)
#
#  Reads the OpenAppSec WAF Comparison Project JSON files exactly like the
#  FINAL_19 pipeline (data/Legitimate/*.json → benign, data/Malicious/*.json →
#  class from file name via the same label remap), but instead of extracting a
#  payload it REBUILDS THE FULL ORIGINAL REQUEST (method, raw path + query,
#  Host, original headers, body) and sends it through a pinned OWASP CRS
#  container. Rules that fired are read from the ModSecurity audit log.
#
#  PURPOSE: measurement only. OpenAppSec is the held-out test source of the
#  paper, so this script does NOT produce a filtered/cleaned dataset — removing
#  CRS-blocked benign requests from the test set would make the test circular.
#
#  USAGE
#    automatic (script starts the container per paranoia level, reads docker logs):
#      python3 5_crs_replay_openappsec.py --auto --pls 1
#      python3 5_crs_replay_openappsec.py --auto --pls 1,2,3,4
#    quick check:   --limit 3000
#    manual mode:   start the container yourself (command is printed), then
#                   pass --audit-log <file with `docker logs` output>
#
#  OUTPUT (--out-dir, default results/crs_openappsec_replay/)
#    oas_crs_decisions_pl{N}.parquet  per-request decision, status, rules, family
#    oas_crs_report.xlsx              SUMMARY, BY_CLASS, BY_FILE, BENIGN_BY_HOST,
#                                     FP_BY_FAMILY, TOP_RULES_ON_BENIGN,
#                                     FALSE_POSITIVES, FALSE_NEGATIVES,
#                                     MANUAL_REVIEW_FP, PARSE_STATS, PARAMETERS
#    oas_crs_summary.csv              SUMMARY sheet as CSV
#    oas_crs_manifest.json            parameters, counts, SHA-256 of outputs
# ══════════════════════════════════════════════════════════════════════════════
import argparse, ast, datetime, hashlib, http.client, json, os, re, subprocess, threading, time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from urllib.parse import urlsplit, urlencode
import numpy as np, pandas as pd

ap = argparse.ArgumentParser(description="Replay full OpenAppSec requests through OWASP CRS")
ap.add_argument("--legit-dir", default="data/Legitimate")
ap.add_argument("--malicious-dir", default="data/Malicious")
ap.add_argument("--out-dir", default="results/crs_openappsec_replay")
ap.add_argument("--crs-host", default="localhost")
ap.add_argument("--crs-port", type=int, default=8080)
ap.add_argument("--container", default="modsec-crs")
ap.add_argument("--backend", default="http://172.17.0.1:8081")
ap.add_argument("--image", default="owasp/modsecurity-crs:nginx@sha256:d5075e29201de332751b1a691186944ae0af1f4d9dda37275daa342d18117902",
                help="same pinned image as the Zaker screening and the CRS experiment (Supplementary S4)")
ap.add_argument("--pls", default="1", help="comma-separated paranoia levels, e.g. 1 or 1,2,3,4")
ap.add_argument("--anomaly", type=int, default=5)
ap.add_argument("--headers", choices=["original", "standard"], default="original",
                help="original = replay the recorded headers; standard = fixed browser headers only")
ap.add_argument("--dedup", action="store_true", help="replay each distinct (method, target, host, body) once")
ap.add_argument("--workers", type=int, default=24)
ap.add_argument("--auto", action="store_true")
ap.add_argument("--audit-log", default=None)
ap.add_argument("--yes", action="store_true", help="manual mode without prompts")
ap.add_argument("--keep-container", action="store_true")
ap.add_argument("--limit", type=int, default=None, help="replay only the first N requests (smoke test)")
ap.add_argument("--max-examples", type=int, default=5000)
ap.add_argument("--review-per-family", type=int, default=33)
ap.add_argument("--seed", type=int, default=42)
args = ap.parse_args()

OUT = Path(args.out_dir); OUT.mkdir(parents=True, exist_ok=True)
PLS = [int(x) for x in args.pls.split(",") if x.strip()]

# ── label mapping: identical to FINAL_19 ─────────────────────────────────────
LABEL_REMAP = {"sql": "sql_injection", "sqli": "sql_injection", "xss": "xss", "cross_site_scripting": "xss",
               "path_traversal": "path_traversal", "lfi": "path_traversal", "rfi": "path_traversal",
               "traversal": "path_traversal",   # NOTE: missing in FINAL_19 → file 'traversal.json' was not mapped there
               "cmd": "cmd_exec", "command_injection": "cmd_exec",
               "xxe": "xxe", "log4shell": "log4shell", "shellshock": "shellshock"}
KNOWN = {"benign", "xss", "sql_injection", "xxe", "path_traversal", "log4shell", "cmd_exec", "shellshock"}
TARGET_CLASSES = ["xss", "sql_injection", "cmd_exec", "path_traversal"]

def label_from_stem(stem):
    stem = stem.lower(); lab = LABEL_REMAP.get(stem, stem)
    if lab not in KNOWN:
        for k, v in LABEL_REMAP.items():
            if k in stem: return v
    return lab

# ── request reconstruction ───────────────────────────────────────────────────
URL_RE    = re.compile(r"""['"](?:url|uri)['"]\s*:\s*['"]((?:[^'"\\]|\\.)*)['"]""")
BODY_RE   = re.compile(r"""['"](?:body|data)['"]\s*:\s*['"]((?:[^'"\\]|\\.)*)['"]""")
METHOD_RE = re.compile(r"""['"]method['"]\s*:\s*['"]([A-Za-z]+)['"]""")
HOP = {"host", "content-length", "transfer-encoding", "connection", "keep-alive", "proxy-connection",
       "upgrade", "te", "trailer", "expect", "x-sample-id"}
STD_HEADERS = [("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36"),
               ("Accept", "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8"),
               ("Accept-Language", "en-US,en;q=0.9")]

def norm_headers(h):
    out = []
    if isinstance(h, dict): out = [(str(k), v) for k, v in h.items()]
    elif isinstance(h, list):
        for e in h:
            if isinstance(e, (list, tuple)) and len(e) == 2: out.append((str(e[0]), e[1]))
            elif isinstance(e, dict) and ("name" in e or "key" in e): out.append((str(e.get("name", e.get("key"))), e.get("value", "")))
            elif isinstance(e, str) and ":" in e: k, v = e.split(":", 1); out.append((k.strip(), v.strip()))
    elif isinstance(h, str):
        for ln in h.splitlines():
            if ":" in ln: k, v = ln.split(":", 1); out.append((k.strip(), v.strip()))
    res = []
    for k, v in out:
        if isinstance(v, list): v = ", ".join(map(str, v))
        res.append((k.strip(), str(v)))
    return res

def body_to_str(body, headers):
    if body is None: return ""
    if isinstance(body, (dict, list)):
        ctype = next((v for k, v in headers if k.lower() == "content-type"), "")
        if "json" in ctype.lower() or isinstance(body, list): return json.dumps(body, ensure_ascii=False)
        return urlencode({str(k): (v if isinstance(v, str) else json.dumps(v)) for k, v in body.items()})
    return str(body)

def parse_item(x):
    """Return dict(method, url, headers, body, parse_mode) from one JSON item."""
    if isinstance(x, str):
        s = x.strip()
        if s.startswith("{"):
            obj = None
            if len(s) < 2_000_000:
                for fn in (json.loads, ast.literal_eval):
                    try: obj = fn(s); break
                    except Exception: pass
            if isinstance(obj, dict): return parse_item(obj) | {"parse_mode": "dict-string"}
            head = s[:200_000]; m, b, mt = URL_RE.search(head), BODY_RE.search(head), METHOD_RE.search(head)
            if not m: return None
            dec = lambda t: t.encode("utf-8", "surrogatepass").decode("unicode_escape", "ignore")
            return dict(method=(mt.group(1).upper() if mt else None), url=dec(m.group(1)), headers=[],
                        body=(dec(b.group(1)) if b else ""), parse_mode="regex")
        return dict(method=None, url=s, headers=[], body="", parse_mode="plain-text")
    if isinstance(x, dict):
        hdr = norm_headers(x.get("headers") or x.get("header") or {})
        body = x.get("body") if x.get("body") is not None else x.get("data")
        url = x.get("url") or x.get("uri") or x.get("path") or ""
        return dict(method=(str(x.get("method") or x.get("verb") or "").upper() or None), url=str(url),
                    headers=hdr, body=body_to_str(body, hdr), parse_mode="dict")
    return None

ABS_URL = re.compile(r"^[A-Za-z][A-Za-z0-9+.-]*://([^/?#]*)(.*)$", re.S)

def to_target_host(url, headers):
    """Everything after the authority is the request target (incl. '#', which belongs to many payloads)."""
    url = url.strip()
    m = ABS_URL.match(url)
    if m: host, rest = m.group(1).rsplit("@", 1)[-1], m.group(2)
    else: host, rest = next((v for k, v in headers if k.lower() == "host"), "localhost"), url
    if not rest.startswith("/"): rest = "/" + rest
    return rest, host

def wire_target(t):
    """Minimal encoding a real client applies: only bytes that cannot appear on the request line
    (controls, space, DEL, non-ASCII) and '#'. Everything else is sent exactly as recorded."""
    out, changed = [], False
    for ch in t:
        o = ord(ch)
        if o <= 0x20 or o == 0x7F or o > 0x7E or ch == "#":
            out.append("".join("%%%02X" % b for b in ch.encode("utf-8", "surrogatepass"))); changed = True
        else: out.append(ch)
    return "".join(out), changed

def load_dir(d, label_fn):
    rows, stats = [], []
    for jf in sorted(Path(d).glob("*.json")):
        lab = label_fn(jf.stem)
        try:
            with open(jf, "r", encoding="utf-8", errors="replace") as f: data = json.load(f)
        except Exception as e:
            stats.append(dict(file=jf.name, label=lab, items=0, parsed=0, error=str(e)[:200])); continue
        items = [v for v in data if v] if isinstance(data, list) else [v for v in data.values() if v] if isinstance(data, dict) else [data]
        n_ok = 0; modes = {}
        for x in items:
            r = parse_item(x)
            if not r or not r["url"]: continue
            raw_target, host = to_target_host(r["url"], r["headers"])
            target, enc = wire_target(raw_target)
            host, _ = wire_target(host)
            method = r["method"] or ("POST" if r["body"] else "GET")
            rows.append(dict(file=jf.name, label=lab, method=method, url=r["url"], target=target, host=host, target_encoded=enc,
                             headers=json.dumps(r["headers"], ensure_ascii=False), body=r["body"], parse_mode=r["parse_mode"]))
            n_ok += 1; modes[r["parse_mode"]] = modes.get(r["parse_mode"], 0) + 1
        stats.append(dict(file=jf.name, label=lab, items=len(items), parsed=n_ok, parse_modes=json.dumps(modes)))
    return rows, stats

leg_rows, leg_stats = load_dir(args.legit_dir, lambda s: "benign")
mal_rows, mal_stats = load_dir(args.malicious_dir, label_from_stem)
df = pd.DataFrame(leg_rows + mal_rows)
if df.empty: raise SystemExit(f"No requests loaded from {args.legit_dir} / {args.malicious_dir}")
_unknown = sorted(set(df.label) - KNOWN)
if _unknown: print(f"⚠ Unmapped labels (not in known classes): {_unknown} — check file names in {args.malicious_dir}")
print("Records per file (before --limit):"); print(df.groupby(["file", "label"]).size().to_string())
df["in_target_classes"] = df.label.isin(["benign"] + TARGET_CLASSES)
if args.dedup:
    n0 = len(df); df = df.drop_duplicates(["label", "method", "target", "host", "body"]).reset_index(drop=True)
    print(f"Dedup: {n0:,} → {len(df):,}")
if args.limit: df = df.sample(n=min(args.limit, len(df)), random_state=args.seed).reset_index(drop=True)
df["host_lc"] = df.host.str.split(":").str[0].str.lower()
print(f"Request targets needing minimal encoding (space/control/non-ASCII/#): {int(df.target_encoded.sum()):,}")
print(f"Loaded {len(df):,} requests | benign {int((df.label=='benign').sum()):,} | attacks {int((df.label!='benign').sum()):,}")
print(df.groupby(["label", "method"]).size().unstack(fill_value=0).to_string())

# ── sending (raw target, no re-encoding) ────────────────────────────────────
_tl = threading.local()
def _conn():
    c = getattr(_tl, "c", None)
    if c is None: c = _tl.c = http.client.HTTPConnection(args.crs_host, args.crs_port, timeout=20)
    return c

def _enc(s):
    try: return s.encode("utf-8")
    except UnicodeEncodeError: return s.encode("utf-8", "replace")

def send(i, method, target, host, headers_json, body, tag=True):
    hdrs = STD_HEADERS if args.headers == "standard" else [(k, v) for k, v in json.loads(headers_json) if k.lower() not in HOP]
    if args.headers == "original" and not any(k.lower() == "user-agent" for k, _ in hdrs): hdrs = hdrs + STD_HEADERS[:1]
    payload = _enc(body) if body else None
    dropped = 0
    for attempt in range(3):
        try:
            c = _conn()
            c.putrequest(method, target, skip_host=True, skip_accept_encoding=True)
            c.putheader("Host", host)
            for k, v in hdrs:
                try: c.putheader(k, v)
                except ValueError: dropped += 1           # header with illegal characters
            if payload is not None: c.putheader("Content-Length", str(len(payload)))
            if tag: c.putheader("X-Sample-Id", str(i))
            c.endheaders(payload)
            r = c.getresponse(); r.read()
            if (r.getheader("Connection") or "").lower() == "close": c.close(); _tl.c = None
            return r.status, dropped
        except (http.client.InvalidURL, UnicodeEncodeError):
            return -2, dropped                            # request cannot be formed
        except ValueError:
            return -2, dropped
        except Exception:
            try: _tl.c.close()
            except Exception: pass
            _tl.c = None; time.sleep(0.2 * (attempt + 1))
    return -1, dropped                                    # network error

def crs_healthy(timeout=90):
    for _ in range(timeout):
        time.sleep(1)
        a, _ = send(0, "GET", "/?q=hello", "localhost", "[]", "", False)
        b, _ = send(0, "GET", "/?q=%3Cscript%3Ealert(1)%3C/script%3E", "localhost", "[]", "", False)
        if a not in (-1, -2, 403) and b == 403: return True
    return False

def docker(*a): return subprocess.run(["docker", *a], capture_output=True, text=True)
def docker_run_cmd(pl):
    return ["run", "-d", "--name", args.container, "-p", f"{args.crs_port}:8080",
            "-e", f"BACKEND={args.backend}", "-e", f"BLOCKING_PARANOIA={pl}", "-e", f"DETECTION_PARANOIA={pl}",
            "-e", f"ANOMALY_INBOUND={args.anomaly}", "-e", "MODSEC_AUDIT_ENGINE=RelevantOnly",
            "-e", "MODSEC_AUDIT_LOG_FORMAT=JSON", "-e", "MODSEC_AUDIT_LOG_TYPE=Serial",
            "-e", "MODSEC_AUDIT_LOG=/dev/stdout", args.image]

# ── audit log parsing (JSON audit + nginx error-log fallback) ───────────────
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
for i, (m, t, h) in enumerate(zip(df.method, df.target, df.host)): KEY.setdefault((m, t, h), []).append(i)

def read_audit(lines):
    rules, score, n_json, n_err, ambiguous = {}, {}, 0, 0, 0
    for ln in lines:
        ln = ln.strip()
        if ln.startswith("{"):
            try: tx = json.loads(ln).get("transaction", {})
            except Exception: continue
            h = {k.lower(): v for k, v in (tx.get("request", {}).get("headers") or {}).items()}
            sid = h.get("x-sample-id")
            if sid is None or not str(sid).isdigit(): continue
            sid = int(sid); n_json += 1
            for m in tx.get("messages", []) or []:
                rid = str((m.get("details") or {}).get("ruleId", "")).strip()
                if rid: rules.setdefault(sid, []).append(rid)
                mm = RX_SCORE.search(m.get("message", "") or "")
                if mm: score[sid] = max(score.get(sid, 0), int(mm.group(1)))
        elif "ModSecurity" in ln and '[id "' in ln:
            rq, hs = RX_REQ.search(ln), RX_HOST.search(ln)
            if not rq: continue
            idxs = KEY.get((rq.group(1), rq.group(2), hs.group(1) if hs else None), [])
            if not idxs: continue
            n_err += 1; ambiguous += len(idxs) > 1
            for sid in idxs:
                if sid in rules and n_json: continue          # JSON already has it
                rules.setdefault(sid, []).extend(RX_ID.findall(ln))
                mm = RX_SCORE.search(ln)
                if mm: score[sid] = max(score.get(sid, 0), int(mm.group(1)))
    print(f"  log: {len(lines):,} lines | JSON audit records: {n_json:,} | error-log ModSecurity lines: {n_err:,}"
          + (f" | ambiguous error-log matches: {ambiguous:,}" if ambiguous else ""))
    return rules, score

# ── replay per paranoia level ────────────────────────────────────────────────
benign = (df.label == "benign").values
attack = ~benign
summary, decisions = [], {}
for pl in PLS:
    print(f"\n{'='*64}\n  PARANOIA LEVEL {pl}\n{'='*64}")
    if args.auto:
        docker("rm", "-f", args.container)
        r = docker(*docker_run_cmd(pl))
        if r.returncode: print(f"  docker run failed: {r.stderr[:300]}"); continue
    else:
        print("  MANUAL MODE — start the container with:\n    docker " + " ".join(docker_run_cmd(pl)))
        if not args.yes: input("  Container running? Press ENTER ...")
    if not crs_healthy(): print("  CRS not healthy (benign must pass, XSS must be 403) — skipping"); continue
    print("  ✓ CRS ready")

    t_scan = datetime.datetime.now(datetime.timezone.utc)
    status = np.full(len(df), -1, dtype=np.int32); dropped = np.zeros(len(df), dtype=np.int32)
    t0, done = time.time(), 0
    with ThreadPoolExecutor(max_workers=args.workers) as ex:
        it = ex.map(lambda a: send(*a), zip(range(len(df)), df.method, df.target, df.host, df.headers, df.body), chunksize=64)
        for i, (st, dr) in enumerate(it):
            status[i], dropped[i] = st, dr; done += 1
            if done % 20000 == 0 or done == len(df):
                print(f"    {done:,}/{len(df):,} ({done/max(time.time()-t0,1e-9):.0f} req/s)", flush=True)

    if args.auto:
        time.sleep(2)
        lr = docker("logs", "--since", t_scan.strftime("%Y-%m-%dT%H:%M:%SZ"), args.container)
        lines = lr.stdout.splitlines() + lr.stderr.splitlines()
    elif args.audit_log and os.path.exists(args.audit_log):
        lines = open(args.audit_log, encoding="utf-8", errors="ignore").read().splitlines()
    else:
        lines = []; print("  ⚠ no audit log available — rule ids will be empty")
    RU, SC = read_audit(lines)
    blocked = status == 403
    if blocked.any() and not RU:
        print("  ⚠ requests were blocked but no rules were parsed; first log lines:")
        for ln in [l for l in lines if "ModSecurity" in l or l.lstrip().startswith("{")][:5]: print("    ", ln[:300])

    d = df[["file", "label", "in_target_classes", "method", "host_lc", "target", "target_encoded", "url", "body", "parse_mode"]].copy()
    d["status"] = status; d["blocked"] = blocked; d["headers_dropped"] = dropped
    d["rule_ids"] = [",".join(sorted(set(r for r in RU.get(i, []) if not r.startswith(IGNORE)))) for i in range(len(df))]
    d["anomaly_score"] = [SC.get(i, np.nan) for i in range(len(df))]
    d["family"] = [family(RU.get(i, [])) if (blocked[i] or RU.get(i)) else "" for i in range(len(df))]
    d["outcome"] = np.select([status == -2, status == -1, blocked, np.isin(status, [400, 413, 414]) & (d.rule_ids == "")],
                             ["unparseable request", "network error", "blocked by CRS (403)", "rejected by nginx before CRS"],
                             "passed")
    d.drop(columns=["body"]).to_parquet(OUT / f"oas_crs_decisions_pl{pl}.parquet", index=False)
    decisions[pl] = d

    valid = ~np.isin(status, [-1, -2])
    row = dict(PL=pl, requests=len(d), benign=int(benign.sum()), attacks=int(attack.sum()),
               benign_valid=int((benign & valid).sum()), attacks_valid=int((attack & valid).sum()),
               FPR_benign=float(blocked[benign & valid].mean()) if (benign & valid).any() else np.nan,
               recall_attacks=float(blocked[attack & valid].mean()) if (attack & valid).any() else np.nan)
    tgt = attack & valid & df.in_target_classes.values
    row["recall_target_classes"] = float(blocked[tgt].mean()) if tgt.any() else np.nan
    row["youden_J"] = row["recall_target_classes"] - row["FPR_benign"]
    rej = np.isin(status, [403, 400, 413, 414])
    row["FPR_benign_any_rejection"] = float(rej[benign & valid].mean()) if (benign & valid).any() else np.nan
    for c in sorted(df.label.unique()):
        if c == "benign": continue
        m = (df.label == c).values & valid
        row[f"recall_{c}"] = float(blocked[m].mean()) if m.any() else np.nan
    row.update(targets_minimally_encoded=int(df.target_encoded.sum()), unparseable=int((status == -2).sum()), network_errors=int((status == -1).sum()),
               nginx_rejections=int((d.outcome == "rejected by nginx before CRS").sum()),
               blocked_rule_not_recorded=int(((d.family == "rule not recorded") & blocked).sum()),
               requests_with_dropped_headers=int((dropped > 0).sum()))
    hb = d[benign & valid].groupby("host_lc").blocked.agg(["size", "mean"])
    hb = hb[hb["size"] >= 20]
    row.update(hosts_with_20plus_benign=len(hb), host_FPR_median=float(hb["mean"].median()) if len(hb) else np.nan,
               host_FPR_p90=float(hb["mean"].quantile(0.9)) if len(hb) else np.nan,
               hosts_FPR_over_1pct=int((hb["mean"] > 0.01).sum()), hosts_FPR_over_10pct=int((hb["mean"] > 0.10).sum()))
    summary.append(row)
    print(f"  PL{pl}: FPR(benign)={row['FPR_benign']:.4f}  recall(target classes)={row['recall_target_classes']:.4f}  "
          f"Youden J={row['youden_J']:.4f}  unparseable={row['unparseable']:,}  errors={row['network_errors']:,}")
    print("        " + "  ".join(f"{k[7:]}={v:.4f}" for k, v in row.items() if k.startswith("recall_") and k not in ("recall_attacks", "recall_target_classes")))

if args.auto and not args.keep_container: docker("rm", "-f", args.container)
if not summary: raise SystemExit("No paranoia level completed.")

# ── report ──────────────────────────────────────────────────────────────────
ILLEGAL = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f]")
safe = lambda s: ILLEGAL.sub("\uFFFD", s)[:32000] if isinstance(s, str) else s
S = pd.DataFrame(summary); S.to_csv(OUT / "oas_crs_summary.csv", index=False)
by_class, by_file, by_host, fp_fam, top_rules, fps, fns, review = [], [], [], [], [], [], [], []
for pl, d in decisions.items():
    v = ~d.status.isin([-1, -2])
    g = d[v].groupby("label").blocked.agg(n="size", blocked="sum", rate="mean").reset_index(); g.insert(0, "PL", pl); by_class.append(g)
    g = d[v].groupby(["file", "label"]).blocked.agg(n="size", blocked="sum", rate="mean").reset_index(); g.insert(0, "PL", pl); by_file.append(g)
    b = d[v & (d.label == "benign")]
    g = b.groupby("host_lc").blocked.agg(n="size", blocked="sum", FPR="mean").reset_index().sort_values(["FPR", "n"], ascending=False)
    g.insert(0, "PL", pl); by_host.append(g)
    fp = b[b.blocked]
    g = fp.groupby("family").agg(false_positives=("url", "size"), hosts=("host_lc", "nunique")).reset_index()
    g["share_of_benign"] = g.false_positives / max(len(b), 1); g.insert(0, "PL", pl); fp_fam.append(g.sort_values("false_positives", ascending=False))
    ex = b[b.rule_ids != ""].assign(rule=lambda x: x.rule_ids.str.split(",")).explode("rule")
    if len(ex):
        g = ex.groupby("rule").agg(benign_requests=("url", "size"), blocked=("blocked", "sum"), example=("url", "first")).reset_index()
        g.insert(0, "PL", pl); top_rules.append(g.sort_values("benign_requests", ascending=False))
    cols = ["label", "family", "rule_ids", "anomaly_score", "status", "method", "host_lc", "target", "file"]
    f = fp[cols]; f = f.sample(min(len(f), args.max_examples), random_state=args.seed) if len(f) else f
    f.insert(0, "PL", pl); fps.append(f)
    fn = d[v & (d.label != "benign") & ~d.blocked][cols]
    if len(fn) > args.max_examples:
        fn = pd.concat([x.sample(min(len(x), max(args.max_examples // 8, 1)), random_state=args.seed) for _, x in fn.groupby("label")])
    fn.insert(0, "PL", pl); fns.append(fn)
    if len(fp):
        rv = pd.concat([x.sample(min(len(x), args.review_per_family), random_state=args.seed) for _, x in fp.groupby("family")])
        rv = rv[cols].assign(manual_label="", comment=""); rv.insert(0, "PL", pl); review.append(rv)

def cat(lst): return pd.concat(lst, ignore_index=True) if lst else pd.DataFrame()
parse_stats = pd.DataFrame(leg_stats + mal_stats)
with pd.ExcelWriter(OUT / "oas_crs_report.xlsx", engine="openpyxl") as xw:
    S.to_excel(xw, sheet_name="SUMMARY", index=False)
    cat(by_class).to_excel(xw, sheet_name="BY_CLASS", index=False)
    cat(by_file).to_excel(xw, sheet_name="BY_FILE", index=False)
    cat(by_host).to_excel(xw, sheet_name="BENIGN_BY_HOST", index=False)
    cat(fp_fam).to_excel(xw, sheet_name="FP_BY_FAMILY", index=False)
    t = cat(top_rules)
    (t.assign(example=t.example.map(safe)) if len(t) else t).to_excel(xw, sheet_name="TOP_RULES_ON_BENIGN", index=False)
    for name, x in [("FALSE_POSITIVES", cat(fps)), ("FALSE_NEGATIVES", cat(fns)), ("MANUAL_REVIEW_FP", cat(review))]:
        (x.assign(target=x.target.map(safe)) if len(x) else x).to_excel(xw, sheet_name=name, index=False)
    parse_stats.to_excel(xw, sheet_name="PARSE_STATS", index=False)
    pd.DataFrame([dict(parameter=k, value=str(v)) for k, v in vars(args).items()]).to_excel(xw, sheet_name="PARAMETERS", index=False)

sha = lambda p: hashlib.sha256(open(p, "rb").read()).hexdigest()
outs = [OUT / "oas_crs_report.xlsx", OUT / "oas_crs_summary.csv"] + [OUT / f"oas_crs_decisions_pl{pl}.parquet" for pl in decisions]
json.dump(dict(created=datetime.datetime.now().isoformat(timespec="seconds"), image=args.image, paranoia_levels=list(decisions),
               anomaly_inbound=args.anomaly, headers_mode=args.headers, dedup=args.dedup, limit=args.limit,
               request="full original request: method, raw path+query, Host, headers, body",
               n_requests=len(df), n_benign=int(benign.sum()), n_attacks=int(attack.sum()),
               label_counts=df.label.value_counts().to_dict(), sha256={p.name: sha(p) for p in outs}),
          open(OUT / "oas_crs_manifest.json", "w"), indent=2)

print("\nSUMMARY:")
cols = ["PL", "FPR_benign", "FPR_benign_any_rejection", "recall_target_classes", "youden_J"] + \
       [c for c in S.columns if c.startswith("recall_") and c not in ("recall_attacks", "recall_target_classes")] + \
       ["host_FPR_median", "host_FPR_p90", "hosts_FPR_over_1pct", "unparseable", "network_errors"]
print(S[[c for c in cols if c in S.columns]].round(4).to_string(index=False))
print(f"\n✓ Report: {OUT/'oas_crs_report.xlsx'}  |  summary: {OUT/'oas_crs_summary.csv'}  |  manifest: {OUT/'oas_crs_manifest.json'}")
