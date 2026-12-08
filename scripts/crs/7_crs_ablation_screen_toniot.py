#!/usr/bin/env python3
# ══════════════════════════════════════════════════════════════════════════════
#  ToN-IoT × OWASP CRS — NORMALIZATION ABLATION + SCREENING (one script)
#
#  Every ToN-IoT row (benign / xss / sql_injection, loaded like FINAL_19) is sent
#  through the pinned CRS container under FOUR conditions:
#
#    A_raw          the recorded request: method + raw URI (payload stays where it
#                   was recorded, e.g. in the PATH)
#    B_relocated    the same payload, NOT decoded, moved into a query parameter:
#                   GET /?q=<payload>        (isolates the effect of payload LOCATION)
#    C_v19_url      v19 extraction + v19 iterative URL decoding (up to 5 passes,
#                   strict UTF-8), WITHOUT char-code decoding, in ?q=
#                                            (isolates the effect of URL DECODING)
#    D_v19_full     exact v19 PayloadDecoder.extract_query (char-code decoding +
#                   iterative URL decoding + whitespace + 512 cap), in ?q=
#                                            (adds the effect of CHAR-CODE DECODING)
#
#  All four conditions use IDENTICAL neutral headers (Host: localhost, browser
#  User-Agent, Accept: */*), so differences come only from the payload, not from
#  tool fingerprints (sqlmap UA → rule 913100) or numeric-IP Host (→ 920350).
#  Use --original-headers to replay the recorded Host/User-Agent/Referer in A_raw.
#
#  "Detected" is reported three ways: blocked (403); blocked with an attack-payload
#  rule (941/942/930–934/943/944); blocked with the rule family of the row's own
#  class (941 for xss, 942 for sql_injection).
#
#  CLEANED VARIANT (screening, at --screen-pl, default PL1)
#    benign : kept if CRS lets the request through in A_raw (same rule as Zaker / CC)
#    attacks: kept according to --attack-rule
#               any_payload (default) — an attack-payload rule blocks it in B, C or D
#               own_class             — the row's own class rule blocks it in B, C or D
#               none                  — keep all attacks (measurement only, as in the paper)
#             char-code probes (v19 is_charcode_payload) are excluded unless --keep-charcode
#    every excluded row gets an explicit reason.
#  ⚠ Using CRS to filter ATTACKS makes CRS non-independent for those rows: do not use
#    the same rows afterwards as an independent CRS benchmark. This is recorded in the
#    manifest and in the report.
#
#  USAGE
#    python3 7_crs_ablation_screen_toniot.py --auto --limit 20000      # quick check
#    python3 7_crs_ablation_screen_toniot.py --auto                    # full, PL1
#    python3 7_crs_ablation_screen_toniot.py --auto --pls 1,2 --screen-pl 1
#
#  OUTPUT (--out-dir, default results/crs_toniot_ablation/)
#    toniot_ablation_rows_pl{N}.parquet      per row: payload texts + outcome in every condition
#    toniot_screened_clean.parquet           CLEANED VARIANT (text = v19 representation)
#    toniot_screened_excluded.parquet        excluded rows + reason
#    toniot_ablation_report.xlsx             SUMMARY, TRANSITIONS, CHARCODE, PATH_PAYLOADS,
#                                            BENIGN_FPR, CLEAN_SUMMARY, EXCLUDED_SAMPLE,
#                                            KEPT_SAMPLE, NEWLY_DETECTED, MISSED_EVERYWHERE,
#                                            TOP_RULES, COLUMNS_USED, PARAMETERS
#    toniot_ablation_manifest.json
# ══════════════════════════════════════════════════════════════════════════════
import argparse, datetime, hashlib, http.client, json, os, re, subprocess, threading, time
from concurrent.futures import ThreadPoolExecutor
from functools import lru_cache
from pathlib import Path
from urllib.parse import urlsplit, unquote, unquote_plus, quote
import numpy as np, pandas as pd

ap = argparse.ArgumentParser(description="ToN-IoT CRS normalization ablation + screening")
ap.add_argument("--data-dir", default="ToNData")
ap.add_argument("--files", default="benign.csv:benign,xss.csv:xss,sql_injection.csv:sql_injection")
ap.add_argument("--out-dir", default="results/crs_toniot_ablation")
ap.add_argument("--conditions", default="A_raw,B_relocated,C_v19_url,D_v19_full")
ap.add_argument("--pls", default="1")
ap.add_argument("--screen-pl", type=int, default=1, help="paranoia level whose decisions build the cleaned variant")
ap.add_argument("--attack-rule", choices=["any_payload", "own_class", "none"], default="any_payload")
ap.add_argument("--keep-charcode", action="store_true", help="do not exclude v19 char-code probes from the cleaned variant")
ap.add_argument("--original-headers", action="store_true", help="A_raw replays recorded Host/User-Agent/Referer")
ap.add_argument("--crs-host", default="localhost")
ap.add_argument("--crs-port", type=int, default=8080)
ap.add_argument("--container", default="modsec-crs")
ap.add_argument("--backend", default="http://172.17.0.1:8081")
ap.add_argument("--image", default="owasp/modsecurity-crs:nginx@sha256:d5075e29201de332751b1a691186944ae0af1f4d9dda37275daa342d18117902")
ap.add_argument("--anomaly", type=int, default=5)
ap.add_argument("--workers", type=int, default=24)
ap.add_argument("--auto", action="store_true")
ap.add_argument("--audit-log", default=None, help="manual mode: file with docker logs (all conditions)")
ap.add_argument("--yes", action="store_true")
ap.add_argument("--keep-container", action="store_true")
ap.add_argument("--limit", type=int, default=None)
ap.add_argument("--max-examples", type=int, default=3000)
ap.add_argument("--seed", type=int, default=42)
args = ap.parse_args()

OUT = Path(args.out_dir); OUT.mkdir(parents=True, exist_ok=True)
PLS = [int(x) for x in args.pls.split(",") if x.strip()]
if args.screen_pl not in PLS: PLS = sorted(set(PLS + [args.screen_pl]))
CONDS = [c.strip() for c in args.conditions.split(",") if c.strip()]
ALL_CONDS = ["A_raw", "B_relocated", "C_v19_url", "D_v19_full"]
assert all(c in ALL_CONDS for c in CONDS), f"unknown condition in {CONDS}"
FILES = [tuple(x.split(":")) for x in args.files.split(",") if x.strip()]

# ═══ v19 PayloadDecoder (copied verbatim in behaviour from 1_waf_pipeline_FINAL_19) ═══
ASCII_MIN, ASCII_MAX = 32, 126
MIN_CHARCODE_COUNT, MIN_CHARCODE_RATIO, MIN_CHARCODE_PERCENTAGE = 10, 0.80, 0.70
MAX_TEXT_LENGTH = 512
CHARCODE_PATTERN = re.compile(r"\d+,\d+,\d+,\d+,\d+,\d+,\d+,\d+,\d+,\d+")
WHITESPACE_PATTERN = re.compile(r"\s+")
NUMERIC_PATTERN = re.compile(r"[^\d,\s]")

class V19:
    @staticmethod
    def is_charcode_payload(text):
        try:
            cleaned = text.strip().strip("/")
            if any(m in cleaned.lower() for m in {"<", ">", "script", "img", "svg"}): return False
            if len(NUMERIC_PATTERN.sub("", cleaned)) < len(cleaned) * MIN_CHARCODE_PERCENTAGE: return False
            if not CHARCODE_PATTERN.search(cleaned): return False
            parts = [p.strip() for p in re.split(r"[,\s]+", cleaned) if p.strip()]
            valid = [p for p in parts if p.isdigit() and ASCII_MIN <= int(p) <= ASCII_MAX]
            return len(valid) >= MIN_CHARCODE_COUNT and len(valid) / max(len(parts), 1) >= MIN_CHARCODE_RATIO
        except Exception:
            return False

    @staticmethod
    def decode_charcode(text):
        try:
            s = text.strip()
            if re.match(r"^[\d,\s]+$", s):
                codes = [int(p) for p in re.split(r"[,\s]+", s) if p.strip().isdigit()]
                if codes: return "".join(chr(c) if ASCII_MIN <= c <= ASCII_MAX else "?" for c in codes)
        except Exception:
            pass
        return text

    @staticmethod
    def url_decode_query(text, max_iter=5):
        cur = text
        for _ in range(max_iter):
            try: dec = unquote_plus(unquote(cur, errors="strict"), errors="strict")
            except UnicodeDecodeError: break
            if dec == cur: break
            cur = dec
        return cur

    @staticmethod
    def url_decode_path(text, max_iter=5):
        cur = text
        for _ in range(max_iter):
            try: dec = unquote(cur, errors="strict")
            except UnicodeDecodeError: break
            if dec == cur: break
            cur = dec
        return cur

    @staticmethod
    def split_payload(uri):
        """v19 extraction step WITHOUT any decoding → (raw_payload, kind)."""
        try:
            p = urlsplit(uri)
            parts = [x for x in (p.query, p.fragment) if x]
            if parts: return "&".join(parts), "query"
            if p.path:
                pp = [x for x in p.path.split("/") if x and not x.isalpha() and len(x) > 2]
                if pp: return "/".join(pp), "path"
            return uri, "whole_uri"
        except Exception:
            return str(uri), "whole_uri"

    @staticmethod
    def extract(uri, charcode=True):
        """v19 extract_query; charcode=False skips decode_charcode (condition C)."""
        try:
            raw, kind = V19.split_payload(uri)
            if kind == "path":
                if charcode: raw = V19.decode_charcode(raw)
                out = V19.url_decode_path(raw)
            elif kind == "query":
                if charcode: raw = V19.decode_charcode(raw)
                out = V19.url_decode_query(raw)
            else:
                out = V19.url_decode_query(uri)
            return WHITESPACE_PATTERN.sub(" ", out).strip()[:MAX_TEXT_LENGTH]
        except Exception:
            return str(uri)[:MAX_TEXT_LENGTH]

# ═══ load ToN-IoT (as FINAL_19) ═══
CANDIDATES = {"uri": ["uri", "url", "request", "payload", "http_uri"], "method": ["method", "http_method"],
              "host": ["host", "http_host", "id.resp_h", "dst_ip"], "user_agent": ["user_agent", "http_user_agent", "useragent"],
              "referrer": ["referrer", "referer", "http_referrer"], "uid": ["uid"]}
MISSING = {"", "-", "(empty)", "nan", "none", "null"}
clean = lambda v: "" if (v is None or str(v).strip().lower() in MISSING) else str(v).strip()
frames, used = [], []
for fname, label in FILES:
    fp = Path(args.data_dir) / fname
    if not fp.exists(): print(f"⚠ not found: {fp}"); continue
    df = pd.read_csv(fp, low_memory=False, dtype=str); df.columns = [c.strip().lower() for c in df.columns]
    col = {k: next((c for c in v if c in df.columns), None) for k, v in CANDIDATES.items()}
    if col["uri"] is None: col["uri"] = df.columns[0]
    n0, nz = len(df), 0
    if label == "benign" and col["uid"]:
        z = df[col["uid"]].fillna("-") == "-"; nz = int(z.sum()); df = df[~z]
    get = lambda k: df[col[k]].map(clean) if col[k] else pd.Series("", index=df.index)
    out = pd.DataFrame({"file": fname, "label": label, "uri": get("uri").values, "method": get("method").values,
                        "host": get("host").values, "user_agent": get("user_agent").values, "referrer": get("referrer").values})
    out = out[out.uri.str.len() >= 3]
    used.append(dict(file=fname, label=label, rows_in_file=n0, zaker_rows_skipped=nz, rows_used=len(out),
                     **{f"col_{k}": (v or "—") for k, v in col.items()}))
    frames.append(out); print(f"{fname}: {n0:,} rows → {len(out):,} used")
rows = pd.concat(frames, ignore_index=True)
if args.limit: rows = rows.sample(n=min(args.limit, len(rows)), random_state=args.seed).reset_index(drop=True)
rows["method"] = rows.method.str.upper().replace("", "GET")
rows["row_id"] = np.arange(len(rows))

# ═══ payload texts per condition (cached per distinct URI) ═══
t0 = time.time()
u = pd.Series(rows.uri.unique())
sp = u.map(V19.split_payload)
P = pd.DataFrame({"uri": u, "payload_raw": sp.str[0], "payload_kind": sp.str[1]})
P["is_charcode"] = P.payload_raw.map(V19.is_charcode_payload)
P["text_v19_url"] = u.map(lambda x: V19.extract(x, charcode=False))
P["text_v19_full"] = u.map(lambda x: V19.extract(x, charcode=True))
rows = rows.merge(P, on="uri", how="left")
print(f"Payload texts computed for {len(u):,} distinct URIs in {time.time()-t0:.0f}s | "
      f"char-code probes: {int(rows.is_charcode.sum()):,} rows | path payloads: {int((rows.payload_kind=='path').sum()):,} rows")
print(rows.groupby(["label", "payload_kind"]).size().unstack(fill_value=0).to_string())

# ═══ request construction ═══
BROWSER_UA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36"
ABS_URL = re.compile(r"^[A-Za-z][A-Za-z0-9+.-]*://([^/?#]*)(.*)$", re.S)
def wire(t):
    return "".join("".join("%%%02X" % b for b in ch.encode("utf-8", "surrogatepass"))
                   if (ord(ch) <= 0x20 or ord(ch) == 0x7F or ord(ch) > 0x7E or ch == "#") else ch for ch in t)
def raw_target(uri):
    m = ABS_URL.match(uri); rest = m.group(2) if m else uri
    return wire(rest if rest.startswith("/") else "/" + rest)
def q_request(text):
    """Standardized: GET /?q=<urlencoded text>; long payloads as form POST (as in the paper's CRS test)."""
    enc = quote(text, safe="")
    if len(enc) <= 1500: return ("GET", "/?q=" + enc, None)
    return ("POST", "/", ("q=" + enc).encode())

def build_requests(cond):
    """Distinct requests for a condition → (req DataFrame, row→req index)."""
    if cond == "A_raw":
        key = rows[["method", "uri"] + (["host", "user_agent", "referrer"] if args.original_headers else [])].astype(str).agg("\x1f".join, axis=1)
    else:
        src = {"B_relocated": "payload_raw", "C_v19_url": "text_v19_url", "D_v19_full": "text_v19_full"}[cond]
        key = rows[src].astype(str)
    codes, uniq = pd.factorize(key, sort=False)
    first = pd.Series(np.arange(len(rows))).groupby(codes).first().values
    R = rows.iloc[first].reset_index(drop=True)
    reqs = []
    for _, r in R.iterrows():
        if cond == "A_raw":
            method, target, body = r.method, raw_target(r.uri), None
            if args.original_headers:
                host = wire(ABS_URL.match(r.uri).group(1)) if ABS_URL.match(r.uri) else (r.host or "localhost")
                hdr = [("User-Agent", r.user_agent or BROWSER_UA)] + ([("Referer", r.referrer)] if r.referrer else [])
            else:
                host, hdr = "localhost", [("User-Agent", BROWSER_UA)]
        else:
            txt = {"B_relocated": r.payload_raw, "C_v19_url": r.text_v19_url, "D_v19_full": r.text_v19_full}[cond]
            method, target, body = q_request(txt or "")
            host, hdr = "localhost", [("User-Agent", BROWSER_UA)]
        reqs.append((method, target, host, hdr, body))
    return reqs, codes

# ═══ sending ═══
_tl = threading.local()
def _conn():
    c = getattr(_tl, "c", None)
    if c is None: c = _tl.c = http.client.HTTPConnection(args.crs_host, args.crs_port, timeout=20)
    return c
def send(sid, method, target, host, hdr, body):
    for attempt in range(3):
        try:
            c = _conn()
            c.putrequest(method, target, skip_host=True, skip_accept_encoding=True)
            c.putheader("Host", host)
            for k, v in hdr:
                try: c.putheader(k, v)
                except ValueError: pass
            c.putheader("Accept", "*/*")
            if body is not None:
                c.putheader("Content-Type", "application/x-www-form-urlencoded"); c.putheader("Content-Length", str(len(body)))
            if sid is not None: c.putheader("X-Sample-Id", str(sid))
            c.endheaders(body)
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
        a = send(None, "GET", "/?q=hello", "localhost", [], None)
        b = send(None, "GET", "/?q=%3Cscript%3Ealert(1)%3C/script%3E", "localhost", [], None)
        if a not in (-1, -2, 403) and b == 403: return True
    return False
def docker(*a): return subprocess.run(["docker", *a], capture_output=True, text=True)
def docker_run_cmd(pl):
    return ["run", "-d", "--name", args.container, "-p", f"{args.crs_port}:8080", "-e", f"BACKEND={args.backend}",
            "-e", f"BLOCKING_PARANOIA={pl}", "-e", f"DETECTION_PARANOIA={pl}", "-e", f"ANOMALY_INBOUND={args.anomaly}",
            "-e", "MODSEC_AUDIT_ENGINE=RelevantOnly", "-e", "MODSEC_AUDIT_LOG_FORMAT=JSON",
            "-e", "MODSEC_AUDIT_LOG_TYPE=Serial", "-e", "MODSEC_AUDIT_LOG=/dev/stdout", args.image]

# ═══ audit log ═══
RX_ID, RX_SCORE = re.compile(r'\[id "(\d+)"\]'), re.compile(r"Total Score: (\d+)")
RX_REQ, RX_HOST = re.compile(r'request: "([A-Z]+) (.*?) HTTP/[\d.]+"'), re.compile(r'host: "([^"]*)"')
IGNORE = ("949", "959", "980", "901", "905")
PAYLOAD = ("941", "942", "930", "931", "932", "933", "934", "943", "944")
OWN = {"xss": "941", "sql_injection": "942"}
FAMILIES = [("942", "SQL injection (942xxx)"), ("941", "XSS (941xxx)"), ("932", "remote command execution (932xxx)"),
            ("933", "PHP injection (933xxx)"), ("930", "path traversal / LFI (930xxx)"), ("931", "remote file inclusion (931xxx)"),
            ("934", "generic injection (934xxx)"), ("943", "session fixation (943xxx)"), ("944", "Java attack (944xxx)"),
            ("913", "security scanner (913xxx)"), ("921", "HTTP protocol attack (921xxx)")]
def family(ids):
    for p, n in FAMILIES:
        if any(r.startswith(p) for r in ids): return n
    if any(r.startswith(("920", "911")) for r in ids): return "protocol enforcement (920xxx/911xxx)"
    return "rule not recorded" if not ids else "other"
def read_audit(lines, key):
    rules = {}; nj = ne = 0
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
                if rid: rules.setdefault(sid, set()).add(rid)
        elif "ModSecurity" in ln and '[id "' in ln:
            rq, hs = RX_REQ.search(ln), RX_HOST.search(ln)
            if not rq: continue
            for sid in key.get((rq.group(1), rq.group(2), hs.group(1) if hs else None), []):
                ne += 1
                if sid in rules and nj: continue
                rules.setdefault(sid, set()).update(RX_ID.findall(ln))
    print(f"    log: JSON audit records {nj:,} | error-log matches {ne:,}")
    return {k: {r for r in v if not r.startswith(IGNORE)} for k, v in rules.items()}

# ═══ run ═══
RES = {}   # (pl, cond) → per-row DataFrame
for pl in PLS:
    print(f"\n{'='*70}\n  PARANOIA LEVEL {pl}\n{'='*70}")
    if args.auto:
        docker("rm", "-f", args.container); r = docker(*docker_run_cmd(pl))
        if r.returncode: print(f"  docker run failed: {r.stderr[:300]}"); continue
    else:
        print("  MANUAL MODE — start:\n    docker " + " ".join(docker_run_cmd(pl)))
        if not args.yes: input("  Container running? ENTER ...")
    if not crs_healthy(): print("  CRS not healthy — skipping"); continue
    print("  ✓ CRS ready")
    for ci, cond in enumerate(CONDS):
        reqs, codes = build_requests(cond)
        base = (ci + 1) * 100_000_000
        print(f"  [{cond}] distinct requests: {len(reqs):,}")
        t_scan = datetime.datetime.now(datetime.timezone.utc); t1 = time.time()
        st = np.full(len(reqs), -1, dtype=np.int32)
        with ThreadPoolExecutor(max_workers=args.workers) as ex:
            for i, s in enumerate(ex.map(lambda a: send(base + a[0], *a[1]), enumerate(reqs), chunksize=64)):
                st[i] = s
                if (i + 1) % 50000 == 0 or i + 1 == len(reqs):
                    print(f"    {i+1:,}/{len(reqs):,} ({(i+1)/max(time.time()-t1,1e-9):.0f} req/s)", flush=True)
        if args.auto:
            time.sleep(2); lr = docker("logs", "--since", t_scan.strftime("%Y-%m-%dT%H:%M:%SZ"), args.container)
            lines = lr.stdout.splitlines() + lr.stderr.splitlines()
        elif args.audit_log and os.path.exists(args.audit_log):
            lines = open(args.audit_log, encoding="utf-8", errors="ignore").read().splitlines()
        else:
            lines = []
        key = {}
        for i, (m, t, h, _, _) in enumerate(reqs): key.setdefault((m, t, h), []).append(base + i)
        RU = read_audit(lines, key)
        rid = [sorted(RU.get(base + i, set())) for i in range(len(reqs))]
        per_req = pd.DataFrame({"status": st, "rule_ids": [",".join(x) for x in rid],
                                "family": [family(x) if (st[i] == 403 or x) else "" for i, x in enumerate(rid)]})
        per_req["blocked"] = per_req.status == 403
        per_req["payload_rule"] = per_req.rule_ids.map(lambda x: any(r.startswith(PAYLOAD) for r in x.split(",") if r))
        per_req["has941"] = per_req.rule_ids.str.contains(r"(?:^|,)941")
        per_req["has942"] = per_req.rule_ids.str.contains(r"(?:^|,)942")
        per_req["has913"] = per_req.rule_ids.str.contains(r"(?:^|,)913")
        R = per_req.iloc[codes].reset_index(drop=True)
        R["det_any"] = R.blocked & R.payload_rule
        R["det_own"] = R.blocked & np.where(rows.label.eq("xss"), R.has941, np.where(rows.label.eq("sql_injection"), R.has942, False))
        RES[(pl, cond)] = R
        lab = rows.label.values
        for c in ["benign", "xss", "sql_injection"]:
            m = lab == c
            if m.any():
                print(f"    {c:14} blocked={R.blocked[m].mean():.4f}  payload-rule={R.det_any[m].mean():.4f}  own-class={R.det_own[m].mean():.4f}")
    if args.auto and not args.keep_container and pl != PLS[-1]: docker("rm", "-f", args.container)
if args.auto and not args.keep_container: docker("rm", "-f", args.container)
if not RES: raise SystemExit("No condition completed.")

# ═══ per-row tables ═══
for pl in sorted({p for p, _ in RES}):
    T = rows[["row_id", "file", "label", "method", "uri", "payload_kind", "is_charcode", "payload_raw", "text_v19_url", "text_v19_full"]].copy()
    for cond in CONDS:
        if (pl, cond) not in RES: continue
        R = RES[(pl, cond)]
        for c in ["status", "blocked", "det_any", "det_own", "rule_ids", "family"]: T[f"{cond}__{c}"] = R[c].values
    T.to_parquet(OUT / f"toniot_ablation_rows_pl{pl}.parquet", index=False)
    RES[(pl, "table")] = T

# ═══ summary ═══
SUBSETS = {"all rows": lambda T: np.ones(len(T), bool), "char-code probes": lambda T: T.is_charcode.values,
           "non char-code": lambda T: ~T.is_charcode.values, "payload in path": lambda T: (T.payload_kind == "path").values,
           "payload in query": lambda T: (T.payload_kind == "query").values}
summ = []
for pl in sorted({p for p, c in RES if c != "table"}):
    T = RES[(pl, "table")]
    for lab in ["benign", "xss", "sql_injection"]:
        for sname, sf in SUBSETS.items():
            m = (T.label.values == lab) & sf(T)
            if not m.any(): continue
            for cond in CONDS:
                if f"{cond}__blocked" not in T: continue
                summ.append(dict(PL=pl, label=lab, subset=sname, condition=cond, rows=int(m.sum()),
                                 blocked=float(T[f"{cond}__blocked"].values[m].mean()),
                                 blocked_payload_rule=float(T[f"{cond}__det_any"].values[m].mean()),
                                 blocked_own_class_rule=float(T[f"{cond}__det_own"].values[m].mean()) if lab != "benign" else np.nan))
S = pd.DataFrame(summ)

def transition(T, a, b, col="det_any"):
    if f"{a}__{col}" not in T or f"{b}__{col}" not in T: return None
    x, y = T[f"{a}__{col}"].values.astype(bool), T[f"{b}__{col}"].values.astype(bool)
    return x, y
trans, newly = [], []
for pl in sorted({p for p, c in RES if c != "table"}):
    T = RES[(pl, "table")]
    for a, b, meaning in [("A_raw", "B_relocated", "payload location (path → parameter)"),
                          ("B_relocated", "C_v19_url", "v19 URL decoding"),
                          ("C_v19_url", "D_v19_full", "v19 char-code decoding"),
                          ("A_raw", "D_v19_full", "full v19 normalization, relocated")]:
        tr = transition(T, a, b)
        if tr is None: continue
        x, y = tr
        for lab in ["benign", "xss", "sql_injection"]:
            m = T.label.values == lab
            if not m.any(): continue
            trans.append(dict(PL=pl, step=f"{a} → {b}", effect=meaning, label=lab, rows=int(m.sum()),
                              detected_before=float(x[m].mean()), detected_after=float(y[m].mean()),
                              newly_detected=int((~x & y & m).sum()), lost=int((x & ~y & m).sum()),
                              net_change=float(y[m].mean() - x[m].mean())))
            g = T[m & ~x & y]
            if len(g):
                g = g.sample(min(len(g), 200), random_state=args.seed)
                newly.append(g[["label", "payload_kind", "is_charcode", "uri", "payload_raw", "text_v19_full",
                                f"{b}__rule_ids"]].rename(columns={f"{b}__rule_ids": "rules_after"}).assign(PL=pl, step=f"{a} → {b}"))
TR = pd.DataFrame(trans)

# ═══ cleaned variant (screening) ═══
T = RES[(args.screen_pl, "table")]
reason = pd.Series("", index=T.index, dtype=object)
ben = T.label == "benign"
if "A_raw__blocked" in T:
    reason[ben & T["A_raw__status"].isin([-1, -2])] = "benign: request could not be replayed"
    reason[ben & (reason == "") & T["A_raw__blocked"]] = "benign: blocked by CRS (A_raw)"
att = ~ben
if not args.keep_charcode:
    reason[att & T.is_charcode] = "attack: v19 char-code probe (non-executable tool artifact)"
reason[att & (reason == "") & (T.text_v19_full.fillna("").str.len() < 3)] = "attack: no payload extracted (v19)"
if args.attack_rule != "none":
    col = "det_any" if args.attack_rule == "any_payload" else "det_own"
    cols = [f"{c}__{col}" for c in ["B_relocated", "C_v19_url", "D_v19_full"] if f"{c}__{col}" in T]
    if cols:
        conf = T[cols].any(axis=1)
        txt = "no CRS attack-payload rule in B, C or D" if col == "det_any" else "no CRS rule of its own class in B, C or D"
        reason[att & (reason == "") & ~conf] = f"attack: {txt}"
T["exclusion_reason"] = reason
T["kept"] = reason == ""
clean_df = T[T.kept].assign(text=T.text_v19_full, source="toniot")[["text", "label", "source", "uri", "method", "payload_kind", "file"]]
excl_df = T[~T.kept][["label", "exclusion_reason", "uri", "payload_kind", "is_charcode", "text_v19_full", "file"]]
clean_df.to_parquet(OUT / "toniot_screened_clean.parquet", index=False)
excl_df.to_parquet(OUT / "toniot_screened_excluded.parquet", index=False)
CS = (T.assign(decision=np.where(T.kept, "kept", T.exclusion_reason)).groupby(["label", "decision"]).size()
        .rename("rows").reset_index().assign(share=lambda x: x.rows / x.groupby("label").rows.transform("sum")))

# ═══ report ═══
ILLEGAL = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f]")
safe = lambda s: ILLEGAL.sub("\uFFFD", s)[:32000] if isinstance(s, str) else s
def sfy(df):
    df = df.copy()
    for c in df.columns:
        if df[c].dtype == object: df[c] = df[c].map(safe)
    return df
def sample(df, n): return df.sample(min(len(df), n), random_state=args.seed) if len(df) else df
top = []
for (pl, cond), R in RES.items():
    if cond == "table": continue
    for lab in ["benign", "xss", "sql_injection"]:
        m = rows.label.values == lab
        ex = R[m & R.blocked.values].rule_ids.str.split(",").explode()
        ex = ex[ex.fillna("") != ""]
        if len(ex):
            g = ex.value_counts().head(15).rename("rows").reset_index().rename(columns={"index": "rule", "rule_ids": "rule"})
            g.insert(0, "label", lab); g.insert(0, "condition", cond); g.insert(0, "PL", pl); top.append(g)
miss_cols = [f"{c}__det_any" for c in CONDS if f"{c}__det_any" in T]
missed = T[(T.label != "benign") & ~T[miss_cols].any(axis=1)] if miss_cols else T.iloc[:0]
with pd.ExcelWriter(OUT / "toniot_ablation_report.xlsx", engine="openpyxl") as xw:
    pd.DataFrame([{"note": "Detection = blocked AND an attack-payload rule (941/942/930–934/943/944) fired; "
                           "'own class' = 941 for xss, 942 for sql_injection. All conditions use identical neutral "
                           "headers unless --original-headers. Screening at PL" + str(args.screen_pl) +
                           f"; attack rule = {args.attack_rule}; char-code kept = {args.keep_charcode}. "
                           "CRS-filtered attacks must not be reused as an independent CRS benchmark."}]).to_excel(xw, sheet_name="README", index=False)
    S.to_excel(xw, sheet_name="SUMMARY", index=False)
    TR.to_excel(xw, sheet_name="TRANSITIONS", index=False)
    S[S.subset.isin(["char-code probes", "non char-code"])].to_excel(xw, sheet_name="CHARCODE", index=False)
    S[S.subset.isin(["payload in path", "payload in query"])].to_excel(xw, sheet_name="PATH_PAYLOADS", index=False)
    S[S.label == "benign"].to_excel(xw, sheet_name="BENIGN_FPR", index=False)
    CS.to_excel(xw, sheet_name="CLEAN_SUMMARY", index=False)
    sfy(pd.concat([sample(g, args.max_examples // 6) for _, g in excl_df.groupby("exclusion_reason")]) if len(excl_df) else excl_df
        ).to_excel(xw, sheet_name="EXCLUDED_SAMPLE", index=False)
    sfy(pd.concat([sample(g, args.max_examples // 3) for _, g in clean_df.groupby("label")]) if len(clean_df) else clean_df
        ).to_excel(xw, sheet_name="KEPT_SAMPLE", index=False)
    sfy(pd.concat(newly, ignore_index=True) if newly else pd.DataFrame()).to_excel(xw, sheet_name="NEWLY_DETECTED", index=False)
    sfy(sample(missed[["label", "payload_kind", "is_charcode", "uri", "payload_raw", "text_v19_full"]], args.max_examples)
        ).to_excel(xw, sheet_name="MISSED_EVERYWHERE", index=False)
    (pd.concat(top, ignore_index=True) if top else pd.DataFrame()).to_excel(xw, sheet_name="TOP_RULES", index=False)
    pd.DataFrame(used).to_excel(xw, sheet_name="COLUMNS_USED", index=False)
    pd.DataFrame([dict(parameter=k, value=str(v)) for k, v in vars(args).items()]).to_excel(xw, sheet_name="PARAMETERS", index=False)

sha = lambda p: hashlib.sha256(open(p, "rb").read()).hexdigest()
outs = [OUT / "toniot_ablation_report.xlsx", OUT / "toniot_screened_clean.parquet", OUT / "toniot_screened_excluded.parquet"] + \
       sorted(OUT.glob("toniot_ablation_rows_pl*.parquet"))
json.dump(dict(created=datetime.datetime.now().isoformat(timespec="seconds"), image=args.image, paranoia_levels=PLS,
               screen_pl=args.screen_pl, conditions=CONDS, attack_rule=args.attack_rule, keep_charcode=args.keep_charcode,
               original_headers=args.original_headers, crs_filtered_attacks=(args.attack_rule != "none"),
               warning="attacks kept only if CRS confirms them: do not reuse these rows as an independent CRS benchmark"
                       if args.attack_rule != "none" else "", files=used, n_rows=len(rows),
               kept=CS[CS.decision == "kept"].set_index("label").rows.to_dict(),
               excluded=CS[CS.decision != "kept"].groupby("label").rows.sum().to_dict(),
               sha256={p.name: sha(p) for p in outs}), open(OUT / "toniot_ablation_manifest.json", "w"), indent=2)

print("\nTRANSITIONS (detection = blocked with attack-payload rule):")
if len(TR): print(TR[["PL", "step", "label", "detected_before", "detected_after", "newly_detected", "lost"]].round(4).to_string(index=False))
print("\nCLEANED VARIANT:"); print(CS.round(4).to_string(index=False))
print(f"\n✓ Clean: {OUT/'toniot_screened_clean.parquet'}  |  excluded: {OUT/'toniot_screened_excluded.parquet'}"
      f"  |  report: {OUT/'toniot_ablation_report.xlsx'}")
