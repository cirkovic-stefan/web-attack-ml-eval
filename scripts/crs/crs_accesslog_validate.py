#!/usr/bin/env python3
# ══════════════════════════════════════════════════════════════════════════════
#  CRS VALIDACIJA ORIGINALNOG access.log-a (Zaker, nginx/Apache combined format)
#
#  Šta radi (bolje od crs_fn_export.py):
#   • šalje ORIGINALNI zahtev iz loga: pravu metodu, sirovi URI (bez re-enkodovanja),
#     User-Agent i Referer iz loga — ne pakuje payload u ?q=
#   • pored statusa (403/200) beleži POTPIS: ID-jeve CRS pravila koja su okinula,
#     njihovu kategoriju i aproksimativni anomaly skor — i za zahteve koji su PROŠLI
#   • razlikuje blokadu zbog napadačkog pravila (941/942/930/932…) od blokade
#     zbog protokolskih pravila (920/921) — samo prvo je „liči na napad“
#   • identični zahtevi (metoda+URI+UA+Referer) šalju se jednom (CRS je deterministički)
#   • nastavlja posle prekida (rezultati po delovima), beleži image digest za rad
#   • opciono: poredi sa starim regex validatorom (validacija.py) → unakrsna tabela + κ
#   • opciono: stratifikovan uzorak po odluci → ulaz za E1 human audit
#
#  PRIPREMA (jednom):
#    mkdir -p crs_audit && chmod 777 crs_audit
#
#  POKRETANJE (sve automatski: backend + kontejner na PL1):
#    sudo -E DOCKER_HOST=unix:///var/run/docker.sock $(which python) crs_accesslog_validate.py \
#        --log DATA/benign/access.log/access.log --auto --serve-backend \
#        --compare-validator --e1-sample 300
#
#  Brza proba na prvih 20k redova:   dodaj  --limit 20000 --out crs_proba
#
#  IZLAZ (u --out folderu):
#    lines.parquet          — jedan red po liniji loga: key_id, status iz loga, odluka, stari validator
#    keys.parquet           — jedan red po jedinstvenom zahtevu: CRS status, pravila, kategorije, skor, odluka
#    summary_decisions.csv  — broj po odluci
#    summary_rules.csv      — najčešća pravila (ID, kategorija, poruka, broj)
#    compare_validator.csv  — stari regex validator × CRS odluka (ako --compare-validator)
#    e1_sample.csv          — stratifikovan uzorak za ljudsku anotaciju (ako --e1-sample)
#    run_meta.json          — image digest, PL, argumenti, vreme, brojevi (za Q0 / rad)
# ══════════════════════════════════════════════════════════════════════════════
import argparse, hashlib, http.client, json, os, re, subprocess, sys, threading, time
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import numpy as np, pandas as pd
from array import array

ap = argparse.ArgumentParser()
ap.add_argument("--log", required=True, help="originalni access.log (combined format)")
ap.add_argument("--out", default="crs_accesslog_PL1")
ap.add_argument("--crs-host", default="127.0.0.1"); ap.add_argument("--crs-port", type=int, default=8080)
ap.add_argument("--backend", default="http://172.17.0.1:8081", help="backend iza CRS-a (vidi --serve-backend)")
ap.add_argument("--serve-backend", action="store_true", help="pokreni ugrađeni backend (200 za sve) na :8081")
ap.add_argument("--backend-port", type=int, default=8081)
ap.add_argument("--container", default="modsec-crs-accesslog")
ap.add_argument("--image", default="owasp/modsecurity-crs:nginx")
ap.add_argument("--auto", action="store_true", help="sam podiže Docker kontejner")
ap.add_argument("--pl", type=int, default=1, help="BLOCKING_PARANOIA (filtriranje: 1)")
ap.add_argument("--detection-pl", type=int, default=None,
                help="DETECTION_PARANOIA ≥ pl: pravila višeg PL se beleže, ali NE utiču na blokadu (opciono)")
ap.add_argument("--anomaly", type=int, default=5)
ap.add_argument("--audit-dir", default="crs_audit", help="host folder montiran kao /var/log/modsec")
ap.add_argument("--host-header", default="localhost")
ap.add_argument("--accept", default="*/*", help="Accept zaglavlje (access.log ga ne beleži)")
ap.add_argument("--workers", type=int, default=32)
ap.add_argument("--chunk", type=int, default=200_000, help="jedinstvenih zahteva po delu (resume)")
ap.add_argument("--limit", type=int, default=None, help="samo prvih N linija (proba)")
ap.add_argument("--compare-validator", action="store_true", help="poredi sa validacija.py (mora biti u istom folderu)")
ap.add_argument("--e1-sample", type=int, default=0, help="uzorak po odluci za E1 (0 = ne pravi)")
ap.add_argument("--seed", type=int, default=42)
ap.add_argument("--recheck", action="store_true",
                help="ponovo pošalji samo zahteve sa 502/400/414/greškom ili 403 bez zabeleženog pravila, u postojećim delovima")
args = ap.parse_args()
DET_PL = args.detection_pl or args.pl
os.makedirs(args.out, exist_ok=True)
PARTS = os.path.join(args.out, "parts"); os.makedirs(PARTS, exist_ok=True)
AUDIT_FILE = os.path.join(args.audit_dir, "audit.log")

# ── 1. PARSIRANJE LOGA ────────────────────────────────────────────────────────
# Robusnije od convert_access_log.py: escape-ovani navodnici, HTTP/2, razmaci u URI-ju,
# a neparsabilni redovi se NE gube nego se beleže kao odluka 'unparsable'.
Q = r'"((?:[^"\\]|\\.)*)"'
LINE_RE = re.compile(r'^(\S+) \S+ \S+ \[([^\]]+)\] ' + Q + r' (\d{3}|-) (\S+) ' + Q + r' ' + Q)
REQ_RE = re.compile(r'^([A-Za-z]{1,16}) +(\S.*?)(?: +HTTP/[0-9.]+)?$')
ESC_RE = re.compile(rb'\\x([0-9A-Fa-f]{2})|\\(["\\])')

def unescape(s):
    """nginx/Apache upisuju bajtove kao \\xHH i navodnik kao \\" — vrati originalne bajtove."""
    b = s.encode("utf-8", "surrogateescape")
    return ESC_RE.sub(lambda m: bytes([int(m.group(1), 16)]) if m.group(1) else m.group(2), b)

def to_target(raw):
    """Request-target za http.client: bajtove ≤0x20, ≥0x7F percent-enkoduje (http.client inače odbija);
    sve ostalo ostaje bajt-za-bajt. Vraća (target, izmenjen?)."""
    out, mod = [], False
    for c in raw:
        if c <= 0x20 or c >= 0x7F: out.append("%%%02X" % c); mod = True
        else: out.append(chr(c))
    t = "".join(out) or "/"
    return t, mod

def clean_hdr(b):
    b = b.replace(b"\r", b"").replace(b"\n", b"")
    return None if b in (b"", b"-") else b

def parse_log(path, limit=None, validator=None):
    """Štedljivo po memoriji (~3–4 GB za 10M linija):
       • po liniji se čuva samo key_id (int32) i status iz loga (int16) — tekst se NE drži u RAM-u
       • User-Agent i Referer se internuju (u logu ima malo različitih vrednosti)
       • ključ jedinstvenog zahteva je 8-bajtni int (verovatnoća kolizije za 10M zahteva ~1e-6)
       • stari validator se računa jednom po jedinstvenom zahtevu, ne po liniji"""
    keys, uniq, pool = {}, [], {}
    key_ids, log_st, old_by_key = array("i"), array("h"), array("b")
    def intern(b):
        if b is None: return None
        x = pool.get(b)
        if x is None: pool[b] = b; x = b
        return x
    with open(path, "r", encoding="utf-8", errors="surrogateescape") as f:
        for ln, line in enumerate(f, 1):
            if limit and ln > limit: break
            m = LINE_RE.match(line.rstrip("\r\n"))
            r = REQ_RE.match(m.group(3)) if m else None
            if not r:
                key_ids.append(-1); log_st.append(-1); continue
            method = sys.intern(r.group(1).upper())
            target, mod = to_target(unescape(r.group(2)))
            ua, ref = intern(clean_hdr(unescape(m.group(7)))), intern(clean_hdr(unescape(m.group(6))))
            dg = int.from_bytes(hashlib.blake2b(b"\0".join([method.encode(), target.encode(), ua or b"", ref or b""]),
                                                digest_size=8).digest(), "little")
            kid = keys.get(dg)
            if kid is None:
                kid = len(uniq); keys[dg] = kid; uniq.append((method, target, ua, ref, mod))
                if validator is not None:
                    old_by_key.append(OLD_CODE[validator.get_detected_label({"uri": r.group(2), "user_agent": m.group(7)})])
            key_ids.append(kid); log_st.append(int(m.group(4)) if m.group(4).isdigit() else -1)
            if ln % 1_000_000 == 0: print(f"  parsirano {ln:,} linija | jedinstvenih zahteva {len(uniq):,}", flush=True)
    del keys
    return (np.frombuffer(key_ids, dtype=np.int32).copy(), np.frombuffer(log_st, dtype=np.int16).copy(),
            uniq, np.frombuffer(old_by_key, dtype=np.int8).copy() if validator is not None else None)

OLD_LABELS = ["benign", "xss", "sql_injection"]
OLD_CODE = {k: i for i, k in enumerate(OLD_LABELS)}

def reread_lines(path, wanted):
    """Drugi prolaz kroz log: vrati originalne redove samo za tražene brojeve linija (za E1 uzorak)."""
    wanted, out = set(int(x) for x in wanted), {}
    with open(path, "r", encoding="utf-8", errors="surrogateescape") as f:
        for ln, line in enumerate(f, 1):
            if ln in wanted:
                out[ln] = line.rstrip("\r\n")
                if len(out) == len(wanted): break
    return out

# ── 2. UGRAĐENI BACKEND (200 za svaku metodu/putanju) ─────────────────────────
class OkHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    def _ok(self):
        n = int(self.headers.get("Content-Length") or 0)
        if n: self.rfile.read(n)
        self.send_response(200); self.send_header("Content-Length", "2"); self.end_headers()
        if self.command != "HEAD": self.wfile.write(b"ok")
    def log_message(self, *a): pass
for _m in ["GET", "POST", "HEAD", "PUT", "DELETE", "OPTIONS", "PATCH", "PROPFIND", "TRACE", "CONNECT"]:
    setattr(OkHandler, "do_" + _m, OkHandler._ok)

class OkServer(ThreadingHTTPServer):
    request_queue_size = 1024          # podrazumevano 5 → pod opterećenjem nginx dobija 502
    daemon_threads = True
    def handle_error(self, request, client_address):
        import sys as _s
        if isinstance(_s.exc_info()[1], (BrokenPipeError, ConnectionResetError)): return
        super().handle_error(request, client_address)

def start_backend(port):
    srv = OkServer(("0.0.0.0", port), OkHandler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    print(f"  backend sluša na 0.0.0.0:{port}")

# ── 3. DOCKER / CRS ───────────────────────────────────────────────────────────
def docker(*a):
    try: return subprocess.run(["docker", *a], capture_output=True, text=True)
    except FileNotFoundError: return subprocess.CompletedProcess(a, 127, "", "docker nije pronađen")

def crs_start():
    docker("rm", "-f", args.container)
    r = docker("run", "-d", "--name", args.container, "-p", f"{args.crs_port}:8080",
               "-v", f"{os.path.abspath(args.audit_dir)}:/var/log/modsec",
               "-e", f"BACKEND={args.backend}",
               "-e", f"BLOCKING_PARANOIA={args.pl}", "-e", f"DETECTION_PARANOIA={DET_PL}",
               "-e", f"ANOMALY_INBOUND={args.anomaly}",
               "-e", "MODSEC_AUDIT_ENGINE=RelevantOnly",      # loguje svaku transakciju sa okinutim pravilom
               "-e", "MODSEC_AUDIT_LOG_FORMAT=JSON", "-e", "MODSEC_AUDIT_LOG_TYPE=Serial",
               "-e", "MODSEC_AUDIT_LOG=/var/log/modsec/audit.log",
               "-e", "MODSEC_AUDIT_LOG_PARTS=ABHZ",            # bez tela odgovora → manji log
               args.image)
    if r.returncode: sys.exit(f"✗ docker run: {r.stderr[:300]}")

_tl = threading.local()
def _conn():
    c = getattr(_tl, "c", None)
    if c is None: c = _tl.c = http.client.HTTPConnection(args.crs_host, args.crs_port, timeout=15)
    return c

def send(kid, method, target, ua, ref):
    for attempt in (0, 1):
        try:
            c = _conn()
            c.putrequest(method, target, skip_host=True, skip_accept_encoding=True)
            c.putheader("Host", args.host_header); c.putheader("Accept", args.accept)
            if ua:  c.putheader("User-Agent", ua)
            if ref: c.putheader("Referer", ref)
            c.putheader("X-Sample-Id", str(kid))
            if method in ("POST", "PUT", "PATCH"): c.putheader("Content-Length", "0")
            c.endheaders()
            r = c.getresponse(); r.read()
            if r.getheader("Connection", "").lower() == "close": c.close(); _tl.c = None
            return r.status
        except Exception:
            try: _tl.c.close()
            except Exception: pass
            _tl.c = None
            if attempt: return -1

def crs_wait(timeout=120):
    for _ in range(timeout):
        time.sleep(1)
        if send(-1, "GET", "/?q=hello", b"Mozilla/5.0", None) == 200 and \
           send(-2, "GET", "/?q=%3Cscript%3Ealert(1)%3C/script%3E", b"Mozilla/5.0", None) == 403:
            return True
    return False

# ── 4. AUDIT LOG → POTPISI ────────────────────────────────────────────────────
SEV_SCORE = {"2": 5, "3": 4, "4": 3, "5": 2, "CRITICAL": 5, "ERROR": 4, "WARNING": 3, "NOTICE": 2}
IGNORE = {"901", "905", "949", "959", "980", "999"}          # inicijalizacija / evaluacija / korelacija
CAT = {"930": "lfi", "931": "rfi", "932": "rce", "933": "php", "934": "generic", "941": "xss",
       "942": "sqli", "943": "session", "944": "java", "913": "scanner", "920": "protocol",
       "921": "protocol_attack", "911": "method", "922": "multipart"}
ATTACK_CATS = {"lfi", "rfi", "rce", "php", "generic", "xss", "sqli", "session", "java", "protocol_attack"}
RULE_MSG = {}
MSG_FILE = os.path.join(args.out, "rule_messages.json")
if os.path.exists(MSG_FILE): RULE_MSG.update(json.load(open(MSG_FILE)))

def read_audit(offset):
    """Čita audit log od offset-a; vraća ({key_id: (rule_ids, kategorije, skor)}, novi offset)."""
    out = {}
    if not os.path.exists(AUDIT_FILE): return out, offset
    with open(AUDIT_FILE, "rb") as f:
        f.seek(offset)
        for raw in f:
            try: obj = json.loads(raw)
            except Exception: continue
            tx = obj.get("transaction", obj)
            hdr = {k.lower(): v for k, v in (tx.get("request", {}).get("headers", {}) or {}).items()}
            try: kid = int(hdr.get("x-sample-id", ""))
            except ValueError: continue
            ids, cats, score = [], set(), 0
            for m in tx.get("messages", []) or []:
                d = m.get("details", {}) or {}
                rid = str(d.get("ruleId", ""))
                if not rid or rid[:3] in IGNORE: continue
                ids.append(rid); cats.add(CAT.get(rid[:3], "other_" + rid[:3]))
                score += SEV_SCORE.get(str(d.get("severity", "")).upper(), 0)
                RULE_MSG.setdefault(rid, m.get("message", "")[:120])
            if ids: out[kid] = (";".join(sorted(set(ids))), ";".join(sorted(cats)), score)
        offset = f.tell()
    return out, offset

def decide(status, cats):
    """Inbound blokada se dešava PRE prosleđivanja backend-u, pa 502 (greška backend-a) znači
    da CRS zahtev NIJE blokirao — takvi se vode zasebno (*_502) i treba ih ponovo proveriti."""
    c = set(cats.split(";")) if cats else set()
    if c & ATTACK_CATS:
        if status == 403: return "blocked_attack"
        return "signature_not_blocked" if status in (200, 502) else "proxy_error"
    if "scanner" in c: return "scanner_ua"                      # 913xxx: bezbednosni skener, blokiran ili ne
    if status == 403: return "blocked_other" if c else "blocked_unlogged"
    if status == 200: return "protocol_only" if c else "clean"
    if status == 502: return "protocol_only_502" if c else "clean_502"
    return "proxy_error"

# ── 5. GLAVNI TOK ─────────────────────────────────────────────────────────────
t_start = time.time()
validator = None
if args.compare_validator:
    import validacija as validator
print(f"Parsiram {args.log} ...")
key_ids, log_st, uniq, old_by_key = parse_log(args.log, args.limit, validator)
n_lines = len(key_ids); n_unp = int((key_ids < 0).sum())
print(f"Linija: {n_lines:,} | neparsabilnih: {n_unp:,} | jedinstvenih zahteva: {len(uniq):,} "
      f"| URI izmenjen (percent-enk. kontrolnih/non-ASCII bajtova): {sum(u[4] for u in uniq):,}")

if args.serve_backend: start_backend(args.backend_port)
os.makedirs(args.audit_dir, exist_ok=True)
if args.auto:
    print(f"Podižem CRS (blocking PL{args.pl}, detection PL{DET_PL}, anomaly {args.anomaly}) ...")
    crs_start()
else:
    input(f"Pokreni kontejner sa BLOCKING_PARANOIA={args.pl}, DETECTION_PARANOIA={DET_PL}, "
          f"audit log JSON u {args.audit_dir}/audit.log, pa ENTER...")
if not crs_wait(): sys.exit("✗ CRS ne odgovara (benign≠200 ili XSS≠403). Proveri backend i kontejner.")
print("✓ CRS spreman")

digest = docker("image", "inspect", "--format", "{{json .RepoDigests}}", args.image).stdout.strip()
n_chunks = (len(uniq) + args.chunk - 1) // args.chunk
for ci in range(n_chunks):
    part = os.path.join(PARTS, f"part_{ci:04d}.parquet")
    if os.path.exists(part): print(f"  deo {ci+1}/{n_chunks}: već urađen"); continue
    lo, hi = ci * args.chunk, min((ci + 1) * args.chunk, len(uniq))
    if os.path.exists(AUDIT_FILE): open(AUDIT_FILE, "w").close()   # prazan audit log za ovaj deo
    t0 = time.time()
    with ThreadPoolExecutor(max_workers=args.workers) as ex:
        st = list(ex.map(lambda k: send(k, *uniq[k][:4]), range(lo, hi), chunksize=64))
    time.sleep(2)                                                   # nginx dopiše poslednje transakcije
    sig, _ = read_audit(0)
    rid = [sig.get(k, ("", "", 0)) for k in range(lo, hi)]
    df = pd.DataFrame({"key_id": np.arange(lo, hi, dtype=np.int32), "crs_status": np.array(st, dtype=np.int16),
                       "rule_ids": [r[0] for r in rid], "categories": [r[1] for r in rid],
                       "score": np.array([r[2] for r in rid], dtype=np.int16),
                       "uri_modified": [uniq[k][4] for k in range(lo, hi)]})
    df.to_parquet(part, index=False)
    json.dump(RULE_MSG, open(MSG_FILE, "w"))
    el = time.time() - t0
    print(f"  deo {ci+1}/{n_chunks}: {hi-lo:,} zahteva za {el:.0f}s ({(hi-lo)/max(el,1e-9):.0f} req/s) "
          f"| 403: {int((df.crs_status==403).sum()):,} | sa potpisom: {int((df.rule_ids!='').sum()):,} "
          f"| greške: {int((df.crs_status<0).sum()):,}", flush=True)
    del df, st, rid, sig

if args.recheck:
    def _bad(d): return d.crs_status.isin([502, 400, 414, -1]) | ((d.crs_status == 403) & (d.rule_ids == ""))
    tot_b = tot_a = 0
    for pf in sorted(os.listdir(PARTS)):
        path = os.path.join(PARTS, pf); d = pd.read_parquet(path); m = _bad(d)
        if not m.any(): continue
        ids = d.key_id[m].tolist(); tot_b += len(ids)
        if os.path.exists(AUDIT_FILE): open(AUDIT_FILE, "w").close()
        with ThreadPoolExecutor(max_workers=args.workers) as ex:
            st = list(ex.map(lambda k: send(k, *uniq[k][:4]), ids, chunksize=16))
        time.sleep(2); sig, _ = read_audit(0)
        d.loc[m, "crs_status"] = np.array(st, dtype=np.int16)
        d.loc[m, "rule_ids"] = [sig.get(k, ("", "", 0))[0] for k in ids]
        d.loc[m, "categories"] = [sig.get(k, ("", "", 0))[1] for k in ids]
        d.loc[m, "score"] = np.array([sig.get(k, ("", "", 0))[2] for k in ids], dtype=np.int16)
        d.to_parquet(path, index=False); json.dump(RULE_MSG, open(MSG_FILE, "w"))
        left = int(_bad(d).sum()); tot_a += left
        print(f"  recheck {pf}: {len(ids):,} ponovo poslato → i dalje problematično: {left:,}", flush=True)
    print(f"Recheck: {tot_b:,} zahteva ponovo poslato, ostalo problematično: {tot_a:,}")

# ── po ključu (jedinstvenom zahtevu) ──
keys_df = pd.concat([pd.read_parquet(os.path.join(PARTS, p)) for p in sorted(os.listdir(PARTS))], ignore_index=True)
keys_df = keys_df.sort_values("key_id").reset_index(drop=True)
assert len(keys_df) == len(uniq) and (keys_df.key_id.values == np.arange(len(uniq))).all(), "delovi ne pokrivaju sve ključeve"
DECISIONS = ["clean", "protocol_only", "scanner_ua", "signature_not_blocked", "blocked_attack", "blocked_other",
             "blocked_unlogged", "clean_502", "protocol_only_502", "proxy_error", "unparsable"]
DCODE = {d: i for i, d in enumerate(DECISIONS)}
key_dec = np.array([DCODE[decide(s_, c_)] for s_, c_ in zip(keys_df.crs_status, keys_df.categories)], dtype=np.int8)
keys_df["decision"] = pd.Categorical.from_codes(key_dec, DECISIONS)
keys_df["method"] = [u[0] for u in uniq]
keys_df["lines"] = np.bincount(key_ids[key_ids >= 0], minlength=len(uniq))
if old_by_key is not None: keys_df["old_validator"] = pd.Categorical.from_codes(old_by_key, OLD_LABELS)
keys_df.to_parquet(os.path.join(args.out, "keys.parquet"), index=False)
del uniq

# ── po liniji (samo brojevi, bez teksta) ──
line_dec = np.where(key_ids >= 0, key_dec[np.maximum(key_ids, 0)], DCODE["unparsable"]).astype(np.int8)
lines = pd.DataFrame({"line_no": np.arange(1, n_lines + 1, dtype=np.int32), "key_id": key_ids, "log_status": log_st,
                      "decision": pd.Categorical.from_codes(line_dec, DECISIONS)})
if old_by_key is not None:
    oc = np.where(key_ids >= 0, old_by_key[np.maximum(key_ids, 0)], -1).astype(np.int8)
    lines["old_validator"] = pd.Categorical.from_codes(oc, OLD_LABELS)          # -1 → NaN (neparsabilno)
lines.to_parquet(os.path.join(args.out, "lines.parquet"), index=False)

# ── 6. IZVEŠTAJI ──────────────────────────────────────────────────────────────
dec = lines.decision.value_counts().rename_axis("decision").reset_index(name="lines")
dec = dec[dec.lines > 0]; dec["pct"] = (dec.lines / n_lines * 100).round(4)
dec.to_csv(os.path.join(args.out, "summary_decisions.csv"), index=False)
print("\nODLUKE (po liniji loga):"); print(dec.to_string(index=False))

rc = Counter()
for ids, n in zip(keys_df.rule_ids.values, keys_df.lines.values):
    if ids:
        for r in ids.split(";"): rc[r] += int(n)
rules = pd.DataFrame([(r, CAT.get(r[:3], "other_" + r[:3]), RULE_MSG.get(r, ""), n) for r, n in rc.most_common()],
                     columns=["rule_id", "category", "message", "lines"])
rules.to_csv(os.path.join(args.out, "summary_rules.csv"), index=False)
print("\nNAJČEŠĆA PRAVILA:"); print(rules.head(20).to_string(index=False))

meta = dict(image=args.image, image_digest=digest, blocking_pl=args.pl, detection_pl=DET_PL,
            anomaly_inbound=args.anomaly, accept_header=args.accept, host_header=args.host_header,
            log=os.path.abspath(args.log), lines=n_lines, unparsable=n_unp, unique_requests=len(keys_df),
            decisions={str(d): int(n) for d, n in zip(dec.decision, dec.lines)},
            runtime_min=round((time.time()-t_start)/60, 1))

if old_by_key is not None:
    ct = pd.crosstab(lines.old_validator, lines.decision, margins=True)
    ct = ct.loc[:, (ct != 0).any(axis=0)]
    ct.to_csv(os.path.join(args.out, "compare_validator.csv"))
    print("\nSTARI REGEX VALIDATOR × CRS ODLUKA:"); print(ct.to_string())
    dstr = lines.decision.astype(str).values; ostr = lines.old_validator.astype(str).values
    ok = np.isin(dstr, ["clean", "protocol_only", "scanner_ua", "blocked_attack", "signature_not_blocked", "clean_502", "protocol_only_502"])
    a = ostr[ok] != "benign"
    b = np.isin(dstr[ok], ["blocked_attack", "signature_not_blocked"])
    del dstr, ostr
    po = (a == b).mean(); pe = a.mean() * b.mean() + (1 - a.mean()) * (1 - b.mean())
    kappa = (po - pe) / (1 - pe) if pe < 1 else float("nan")
    print(f"\nSlaganje (stari odbacio  vs  CRS napadački potpis): {po*100:.2f}% | Cohen κ = {kappa:.3f}")
    meta.update(agreement_pct=round(po*100, 3), cohen_kappa=round(float(kappa), 4),
                old_rejected=int(a.sum()), crs_attack=int(b.sum()), both=int((a & b).sum()))

if args.e1_sample:
    rng = np.random.RandomState(args.seed); pick = []
    strata = lines.decision.astype(str)
    if old_by_key is not None: strata = strata + " | old=" + lines.old_validator.astype(object).fillna("neparsabilno").astype(str)
    for s_, idx in lines.groupby(strata, observed=True).indices.items():
        if s_.startswith("proxy_error"): continue
        pick += list(rng.choice(idx, min(len(idx), args.e1_sample), replace=False))
    samp = lines.iloc[sorted(pick)].copy(); samp["stratum"] = strata.iloc[sorted(pick)].values
    raw = reread_lines(args.log, samp.line_no.values)
    samp["raw_line"] = samp.line_no.map(raw)
    samp = samp.merge(keys_df[["key_id", "rule_ids", "categories"]], on="key_id", how="left")
    samp[["line_no", "stratum", "rule_ids", "categories", "raw_line"]].to_csv(os.path.join(args.out, "e1_sample.csv"), index=False)
    print(f"\nE1 uzorak: {len(samp):,} redova u {samp.stratum.nunique()} strata → e1_sample.csv "
          f"(za annotatore sakrij kolone stratum/rule_ids/categories)")

json.dump(meta, open(os.path.join(args.out, "run_meta.json"), "w"), indent=2, default=str)
print(f"\n✓ Gotovo za {(time.time()-t_start)/60:.1f} min → {args.out}/")
