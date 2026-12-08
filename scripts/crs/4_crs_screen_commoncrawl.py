#!/usr/bin/env python3
# ══════════════════════════════════════════════════════════════════════════════
#  CRS SCREENING ZA COMMON CRAWL (isti princip kao Faza 0 za Zaker)
#  Kroz pravi OWASP CRS šalje CEO originalni zahtev (putanja + query string,
#  tačno kako stoji u URL-u, bez ponovnog kodiranja; Host = originalni domen),
#  čita audit log da bi znao KOJA pravila su se aktivirala, klasifikuje odluke
#  kao u Tabeli 3 rada, čuva PREČIŠĆEN skup i pravi XLSX izveštaj.
#
#  KORIŠĆENJE
#   automatski (skripta sama pokreće kontejner na PL1 i čita docker logs):
#     python3 4_crs_screen_commoncrawl.py --auto
#   ručno (ti pokreneš kontejner komandom koju skripta ispiše; audit log iz fajla):
#     python3 4_crs_screen_commoncrawl.py --audit-log modsec_audit.json
#   brza proba:  --limit 2000
#
#  IZLAZ (--out-dir, podrazumevano data/benign_sources/commoncrawl/crs_screening/)
#   commoncrawl_crs_pl1_clean.parquet     ← PREČIŠĆEN skup (ide u notebook, CC_GLOB)
#   commoncrawl_crs_pl1_excluded.parquet  ← isključeni zapisi + razlog + pravila
#   commoncrawl_crs_pl1_decisions.parquet ← odluka za svaki zapis
#   commoncrawl_crs_pl1_report.xlsx       ← ZBIRNO, PO_FAMILIJI, TOP_PRAVILA, PO_DOMENU,
#                                           BLOKIRANI, UZORAK_ZA_RUCNU_PROVERU
#   commoncrawl_crs_pl1_manifest.json     ← parametri, brojevi, SHA-256 izlaza
# ══════════════════════════════════════════════════════════════════════════════
import argparse, glob, hashlib, http.client, json, os, re, subprocess, threading, time, datetime
from concurrent.futures import ThreadPoolExecutor
from urllib.parse import urlsplit
import numpy as np, pandas as pd

ap = argparse.ArgumentParser()
ap.add_argument("--data", default="data/benign_sources/commoncrawl/*.parquet", help="glob ulaznih parquet fajlova (kolona url)")
ap.add_argument("--out-dir", default="data/benign_sources/commoncrawl/crs_screening")
ap.add_argument("--crs-host", default="localhost")
ap.add_argument("--crs-port", type=int, default=8080)
ap.add_argument("--container", default="modsec-crs")
ap.add_argument("--backend", default="http://172.17.0.1:8081")
ap.add_argument("--image", default="owasp/modsecurity-crs:nginx@sha256:d5075e29201de332751b1a691186944ae0af1f4d9dda37275daa342d18117902",
                help="ista fiksirana slika kao za Zaker i CRS eksperiment (Dodatni S4)")
ap.add_argument("--pl", type=int, default=1, help="nivo paranoje za screening (Zaker: 1)")
ap.add_argument("--anomaly", type=int, default=5)
ap.add_argument("--workers", type=int, default=24)
ap.add_argument("--auto", action="store_true", help="skripta pokreće kontejner i čita docker logs")
ap.add_argument("--audit-log", default=None, help="ručni režim: putanja do JSON audit loga")
ap.add_argument("--yes", action="store_true", help="ručni režim bez pitanja (kontejner već radi)")
ap.add_argument("--limit", type=int, default=None, help="samo prvih N URL-ova (proba)")
ap.add_argument("--sample-per-family", type=int, default=33, help="uzorak za ručnu proveru po familiji (kao S2)")
ap.add_argument("--max-examples", type=int, default=5000)
ap.add_argument("--seed", type=int, default=42)
ap.add_argument("--keep-container", action="store_true", help="ne briši kontejner na kraju (za dijagnostiku)")
args = ap.parse_args()

OUT = args.out_dir.rstrip("/"); os.makedirs(OUT, exist_ok=True)
PFX = f"{OUT}/commoncrawl_crs_pl{args.pl}"
HEADERS = [("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36"),
           ("Accept", "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8"),
           ("Accept-Language", "en-US,en;q=0.9")]
ILLEGAL_XLSX = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f]")
xlsx_safe = lambda s: ILLEGAL_XLSX.sub("\uFFFD", s) if isinstance(s, str) else s

# familije CRS pravila, prioritet kao u Dodatnom S2 (skener > SQLi > XSS > RCE > PHP > LFI > protokol-napad)
FAMILIJE = [("913", "bezbednosni skener (913xxx)"), ("942", "SQL injekcija (942xxx)"), ("941", "XSS (941xxx)"),
            ("932", "udaljeno izvršavanje komandi (932xxx)"), ("933", "PHP injekcija (933xxx)"),
            ("930", "path traversal / LFI (930xxx)"), ("934", "generička injekcija (934xxx)"),
            ("943", "session fixation (943xxx)"), ("944", "Java napad (944xxx)"), ("921", "napad na HTTP protokol (921xxx)")]
PROTOKOL = ("920", "911")          # sprovođenje protokola / dozvoljeni metodi
NEBITNA = ("949", "959", "980", "901", "905")   # pragovi anomalije / inicijalizacija / korelacija

def familija(rule_ids):
    ids = [r for r in rule_ids if not r.startswith(NEBITNA)]
    for pfx, ime in FAMILIJE:
        if any(r.startswith(pfx) for r in ids): return ime
    if any(r.startswith(PROTOKOL) for r in ids): return "sprovođenje protokola (920xxx/911xxx)"
    return "pravilo nije zabeleženo" if not ids else "ostalo (" + ",".join(sorted(set(ids))[:3]) + ")"

# ── ulaz ──
fajlovi = sorted(f for f in glob.glob(args.data) if "crs_screening" in args.data or "crs_screening" not in f)
if not fajlovi: raise SystemExit(f"Nema ulaznih fajlova: {args.data}")
df = pd.concat([pd.read_parquet(f) for f in fajlovi], ignore_index=True).drop_duplicates("url").reset_index(drop=True)
if args.limit: df = df.head(args.limit).copy()

def cilj_i_host(u):
    """Originalni request-target (putanja + '?' + query, sirovo, bez fragmenta) i Host zaglavlje."""
    p = urlsplit(u)
    target = (p.path or "/") + (("?" + p.query) if p.query else "")
    if not target.startswith("/"): target = "/" + target
    return target, p.netloc.rsplit("@", 1)[-1]
df[["target", "host_hdr"]] = pd.DataFrame([cilj_i_host(u) for u in df.url], index=df.index)
if "host" not in df.columns: df["host"] = df.host_hdr.str.split(":").str[0].str.lower()
print(f"Ulaz: {len(df):,} jedinstvenih URL-ova sa {df.host.nunique():,} domena ({len(fajlovi)} fajl(ova))")

# ── slanje ──
_tl = threading.local()
def _conn():
    c = getattr(_tl, "c", None)
    if c is None: c = _tl.c = http.client.HTTPConnection(args.crs_host, args.crs_port, timeout=15)
    return c

def posalji(i, target, host, hdr_extra=True):
    for pokusaj in range(3):
        try:
            c = _conn()
            c.putrequest("GET", target, skip_host=True, skip_accept_encoding=True)   # target se šalje TAČNO kako jeste
            c.putheader("Host", host)
            for k, v in HEADERS: c.putheader(k, v)
            if hdr_extra: c.putheader("X-Sample-Id", str(i))
            c.endheaders()
            r = c.getresponse(); r.read()
            if (r.getheader("Connection") or "").lower() == "close": c.close(); _tl.c = None
            return r.status
        except (http.client.InvalidURL, ValueError, UnicodeEncodeError):
            return -2                                                    # zahtev se ne može formirati (kao „neparsabilna linija")
        except Exception:
            try: _tl.c.close()
            except Exception: pass
            _tl.c = None; time.sleep(0.2 * (pokusaj + 1))
    return -1                                                            # mrežna greška

def crs_zdrav(timeout=90):
    for _ in range(timeout):
        time.sleep(1)
        try:
            a = posalji(0, "/?q=hello", "localhost", False)
            b = posalji(0, "/?q=%3Cscript%3Ealert(1)%3C/script%3E", "localhost", False)
            if a not in (-1, -2, 403) and b == 403: return True
        except Exception: pass
    return False

def docker(*a): return subprocess.run(["docker", *a], capture_output=True, text=True)

DOCKER_RUN = ["run", "-d", "--name", args.container, "-p", f"{args.crs_port}:8080",
              "-e", f"BACKEND={args.backend}", "-e", f"BLOCKING_PARANOIA={args.pl}", "-e", f"DETECTION_PARANOIA={args.pl}",
              "-e", f"ANOMALY_INBOUND={args.anomaly}", "-e", "MODSEC_AUDIT_ENGINE=RelevantOnly",
              "-e", "MODSEC_AUDIT_LOG_FORMAT=JSON", "-e", "MODSEC_AUDIT_LOG_TYPE=Serial",
              "-e", "MODSEC_AUDIT_LOG=/dev/stdout", args.image]

t_start = datetime.datetime.now(datetime.timezone.utc)
if args.auto:
    docker("rm", "-f", args.container)
    r = docker(*DOCKER_RUN)
    if r.returncode: raise SystemExit(f"docker run nije uspeo: {r.stderr[:300]}")
    print(f"Kontejner pokrenut (PL{args.pl}, prag {args.anomaly}), čekam CRS ...")
else:
    print("RUČNI REŽIM — pokreni kontejner ovom komandom (audit log u JSON-u je potreban za pravila):\n  docker "
          + " ".join(DOCKER_RUN) + f"\n  posle skeniranja: docker logs {args.container} > modsec_audit.json  i prosledi --audit-log")
    if not args.yes: input("Kontejner radi? ENTER za nastavak ...")
if not crs_zdrav(): raise SystemExit("CRS ne odgovara očekivano (benigni ≠ prolaz ili XSS ≠ 403)")
print("✓ CRS spreman (benigni prolazi, XSS → 403)")

t_scan = datetime.datetime.now(datetime.timezone.utc)
status = np.full(len(df), -1, dtype=np.int32); t0 = time.time(); done = 0
with ThreadPoolExecutor(max_workers=args.workers) as ex:
    for i, st in zip(range(len(df)), ex.map(lambda a: posalji(*a), zip(range(len(df)), df.target, df.host_hdr), chunksize=64)):
        status[i] = st; done += 1
        if done % 10000 == 0 or done == len(df):
            print(f"  {done:,}/{len(df):,}  ({done/max(time.time()-t0,1e-9):.0f} req/s)", flush=True)
df["status"] = status

# ── audit log → pravila po zapisu ──
RX_ID    = re.compile(r'\[id "(\d+)"\]')
RX_REQ   = re.compile(r'request: "(?:GET|POST|HEAD) (.*?) HTTP/[\d.]+"')
RX_HOST  = re.compile(r'host: "([^"]*)"')
RX_SCORE = re.compile(r"Total Score: (\d+)")
KLJUC = {(t, h): i for i, (t, h) in enumerate(zip(df.target, df.host_hdr))}

def citaj_audit(linije):
    """Prihvata (a) ModSecurity JSON audit log i (b) nginx error log sa ModSecurity porukama."""
    pravila, skor, n_json, n_err = {}, {}, 0, 0
    for ln in linije:
        ln = ln.strip()
        if ln.startswith("{"):                                            # (a) JSON audit
            try: tx = json.loads(ln).get("transaction", {})
            except Exception: continue
            h = {k.lower(): v for k, v in (tx.get("request", {}).get("headers") or {}).items()}
            sid = h.get("x-sample-id")
            if sid is None or not str(sid).isdigit(): continue
            sid = int(sid); n_json += 1
            for m in tx.get("messages", []) or []:
                rid = str((m.get("details") or {}).get("ruleId", "")).strip()
                if rid: pravila.setdefault(sid, []).append(rid)
                mm = RX_SCORE.search(m.get("message", "") or "")
                if mm: skor[sid] = max(skor.get(sid, 0), int(mm.group(1)))
        elif "ModSecurity" in ln and '[id "' in ln:                       # (b) nginx error log
            rq, hs = RX_REQ.search(ln), RX_HOST.search(ln)
            if not rq: continue
            sid = KLJUC.get((rq.group(1), hs.group(1) if hs else None))
            if sid is None: continue
            n_err += 1
            pravila.setdefault(sid, []).extend(RX_ID.findall(ln))
            mm = RX_SCORE.search(ln)
            if mm: skor[sid] = max(skor.get(sid, 0), int(mm.group(1)))
    print(f"Log: {len(linije):,} linija | JSON audit zapisa: {n_json:,} | ModSecurity linija iz error loga: {n_err:,}")
    return pravila, skor

if args.auto:
    time.sleep(2)
    _r = docker("logs", "--since", t_scan.strftime("%Y-%m-%dT%H:%M:%SZ"), args.container)
    linije = _r.stdout.splitlines() + _r.stderr.splitlines()          # nginx error log ide na stderr
elif args.audit_log and os.path.exists(args.audit_log):
    linije = open(args.audit_log, encoding="utf-8", errors="ignore").read().splitlines()
else:
    linije = []; print("⚠ Audit log nije dostupan — pravila neće biti zabeležena (kolona rule_ids prazna).")
PR, SK = citaj_audit(linije)
df["rule_ids"] = [",".join(sorted(set(r for r in PR.get(i, []) if not r.startswith(NEBITNA)))) for i in range(len(df))]
df["anomaly_score"] = [SK.get(i, np.nan) for i in range(len(df))]
df["family"] = [familija(PR.get(i, [])) if (PR.get(i) or df.status.iat[i] == 403) else "" for i in range(len(df))]
print(f"Pravila pronađena za {len(PR):,} zapisa")
if not PR and (df.status == 403).any():
    print("⚠ Ima blokiranih, ali nijedno pravilo nije pročitano. Prvih 5 linija loga sa 'ModSecurity' ili '{':")
    for ln in [l for l in linije if "ModSecurity" in l or l.lstrip().startswith("{")][:5]: print("   ", ln[:300])
    print(f"   Proveri: docker exec {args.container} env | grep MODSEC ;  docker exec {args.container} ls -la /var/log/")

# ── odluke (kao Tabela 3) ──
def odluka(st, ids, fam):
    rule = [r for r in ids.split(",") if r]
    if st == -2: return "neparsabilan zahtev", False
    if st == -1: return "mrežna greška (bez odgovora)", False
    if any(r.startswith("913") for r in rule): return "potpis bezbednosnog skenera (913xxx)", False
    if st == 403:
        if not rule: return "blokirano, pravilo nije zabeleženo", False
        if fam.startswith("sprovođenje protokola"): return "blokirano pravilom protokola", False
        return "blokirano pravilom napada", False
    if st in (400, 414) and not rule: return "odbijeno od nginx-a pre CRS-a (400/414)", False
    if rule: return "samo pravilo ispod praga (zadržano)", True
    if st >= 500: return "prošlo inspekciju, greška backend-a", True
    return "nijedno pravilo nije podudareno", True
dec = [odluka(s, r, f) for s, r, f in zip(df.status, df.rule_ids, df.family)]
df["decision"] = [d for d, _ in dec]; df["retained"] = [k for _, k in dec]

# ── izlazi ──
cols_in = [c for c in df.columns if c not in ("target", "host_hdr", "status", "rule_ids", "anomaly_score", "family", "decision", "retained")]
clean = df[df.retained][cols_in].reset_index(drop=True)
excl = df[~df.retained].reset_index(drop=True)
clean.to_parquet(f"{PFX}_clean.parquet", index=False)
excl.to_parquet(f"{PFX}_excluded.parquet", index=False)
df.drop(columns=["host_hdr"]).to_parquet(f"{PFX}_decisions.parquet", index=False)

zb = (df.groupby(["decision", "retained"]).size().rename("zapisa").reset_index()
        .assign(udeo=lambda x: x.zapisa / len(df)).sort_values("zapisa", ascending=False))
zb = pd.concat([zb, pd.DataFrame([dict(decision="UKUPNO isključeno", retained=False, zapisa=len(excl), udeo=len(excl)/len(df)),
                                  dict(decision="UKUPNO zadržano", retained=True, zapisa=len(clean), udeo=len(clean)/len(df))])])
blk = df[df.status == 403]
pf = (blk.groupby("family").agg(zapisa=("url", "size"), domena=("host", "nunique"))
         .assign(udeo_blokiranih=lambda x: x.zapisa / max(len(blk), 1)).sort_values("zapisa", ascending=False).reset_index())
ex = df[df.rule_ids != ""].assign(rule=lambda x: x.rule_ids.str.split(",")).explode("rule")
tp = (ex.groupby("rule").agg(zapisa=("url", "size"), blokirano=("status", lambda s: int((s == 403).sum())),
                             primer=("url", "first")).sort_values("zapisa", ascending=False).reset_index()) if len(ex) else pd.DataFrame()
pd_ = (excl.groupby("host").agg(iskljuceno=("url", "size"), familije=("family", lambda s: ", ".join(sorted(set(s) - {""}))))
           .sort_values("iskljuceno", ascending=False).head(500).reset_index())
_e = excl[excl.family != ""]
uz = pd.concat([g.sample(min(len(g), args.sample_per_family), random_state=args.seed) for _, g in _e.groupby("family")]
               ) if len(_e) else _e
uz = uz[["family", "decision", "rule_ids", "anomaly_score", "host", "url"]].assign(rucna_oznaka="", komentar="")

with pd.ExcelWriter(f"{PFX}_report.xlsx", engine="openpyxl") as xw:
    zb.to_excel(xw, sheet_name="ZBIRNO", index=False)
    pf.to_excel(xw, sheet_name="PO_FAMILIJI", index=False)
    if len(tp): tp.assign(primer=tp.primer.map(xlsx_safe)).to_excel(xw, sheet_name="TOP_PRAVILA", index=False)
    pd_.to_excel(xw, sheet_name="PO_DOMENU", index=False)
    b = excl[["decision", "family", "rule_ids", "anomaly_score", "status", "host", "url"]]
    if len(b) > args.max_examples: b = b.sample(args.max_examples, random_state=args.seed)
    b.assign(url=b.url.map(xlsx_safe)).to_excel(xw, sheet_name="ISKLJUCENI", index=False)
    uz.assign(url=uz.url.map(xlsx_safe)).to_excel(xw, sheet_name="UZORAK_ZA_RUCNU_PROVERU", index=False)
    pd.DataFrame([dict(parametar=k, vrednost=str(v)) for k, v in vars(args).items()]).to_excel(xw, sheet_name="PARAMETRI", index=False)

sha = lambda p: hashlib.sha256(open(p, "rb").read()).hexdigest()
man = dict(created=datetime.datetime.now().isoformat(timespec="seconds"), input_files=[os.path.basename(f) for f in fajlovi],
           image=args.image, paranoia_level=args.pl, anomaly_inbound=args.anomaly, request="GET, originalni target (putanja+query), Host=originalni domen",
           n_input=len(df), n_retained=len(clean), n_excluded=len(excl), n_with_rules=len(PR),
           decisions=df.decision.value_counts().to_dict(),
           sha256={os.path.basename(p): sha(p) for p in [f"{PFX}_clean.parquet", f"{PFX}_excluded.parquet", f"{PFX}_decisions.parquet"]})
json.dump(man, open(f"{PFX}_manifest.json", "w"), indent=2, ensure_ascii=False)

print("\n" + zb.to_string(index=False, formatters={"udeo": "{:.4%}".format}))
if len(pf): print("\nBLOKIRANO PO FAMILIJI:\n" + pf.to_string(index=False))
print(f"\n✓ Prečišćeno: {len(clean):,} / {len(df):,} → {PFX}_clean.parquet")
print(f"✓ Izveštaj:   {PFX}_report.xlsx   |  manifest: {PFX}_manifest.json")
print(f"→ U notebook-u postavi: CC_GLOB = \"{PFX}_clean.parquet\"")
if args.auto and not args.keep_container: docker("rm", "-f", args.container)
