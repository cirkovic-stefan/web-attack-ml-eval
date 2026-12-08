#!/usr/bin/env python3
# ══════════════════════════════════════════════════════════════════════════════
#  CRS RECALL + FPR EXPORT v2  (PL1–PL4, isto pokretanje) — po izvoru i klasi
#  Provuče I napade I benigni kroz pravi OWASP CRS na svakom paranoia nivou.
#  Daje čistu tabelu: PL | Recall(napadi) | FPR(benigni) | Youden J | →ML
#  iz ISTOG merenja na ISTOM skupu (nema mešanja runova).
#
#  KORIŠĆENJE (ručno, preporučeno — Python ne mora da vidi Docker):
#    python3 crs_recall_fpr.py --data waf_dataset_D3_balanced.parquet --per-class 4000
#  ili automatski (ako sudo+DOCKER_HOST radi):
#    sudo -E DOCKER_HOST=unix:///var/run/docker.sock $(which python) \
#         crs_recall_fpr.py --data ... --auto
#
#  IZLAZ:
#    crs_recall_fpr.xlsx  — ZBIRNO (recall+FPR+Youden po PL) + propušteni + lažni pozitivi
#    crs_recall_fpr.csv   — ista zbirna tabela
#  v2: čuva izvor zapisa; FPR se računa i SAMO na benignim izvorima koje CRS nije
#      filtrirao u Fazi 0 (bez Zaker-a) → nema kružnosti; recall i FPR po izvoru i klasi;
#      FN/FP listovi imaju kolonu „izvor“; peta klasa se prijavljuje kao path_traversal.
# ══════════════════════════════════════════════════════════════════════════════
import argparse, subprocess, time, os, re
from concurrent.futures import ThreadPoolExecutor
import numpy as np, pandas as pd, requests
from requests.adapters import HTTPAdapter
from urllib3.util.retry import Retry

ap = argparse.ArgumentParser()
ap.add_argument("--data", default="waf_dataset_D2_deduped.parquet")
ap.add_argument("--url", default="http://localhost:8080/get")
ap.add_argument("--container", default="modsec-crs")
ap.add_argument("--backend", default="http://172.17.0.1:8081")
ap.add_argument("--image", default="owasp/modsecurity-crs@sha256:d5075e29201de332751b1a691186944ae0af1f4d9dda37275daa342d18117902")  # CRS 3.3.9, ref [5]
ap.add_argument("--per-class", type=int, default=None,
                help="uzoraka po klasi napada (None = sve). Benign se uzima "
                     "u istom obimu kao ukupan broj napada radi balansa.")
ap.add_argument("--benign-n", type=int, default=None,
                help="koliko benignih uzoraka (None = SVI benigni iz D2)")
ap.add_argument("--screened-sources", default="zaker,ton_iot,common_crawl",
                help="benigni izvori filtrirani CRS-om u Fazi 0 (isključuju se iz primarnog FPR-a)")
ap.add_argument("--workers", type=int, default=24)
ap.add_argument("--auto", action="store_true")
ap.add_argument("--pls", default="1,2,3,4")
ap.add_argument("--out", default="crs_recall_fpr.xlsx")
ap.add_argument("--max-examples", type=int, default=4000)
ap.add_argument("--check-only", action="store_true", help="samo proveri izvore/klase i izađi")
args = ap.parse_args()

ILLEGAL_XLSX = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f]")
def xlsx_safe(s):
    return ILLEGAL_XLSX.sub("\uFFFD", s) if isinstance(s, str) else s

ATTACK_CLASSES = ["xss", "sql_injection", "cmd_exec", "path_traversal"]
ALL_CLASSES = ["benign"] + ATTACK_CLASSES
SEED = 42

HEADERS = {
    "User-Agent": ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
                   "(KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36"),
    "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
    "Accept-Language": "en-US,en;q=0.9",
}

def make_session(pool):
    s = requests.Session()
    a = HTTPAdapter(pool_connections=pool, pool_maxsize=pool,
                    max_retries=Retry(total=2, backoff_factor=0.2,
                                      status_forcelist=[502, 503, 504]))
    s.mount("http://", a); s.mount("https://", a)
    s.headers.update(HEADERS)
    return s

SESSION = make_session(args.workers)

def crs_restart(pl):
    subprocess.run(["docker", "rm", "-f", args.container], capture_output=True)
    r = subprocess.run(["docker", "run", "-d", "--name", args.container,
                        "-p", "8080:8080", "-e", f"BACKEND={args.backend}",
                        "-e", f"BLOCKING_PARANOIA={pl}", "-e", f"DETECTION_PARANOIA={pl}",
                        "-e", "ANOMALY_INBOUND=5", args.image],
                       capture_output=True, text=True)
    if r.returncode:
        print(f"  ✗ docker run pao: {r.stderr[:200]}"); return False
    return True

def crs_wait(timeout=90):
    for _ in range(timeout):
        time.sleep(1)
        try:
            a = SESSION.get(args.url, params={"q": "hello"}, timeout=3)
            b = SESSION.get(args.url, params={"q": "<script>alert(1)</script>"}, timeout=3)
            if a.status_code == 200 and b.status_code == 403:
                return True
        except Exception:
            pass
    return False

def score_one(args_tuple):
    idx, text = args_tuple
    try:
        if len(text) <= 1500:
            r = SESSION.get(args.url, params={"q": text},
                            headers={"X-Sample-Id": str(idx)}, timeout=10)
        else:
            r = SESSION.post(args.url.replace("/get", "/post"), data={"q": text},
                             headers={"X-Sample-Id": str(idx)}, timeout=10)
        return idx, r.status_code
    except Exception:
        return idx, -1

def score_batch(texts, desc):
    n = len(texts)
    status = np.full(n, -1, dtype=np.int32)
    t0, done = time.time(), 0
    with ThreadPoolExecutor(max_workers=args.workers) as ex:
        for idx, st in ex.map(score_one, enumerate(texts), chunksize=32):
            status[idx] = st; done += 1
            if done % 5000 == 0 or done == n:
                el = time.time() - t0
                print(f"    {desc}: {done:,}/{n:,} ({done/max(el,1e-9):.0f} req/s)", flush=True)
    return status

# ── Učitaj podatke: I napadi I benigni ────────────────────────────────────────
print(f"Učitavam {args.data} ...")
df = pd.read_parquet(args.data)
assert "source" in df.columns, "parquet nema kolonu source — FPR po izvoru nije moguć"
n_raw = len(df)
df["label"] = df["label"].replace({"file_inclusion": "path_traversal", "lfi": "path_traversal"})
if "source" not in df.columns: df["source"] = "nepoznat"
SCREENED = {x.strip() for x in args.screened_sources.split(",") if x.strip()}
df["text"] = df["text"].fillna("").astype(str).str.strip()
print("Oznake pre filtera:\n" + df["label"].value_counts().to_string())
df = df[(df["text"].str.len() >= 3) & (df["label"].isin(ALL_CLASSES))].reset_index(drop=True)
print(f"Zadržano {len(df):,} od {n_raw:,} (izbačeno {n_raw-len(df):,})")
print("Izvor × klasa:\n" + pd.crosstab(df["source"], df["label"]).to_string())
_missing = SCREENED - set(df["source"].unique())
assert not _missing, f"screened izvori ne postoje u podacima: {_missing}; dostupni: {sorted(df['source'].unique())}"
if args.check_only:
    raise SystemExit("check-only: provera gotova")

# napadi
if args.per_class:
    attacks = pd.concat([df[df.label == c].sample(min(args.per_class, int((df.label == c).sum())),
                                                  random_state=SEED) for c in ATTACK_CLASSES],
                        ignore_index=True)
else:
    attacks = df[df.label.isin(ATTACK_CLASSES)].copy()

# benigni — podrazumevano isti obim kao ukupan broj napada (balansiran FPR/recall)
benign_pool = df[df.label == "benign"]
benign = benign_pool if not args.benign_n else benign_pool.sample(min(args.benign_n, len(benign_pool)), random_state=SEED)

# spoji u jedan skup, jedno skoriranje
eval_df = pd.concat([attacks, benign], ignore_index=True)
eval_df["is_attack"] = (eval_df["label"] != "benign").astype(int)
eval_df = eval_df.sample(frac=1, random_state=SEED).reset_index(drop=True)  # promešaj

_atk = eval_df["is_attack"].values.astype(bool)
print(f"Skup za evaluaciju: {len(eval_df):,}")
print(f"  napadi : {int(_atk.sum()):,}")
print(f"  benigni: {int((~_atk).sum()):,}")
print(pd.crosstab(eval_df["source"], eval_df["label"]).to_string())
_src = eval_df["source"].values
_unscr = (~_atk) & ~np.isin(_src, list(SCREENED))   # benigni koje CRS nije video u Fazi 0
print(f"  benigni za primarni FPR (bez {sorted(SCREENED)}): {int(_unscr.sum()):,}")
po_izvoru = []

PLS = [int(x) for x in args.pls.split(",")]
results = {}
summary_rows = []

for pl in PLS:
    print(f"\n{'='*60}\n  PARANOIA LEVEL {pl}\n{'='*60}")
    if args.auto:
        print(f"  Restartujem kontejner na PL{pl}...")
        if not crs_restart(pl):
            print(f"  Preskačem PL{pl}."); continue
        if not crs_wait():
            print(f"  ✗ CRS nije ozdravio na PL{pl}, preskačem."); continue
        print("  ✓ CRS spreman")
    else:
        input(f"  Restartuj kontejner na BLOCKING_PARANOIA={pl}, pa ENTER...")
        if not crs_wait(timeout=25):
            print("  ✗ CRS ne odgovara (benign≠200 ili xss≠403).")
            if input("  Nastavi ipak? [d/N] ").lower() != "d":
                continue

    st = score_batch(eval_df["text"].tolist(), f"PL{pl}")
    results[pl] = st
    _v, _c = np.unique(st, return_counts=True)
    print("  status kodovi:", dict(zip(_v.tolist(), _c.tolist())), flush=True)
    pd.DataFrame({"source": eval_df["source"], "label": eval_df["label"],
                  "text_sha256": eval_df["text"].map(lambda x: __import__("hashlib").sha256(x.encode()).hexdigest()),
                  "status": st}).to_parquet(args.out.replace(".xlsx", f"_PL{pl}_status.parquet"))
    if (st == -1).sum() or (~np.isin(st, [200, 403])).sum():
        print(f"  ⚠ {int((~np.isin(st,[200,403])).sum()):,} odgovora nije 200/403 — proveri pre korišćenja brojeva")
    blocked = (st == 403)

    # recall = blokirano među napadima ; FPR = blokirano među benignim
    recall = blocked[_atk].mean()
    fpr_all = blocked[~_atk].mean()
    fpr = blocked[_unscr].mean() if _unscr.any() else np.nan     # PRIMARNI FPR (bez kružnosti)
    youden = recall - fpr
    row = dict(PL=pl, napada=int(_atk.sum()), benignih_primarno=int(_unscr.sum()),
               recall=recall, fpr=fpr, youden_J=youden, fpr_svi_benigni=fpr_all,
               propusteno_napada=int((~blocked & _atk).sum()),
               lazno_blokirano_primarno=int((blocked & _unscr).sum()))
    for c in ATTACK_CLASSES:
        m = (eval_df["label"] == c).values
        row[f"recall_{c}"] = blocked[m].mean() if m.sum() else np.nan
    for src in sorted(set(_src[~_atk])):
        m = (~_atk) & (_src == src)
        row[f"fpr_{src}"] = blocked[m].mean()
    summary_rows.append(row)
    for (lab, src), idx in eval_df.groupby(["label", "source"]).indices.items():
        po_izvoru.append(dict(PL=pl, klasa=lab, izvor=src, n=len(idx),
                              blokirano=int(blocked[idx].sum()), udeo_blokirano=float(blocked[idx].mean())))
    print(f"  PL{pl}: recall={recall:.4f}  FPR(primarni)={fpr:.4f}  FPR(svi)={fpr_all:.4f}  Youden J={youden:.4f}")
    print("        FPR po izvoru: " + "  ".join(f"{k[4:]}={v:.4f}" for k, v in row.items() if k.startswith("fpr_") and k != "fpr_svi_benigni"))
    print(f"        propušteno napada={row['propusteno_napada']:,}  lažno blokirano (primarno)={row['lazno_blokirano_primarno']:,}")

# ── Izvoz ─────────────────────────────────────────────────────────────────────
summ = pd.DataFrame(summary_rows)
summ.to_csv(args.out.replace(".xlsx", ".csv"), index=False)

print(f"\nPišem {args.out} ...")
with pd.ExcelWriter(args.out, engine="openpyxl") as xw:
    # glavna tabela za rad — čiste kolone napred
    summ.to_excel(xw, sheet_name="ZBIRNO", index=False)
    pd.DataFrame(po_izvoru).to_excel(xw, sheet_name="PO_KLASI_I_IZVORU", index=False)

    # po PL: propušteni napadi (FN) + lažno blokirani benigni (FP)
    for pl in results:
        st = results[pl]; blocked = (st == 403)
        # FN — napadi koje CRS nije blokirao
        fn = eval_df[(~blocked) & _atk].copy()
        fn["text"] = fn["text"].map(xlsx_safe)
        fn = fn[["label", "source", "text"]].rename(columns={"label": "klasa", "source": "izvor", "text": "payload"})
        if len(fn) > args.max_examples:
            fn = fn.groupby("klasa", group_keys=False).apply(
                lambda g: g.sample(min(len(g), max(args.max_examples // 4, 1)), random_state=SEED))
        fn.to_excel(xw, sheet_name=f"PL{pl}_FN_napadi", index=False)

        # FP — benigni koje je CRS lažno blokirao
        fp = eval_df[blocked & ~_atk].copy()
        fp["text"] = fp["text"].map(xlsx_safe)
        fp = fp[["source", "text"]].rename(columns={"source": "izvor", "text": "benign_payload"})
        if len(fp) > args.max_examples:
            fp = fp.sample(args.max_examples, random_state=SEED)
        fp.to_excel(xw, sheet_name=f"PL{pl}_FP_benigni", index=False)

print(f"✓ Gotovo: {args.out}  +  {args.out.replace('.xlsx','.csv')}")
print("\nZBIRNA TABELA:")
if len(summ):
    cols = ["PL", "recall", "fpr", "fpr_svi_benigni", "youden_J"] + [c for c in summ.columns if c.startswith("recall_")]
    print(summ[cols].round(4).to_string(index=False))


                      
