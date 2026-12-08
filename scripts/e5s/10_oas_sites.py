#!/usr/bin/env python3
# ══════════════════════════════════════════════════════════════════════════════════
#  10_oas_sites.py — site (web host) of every OpenAppSec benign record of D2 / D2-CC
#
#  OpenAppSec legitimate traffic: 692 recordings (JSON files) of real web sites (docs.openappsec.io)
#  (openappsec/Legitimate/browsing_<site>.json; categories in oas_site_categories.csv, from the
#  waf-comparison-project repository). D2 keeps only the text, so the site is recovered here:
#     site = recording name merged in two stages (canonical_sites + merge_site), category = from the CSV
#  The raw text is passed through the same steps as the pipeline (OpenAppSec extraction,
#  char-code + iterative URL decoding, whitespace collapsing, 512-char cap) and matched to D2
#  by the normalized MD5 key used everywhere in the evaluation notebook.
#
#  USAGE
#    python3 10_oas_sites.py --oas-dir data/raw/openappsec/Legitimate \
#            --data data/processed/waf_dataset_D2CC.parquet --out results/maps/oas_sites.parquet
#  Output: _k, site (web site), recording (file), category  + <out>_recording_to_site.csv for review
# ══════════════════════════════════════════════════════════════════════════════════
import argparse, collections, glob, hashlib, json, os, re
from urllib.parse import unquote_plus, urlsplit
import pandas as pd

OAS_MAX_LEN, MAX_TEXT_LENGTH, MIN_TEXT_LENGTH = 8192, 512, 3
_URL_RE = re.compile(r"""['"](?:url|uri)['"]\s*:\s*['"]((?:[^'"\\]|\\.)*)['"]""")
_BODY_RE = re.compile(r"""['"](?:body|data)['"]\s*:\s*['"]((?:[^'"\\]|\\.)*)['"]""")
_CHARCODE = re.compile(r"^\s*\d{2,3}(\s*,\s*\d{2,3}){3,}\s*$")


def canonical_sites(stems):
    """Recording file -> web site. Newer releases split one site into several recordings, e.g.
    browsing_2024_forever21_mu / browsing_2024_forever21_hl / browsing_forever21. Removed: 'browsing_',
    a leading year, a recorder code at the end (a 2–3 letter token that ends many file names), and an
    action description after '_-_' (e.g. israir_-_searching)."""
    base = {}
    for st in stems:
        t = st.lower()
        t = re.sub(r"^browsing_", "", t)
        t = re.sub(r"^(19|20)\d\d_", "", t)
        t = t.split("_-_")[0]
        base[st] = t
    tails = collections.Counter(t.rsplit("_", 1)[1] for t in base.values() if "_" in t)
    codes = {k for k, v in tails.items() if v >= max(3, 0.02 * len(stems)) and 2 <= len(k) <= 3}
    out = {}
    for st, t in base.items():
        while "_" in t and t.rsplit("_", 1)[1] in codes:
            t = t.rsplit("_", 1)[0]
        out[st] = merge_site(t.strip("_"))
    return out, codes


# Second-stage merge of OpenAppSec recording names into web sites (applied after canonical_sites).
# 1) action / variant suffixes in recording names   2) separators   3) documented aliases
_SUFFIX = re.compile(r"(_?-?_?(log_(in|up)(_shopping)?|download_photos|photos|file|h2|united|hotels|part_\d|_\d))+$")
ALIASES = {                      # same registrable domain or obvious typo in the recording name
    "marksspencer": "marksandspencer", "leunardo": "leonardo", "lsrotel": "isrotel",
    "naspresso": "nespresso", "makoandmakotv": "mako", "googleflights": "google",
    "amazonfresh": "amazon", "youtubemusic": "youtube", "jcrewfactory": "jcrew", "google2": "google",
}
def merge_site(name):
    t = name.lower()
    t = _SUFFIX.sub("", t) or t
    t = re.sub(r"[^a-z0-9]", "", t) or name
    return ALIASES.get(t, t)


def norm_key(s):
    return hashlib.md5(" ".join(s.lower().split()).encode("utf-8", "ignore")).hexdigest()


def oas_extract(x):
    if isinstance(x, dict):
        url = str(x.get("url") or x.get("uri") or "")
        body = x.get("body") or x.get("data") or ""
        body = str(body) if isinstance(body, str) and len(str(body)) < OAS_MAX_LEN else ""
        return (url + " " + body).strip()[:OAS_MAX_LEN]
    s = str(x).strip()
    if not (s.startswith("{'") or s.startswith('{"')):
        return s[:OAS_MAX_LEN]
    head = s[:200_000]; parts = []
    m = _URL_RE.search(head)
    if m: parts.append(m.group(1))
    b = _BODY_RE.search(head)
    if b and len(b.group(1)) < OAS_MAX_LEN: parts.append(b.group(1))
    out = " ".join(parts).strip()
    try: out = out.encode().decode("unicode_escape")
    except Exception: pass
    return out[:OAS_MAX_LEN]


def clean(text):
    """char-code decoding (whole payload only) + iterative unquote_plus + whitespace + cap, as in the pipeline."""
    t = text.strip()
    if _CHARCODE.match(t):
        try: t = "".join(chr(int(v)) for v in re.findall(r"\d+", t))
        except Exception: pass
    for _ in range(5):
        u = unquote_plus(t)
        if u == t: break
        t = u
    return re.sub(r"\s+", " ", t).strip()[:MAX_TEXT_LENGTH]



def main(a):
    files = sorted(glob.glob(os.path.join(a.oas_dir, "*.json")))
    if not files: raise SystemExit(f"✗ no JSON files in {a.oas_dir}")
    key2site, src = {}, collections.Counter(); first = True
    for f in files:
        data = json.load(open(f, encoding="utf-8", errors="replace"))
        items = [x for x in data if x] if isinstance(data, list) else ([v for v in data.values() if v] if isinstance(data, dict) else [data])
        for x in items:
            if first:
                print("example raw record keys:", list(x.keys())[:15] if isinstance(x, dict) else str(x)[:200]); first = False
            raw = oas_extract(x)
            if not raw: continue
            t = clean(raw)
            if len(t) < MIN_TEXT_LENGTH: continue
            s = os.path.splitext(os.path.basename(f))[0]
            src["records"] += 1
            key2site.setdefault(norm_key(t), collections.Counter())[s] += 1
    key2rec = {k: c.most_common(1)[0][0] for k, c in key2site.items()}
    rec2site, codes = canonical_sites([os.path.splitext(os.path.basename(f))[0] for f in files])
    print(f"recorder codes removed from file names: {sorted(codes)}")
    key2site = {k: collections.Counter({rec2site[r]: n for r, n in c.items()}) | collections.Counter() for k, c in key2site.items()}
    d = pd.read_parquet(a.data, columns=["text", "label", "source"])
    d = d[(d["source"] == "openappsec") & (d["label"] == "benign")].copy()
    d["_k"] = d["text"].astype(str).map(norm_key)
    d["site"] = d["_k"].map(lambda k: key2site[k].most_common(1)[0][0] if k in key2site else None)
    d["recording"] = d["_k"].map(key2rec)
    d["n_sites_same_text"] = d["_k"].map(lambda k: len(key2site.get(k, ())))
    cat = {}
    if a.categories and os.path.exists(a.categories):
        c = pd.read_csv(a.categories)
        cs, _ = canonical_sites(list(c["testName"].astype(str)))
        cat = {cs[n]: v for n, v in zip(c["testName"].astype(str), c["category"].astype(str).str.strip().str.lower())}
    d["category"] = d["site"].map(cat).fillna("unknown")
    hit = d["site"].notna().mean() * 100
    per = d["site"].value_counts()
    print(f"raw records read: {src['records']:,} from {len(files)} files (sites)")
    print("records per category:", d["category"].value_counts().to_dict())
    print(f"D2 OpenAppSec benign: {len(d):,} | matched: {hit:.2f}% | recordings: {d['recording'].nunique()} | web sites: {per.size}")
    print(f"records per site: min {per.min()}, median {int(per.median())}, max {per.max()}")
    print(f"texts that occur on >1 site (kept with the most frequent site): {(d['n_sites_same_text'] > 1).sum():,}")
    print(per.head(10).to_string())
    if hit < 95: print("⚠ match rate < 95% — send me the printed raw record keys and 3 example records.")
    d[["_k", "site", "recording", "category", "n_sites_same_text"]].to_parquet(a.out, index=False)
    m = pd.DataFrame(sorted(rec2site.items()), columns=["recording", "site"])
    m.to_csv(os.path.splitext(a.out)[0] + "_recording_to_site.csv", index=False)
    multi = m.groupby("site")["recording"].apply(list); multi = multi[multi.map(len) > 1]
    print(f"web sites recorded in more than one file: {len(multi)}:")
    for st, r in multi.items(): print(f"   {st}: {r}")
    per.rename("n").to_csv(os.path.splitext(a.out)[0] + "_per_site.csv")
    print("✓", a.out)


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--oas-dir", required=True); ap.add_argument("--data", required=True)
    ap.add_argument("--out", default="oas_sites.parquet")
    ap.add_argument("--categories", default=os.path.join(os.path.dirname(os.path.abspath(__file__)), "oas_site_categories.csv"))
    main(ap.parse_args())
