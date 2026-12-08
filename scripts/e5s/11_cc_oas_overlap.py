#!/usr/bin/env python3
# ══════════════════════════════════════════════════════════════════════════════════
#  11_cc_oas_overlap.py — overlap between Common Crawl (D2-CC benign extension) and OpenAppSec
#
#  Two levels:
#   1) content: normalized text / hashed input (first 1,200 chars) / CNN input (first 512 bytes)
#      of Common Crawl records in D2-CC that also occur in OpenAppSec benign records
#      (expected 0 for normalized text: D2-CC is deduplicated against D2)
#   2) domain: registrable domains of the Common Crawl URLs (CRS-clean list used to build D2-CC)
#      that belong to an OpenAppSec web site. OpenAppSec hosts are read from the raw recordings
#      (absolute URL or Host header); if a recording has no host, its merged site name is matched
#      against the first label of the Common Crawl domain.
#
#  USAGE
#    python3 11_cc_oas_overlap.py --data data/processed/waf_dataset_D2CC.parquet \
#        --cc-urls data/crs/commoncrawl/commoncrawl_crs_pl1_clean.parquet \
#        --oas-dir data/raw/openappsec/Legitimate --out results/e5s/cc_oas_overlap
#  Output: <out>_summary.txt, <out>_domains.csv (one row per shared domain)
# ══════════════════════════════════════════════════════════════════════════════════
import argparse, collections, glob, json, os, re, importlib.util
from urllib.parse import urlsplit
import pandas as pd

_SLD = {"co", "com", "net", "org", "gov", "ac", "edu"}          # co.uk, com.br, co.il, ...


def reg_domain(host):
    h = (host or "").lower().split(":")[0].strip(".")
    if not h or re.fullmatch(r"[\d.]+", h): return None
    p = h.split(".")
    if len(p) >= 3 and p[-2] in _SLD and len(p[-1]) == 2: return ".".join(p[-3:])
    return ".".join(p[-2:]) if len(p) >= 2 else None


def oas_hosts(path):
    """Counter of registrable domains in one recording (absolute URLs and Host headers)."""
    data = json.load(open(path, encoding="utf-8", errors="replace"))
    items = data if isinstance(data, list) else (list(data.values()) if isinstance(data, dict) else [data])
    c = collections.Counter()
    for x in items:
        if not isinstance(x, dict): continue
        u = str(x.get("url") or x.get("uri") or "")
        h = urlsplit(u).netloc if "://" in u else ""
        hd = x.get("headers") or {}
        if not h and isinstance(hd, dict):
            h = next((str(v) for k, v in hd.items() if str(k).lower() == "host"), "")
        d = reg_domain(h)
        if d: c[d] += 1
    return c


def main(a):
    here = os.path.dirname(os.path.abspath(__file__))
    spec = importlib.util.spec_from_file_location("oas", os.path.join(here, "10_oas_sites.py"))
    oas = importlib.util.module_from_spec(spec); spec.loader.exec_module(oas)
    out = []
    # ── 1) content overlap ──
    d = pd.read_parquet(a.data, columns=["text", "label", "source"])
    cc = d[d["source"] == "commoncrawl"]["text"].astype(str)
    ob = d[(d["source"] == "openappsec") & (d["label"] == "benign")]["text"].astype(str)
    lv = {"normalized text": lambda s: " ".join(s.lower().split()),
          "hashed input (1,200 chars)": lambda s: s[:1200].lower(),
          "CNN input (512 bytes)": lambda s: s.encode("utf-8", "ignore")[:512]}
    out.append(f"Common Crawl records in D2-CC: {len(cc):,}; OpenAppSec benign: {len(ob):,}")
    for name, fn in lv.items():
        s = set(ob.map(fn)); n = int(cc.map(fn).isin(s).sum())
        out.append(f"content overlap, {name}: {n:,} Common Crawl records ({n / len(cc):.4%})")
    # ── 2) domain overlap ──
    files = sorted(glob.glob(os.path.join(a.oas_dir, "*.json")))
    stems = [os.path.splitext(os.path.basename(f))[0] for f in files]
    rec2site, _ = oas.canonical_sites(stems)
    site_dom, no_host = collections.defaultdict(collections.Counter), []
    for f, st in zip(files, stems):
        c = oas_hosts(f)
        if c: site_dom[rec2site[st]].update(c)
        else: no_host.append(rec2site[st])
    # first-party domain(s) of a site: domains with >= 10% of its requests
    first = {s: {dm for dm, n in c.items() if n >= 0.10 * sum(c.values())} for s, c in site_dom.items()}
    dom2site = {dm: s for s, ds in first.items() for dm in ds}
    u = pd.read_parquet(a.cc_urls, columns=["url"])["url"].astype(str)
    u_dom = u.map(lambda x: reg_domain(urlsplit(x if "://" in x else "http://" + x).netloc))
    hit_dom = u_dom.map(dom2site)
    names = set(no_host)
    hit_name = u_dom.map(lambda dm: dm.split(".")[0].replace("-", "") if dm else None).where(lambda x: x.isin(names))
    hit = hit_dom.fillna(hit_name)
    shared = pd.DataFrame({"cc_domain": u_dom, "oas_site": hit}).dropna()
    per = shared.groupby(["oas_site", "cc_domain"]).size().rename("cc_urls").reset_index().sort_values("cc_urls", ascending=False)
    per.to_csv(a.out + "_domains.csv", index=False)
    n_sites_all = len(set(rec2site.values()))
    out += [f"OpenAppSec web sites: {n_sites_all}; with host information: {len(site_dom)}; matched by name only: {len(set(no_host))}",
            f"Common Crawl URLs (CRS-clean list): {len(u):,}; registrable domains: {u_dom.nunique():,}",
            f"OpenAppSec web sites whose domain occurs in Common Crawl: {per['oas_site'].nunique()} of {n_sites_all}",
            f"Common Crawl URLs from those domains: {int(per['cc_urls'].sum()):,} ({per['cc_urls'].sum() / len(u):.3%})",
            f"largest: " + "; ".join(f"{r.oas_site} ({r.cc_domain}: {r.cc_urls})" for r in per.head(10).itertuples())]
    open(a.out + "_summary.txt", "w").write("\n".join(out) + "\n")
    print("\n".join(out)); print("✓", a.out + "_summary.txt", a.out + "_domains.csv")


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--data", required=True); ap.add_argument("--cc-urls", required=True)
    ap.add_argument("--oas-dir", required=True); ap.add_argument("--out", default="cc_oas_overlap")
    main(ap.parse_args())
