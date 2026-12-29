"""Shared paths. Override with environment variables:
   WAF_RESULTS  folder with E1..E7 CSV files      (default: <repo>/results/experiments)
   WAF_DATA     waf_dataset_D2CC.parquet          (only for coverage.py / Figure 4b)
   WAF_OUT      output folder for figures          (default: <repo>/results/figures_paper)"""
import os, pathlib
ROOT = pathlib.Path(__file__).resolve().parent.parent          # scripts/figures
REPO = ROOT.parent.parent                                        # repository root
RESULTS = pathlib.Path(os.environ.get("WAF_RESULTS", REPO / "results" / "experiments"))
DATA = pathlib.Path(os.environ.get("WAF_DATA", REPO / "data" / "processed" / "waf_dataset_D2CC.parquet"))
OUT = pathlib.Path(os.environ.get("WAF_OUT", REPO / "results" / "figures_paper")); OUT.mkdir(parents=True, exist_ok=True)
STATIC = ROOT / "data"
ICONS = ROOT / "icons"
def res(name):
    p = RESULTS / name
    if not p.exists(): raise SystemExit(f"✗ missing {p}  (set WAF_RESULTS to the results/experiments folder)")
    return p
