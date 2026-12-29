#!/usr/bin/env bash
# Regenerate all figures.  Usage:
#   ./run_all.sh            (defaults: ../../results/experiments -> ../../results/figures_paper)
#   WAF_DATA=../../data/processed/waf_dataset_D2CC.parquet ./run_all.sh   (also recompute Figure 4b)
set -e
cd "$(dirname "$0")"
export WAF_RESULTS="${WAF_RESULTS:-$PWD/../../results/experiments}"
export WAF_OUT="${WAF_OUT:-$PWD/../../results/figures_paper}"
echo "results: $WAF_RESULTS  ->  figures: $WAF_OUT"
python3 fig1_overview.py
python3 fig2_pipeline.py
# Figures 3-8: current paper versions (scripts/figures_v2)
if [ -n "$WAF_DATA" ] && [ -f "$WAF_DATA" ]; then
  echo "recomputing coverage (Figure 4b) from $WAF_DATA"; (cd ../figures_v2 && python3 coverage.py)
else
  echo "WAF_DATA not set -> Figure 4b uses figures_v2/data/coverage.npz (computed on D2-CC v1.0)"
fi
bash ../figures_v2/run.sh
echo "✓ done: $(ls "$WAF_OUT" | tr '\n' ' ')"
