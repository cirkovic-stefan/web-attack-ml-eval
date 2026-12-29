#!/usr/bin/env bash
# Pravi Slike 3-8 iz CSV rezultata. Pokretanje iz bilo kog foldera:  bash scripts/figures_v2/run.sh
# Podrazumevano: ulaz <repo>/results/experiments, izlaz <repo>/results/figures_paper (PDF, SVG, PNG).
set -e
cd "$(dirname "$0")"
for f in ${@:-fig3_reversal fig4_transfer fig5_dose_adapt fig6_7_e5s fig8_e7}; do python3 $f.py; done
