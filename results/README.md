# Results

Everything here is published with the paper (no request text). To check that these files reproduce the numbers
printed in the paper:

```bash
python3 scripts/verify_paper_numbers.py --verbose
```

| Folder | Content | Produced by |
|---|---|---|
| `experiments/` | E1–E7: `*_runs.csv` (one row per seed × model × condition), `*_summary.csv` (over seeds), `*_paired.csv` (paired differences, Wilcoxon), fold assignments, `hardware.json`, resource use | `notebooks/03_evaluation_E1_E7.ipynb` |
| `corpus/` | `SHA256SUMS.txt` (corpus versions), `raw_sources_SHA256SUMS.txt` (raw inputs), `corpus_manifest.json`, `validation_report.json`, `stage_summary.csv` (Table 6), `reconciliation_*.csv` (Tables S6, S7), non-Latin sensitivity | `notebooks/01`, `02` |
| `crs_screening/` | OWASP CRS summaries and run manifests per source (Tables 3–5, S1, S7, S8, S10, S11) | `scripts/crs/` |
| `e5s/` | OpenAppSec recording → web site (Table S14), per-site counts, Common Crawl ↔ OpenAppSec overlap | `scripts/e5s/` |
| `e7/` | Index of the 52 CRS-defined groups | `scripts/e7/` |
| `maps/` | `crs_families_D2CC_PL4.parquet` (E7 group per attack record) and `oas_sites.parquet` (web site per OpenAppSec record), keyed by MD5 of the normalized text | `scripts/e7/`, `scripts/e5s/` |
| `figures_audit/` | Figures of the corpus audits (not in the paper) | `notebooks/02` |
| `figures_paper/` | Figures 1–7 of the paper (created by `scripts/figures/run_all.sh`) | `scripts/figures/` |

Which file gives which table or figure: [`docs/EXPERIMENTS.md`](../docs/EXPERIMENTS.md).
