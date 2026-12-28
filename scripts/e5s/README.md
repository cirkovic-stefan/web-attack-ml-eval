# E5S — site-disjoint adaptation (Section 5.3, 6.5, Supplementary S8)

| Script | Purpose | Output |
|---|---|---|
| `10_oas_sites.py` | Merges the 692 OpenAppSec recordings into 542 web sites (strips `browsing_`, year, recorder tags `al/az/hl/mu/ni`, action tags such as `log_in_shopping`, separators, documented same-domain aliases and typos) and attaches each legitimate D2 record to a site by its normalized MD5 key. A request seen on several sites goes to the site where it is most frequent. | `results/maps/oas_sites.parquet`, `*_recording_to_site.csv` (Table S14), `*_per_site.csv` |
| `12_e5s_content_overlap.py` | Content overlap between every E5S adaptation pool and the evaluation benign records on three levels (normalized text, hashed input, CNN input). Rebuilds the same site folds and index sets as the E5S cell without training; checks them against `E5S_site_folds_seed*.csv` and `n_eval` in `E5S_runs.csv`. | `results/experiments/E5S_overlap.csv` |
| `oas_site_categories.csv` | The 14 OpenAppSec categories per site (read by `10_oas_sites.py`) | — |
| `11_cc_oas_overlap.py` | Content and registered-domain overlap between Common Crawl (D2-CC) and OpenAppSec (Section 4.3: 0 shared texts / model inputs; 5 of 543 sites share a domain, 616 CC URLs) | `results/e5s/cc_oas_overlap_summary.txt`, `…_domains.csv` |

```bash
python3 scripts/e5s/10_oas_sites.py --oas-dir data/raw/openappsec/Legitimate \
        --data data/processed/waf_dataset_D2CC.parquet --out results/maps/oas_sites.parquet
python3 scripts/e5s/11_cc_oas_overlap.py --data data/processed/waf_dataset_D2CC.parquet \
        --cc-urls data/crs/commoncrawl/commoncrawl_crs_pl1_clean.parquet \
        --oas-dir data/raw/openappsec/Legitimate --out results/e5s/cc_oas_overlap
```

The training part is the E5S section of `notebooks/03_evaluation_E1_E7.ipynb`: 5 site folds × 5 seeds (42–46);
conditions *same sites* (K requests from 20 % of the evaluation sites held out of evaluation), *other sites*
(K requests from the ≈434 adaptation sites only), and *diversity* (1,000 requests from 1, 5 or 25 sites). The
threshold baseline is set from the same K requests. Besides `E5S_runs.csv` / `E5S_summary.csv` the cell writes
`E5S_overlap.csv` (adaptation ↔ evaluation overlap on three levels) and `E5S_variability.csv`. The paper runs used
the cell without these checks; the published `E5S_overlap.csv` comes from `12_e5s_content_overlap.py`.
