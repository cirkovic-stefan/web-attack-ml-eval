# Where each number of the paper comes from

Notebook sections refer to `notebooks/03_evaluation_E1_E7.ipynb`; result files are in `results/experiments/`
unless another folder is given. `*_runs.csv` has one row per (experiment, seed, model, condition); `*_summary.csv`
aggregates over seeds (mean and 95 % t-interval); `*_paired.csv` holds paired differences on the same seed and
test set (number of seeds up/down, exact Wilcoxon signed-rank p).

## Research questions and experiments

| RQ | Question (short) | Experiments |
|---|---|---|
| RQ1 | Exact train–test overlap under a random split and its effect | E1 |
| RQ2 | Effect of source-specific screening (D0 → D0S) on an identical test set; effect of extraction/normalization on composition | E2, Table 6 |
| RQ3 | Effect of exact deduplication once overlap is removed | E2 |
| RQ4 | Transfer to a completely held-out source (OpenAppSec) | E3 |
| RQ5 | Diverse benign data without target data; limited adaptation; transfer to sites not used for adaptation | E4, E5, E5S |
| RQ6 | Detection of a CRS-defined attack group left out of training | E7 |

## Tables and figures

| Paper | Content | Produced by | File(s) |
|---|---|---|---|
| Table 2, S6 | Sources, record counts per version and source | `01_corpus_pipeline` § 7.1 | `results/corpus/reconciliation_by_source.csv` |
| Table 3 | CRS checks per source | `scripts/crs/*` | `results/crs_screening/*/` |
| Table 4 | ToN-IoT blocked share per representation | `scripts/crs/7_crs_ablation_screen_toniot.py` | `results/crs_screening/toniot/report_PL1.txt`, `toniot_ablation_manifest.json` |
| Table 5, S8 | CRS PL1–4 on D2 payloads | `scripts/crs/3_crs_recall_fpr_v3.py` | `results/crs_screening/corpus_d2cc/crs_D2CC_PL1-4.csv` |
| Table 6 | Records and duplicate share per version | `01_corpus_pipeline` § 8 | `results/corpus/stage_summary.csv` |
| Table 8, Fig. 3a | E1 overlap, Macro-F1, FPR | § E1 | `E1_overlap_summary.csv`, `E1_summary.csv`, `E1_runs.csv` |
| Table 9, Fig. 3b–c | E2 paired differences | § E2 | `E2_paired.csv`, `E2_summary.csv`, `E2_overlap.csv` |
| Table 10, Fig. 4a | E3 FPR / detection on OpenAppSec | § E3 | `E3_summary.csv`, `E3_paired.csv`, `E3_runs.csv` |
| Fig. 4b | Coverage of OpenAppSec by benign training data | `scripts/figures_v2/coverage.py` | `scripts/figures_v2/data/coverage.npz` |
| Fig. 5a | E4 dose curve | § E4 | `E4_summary.csv`, `E4_runs.csv` |
| Table 11, S12, Fig. 5b | E5 adaptation vs. threshold | § E5 (+ CNN-fix cell) | `E5_summary.csv`, `E5_runs.csv` |
| Table 12, Fig. 6 | E5S site-disjoint adaptation | § E5S | `E5S_summary.csv`, `E5S_runs.csv`, `E5S_site_folds_seed4*.csv` |
| Table S14 | OpenAppSec recordings merged into sites | `scripts/e5s/10_oas_sites.py` | `results/e5s/oas_sites_recording_to_site.csv`, `oas_sites_per_site.csv` |
| Section 5.3 | E5S adaptation ↔ evaluation content overlap (3 levels) | `scripts/e5s/12_e5s_content_overlap.py` | `E5S_overlap.csv` |
| Section 4.3 | Common Crawl ↔ OpenAppSec overlap | `scripts/e5s/11_cc_oas_overlap.py` | `results/e5s/cc_oas_overlap_summary.txt` |
| Section 6.7 | E6 non-Latin sensitivity | `02_corpus_audits` + § E6 | `E6_runs.csv`, `E6_paired.csv`, `results/corpus/nonlatin_sensitivity.csv` |
| Section 4.5 | 46 + 6 CRS-defined groups | `scripts/e7/9_crs_families.py` | `results/e7/crs_families_index.csv`, `results/maps/crs_families_D2CC_PL4.parquet` |
| Table 13, S13, Fig. 7 | E7 LoFO and grouped 5-fold | § E7 | `E7_summary.csv`, `E7_paired.csv`, `E7_class_summary.csv`, `E7_families.csv`, `E7_runs.csv`, `E7_folds_seed*.csv` |
| Table S1 | Regex validator vs. CRS on Zaker | `scripts/crs/crs_accesslog_validate.py --compare-validator` (+ `validacija.py`) | `results/crs_screening/zaker/compare_validator.csv` |
| Table S2 | Stratified manual review of Zaker exclusions | sample: `crs_accesslog_validate.py --e1-sample` | labels: see *Not included* below |
| Table S7 | Zaker preparation steps | `01_corpus_pipeline` § 7.1 | `results/corpus/reconciliation_zaker.csv`, `results/crs_screening/zaker/summary_decisions.csv` |
| Table S10 | Rule categories of excluded benign requests | `crs_accesslog_validate.py`, `4_crs_screen_commoncrawl.py` | `results/crs_screening/zaker/summary_rules.csv`, `results/crs_screening/commoncrawl/` |
| Table S11 | OpenAppSec full requests blocked by CRS PL1 | `scripts/crs/5_crs_replay_openappsec.py` | `results/crs_screening/openappsec/oas_crs_summary.csv` |
| — | Resource use per run | notebook § 2 | `resources_per_run.csv`, `resources_samples.csv`, `hardware.json` |

## Naming differences between code and paper

| In code / files | In the paper |
|---|---|
| `E4_nonlatin/`, "E4 non-Latin" in `02_corpus_audits` | E6 (non-Latin sensitivity) |
| `family`, `LoFO` (leave-one-family-out), `F01_…` | CRS-defined *group* (grupa), E7 |
| `crs_nevidljiv` / `blind` family kind | group without a content rule (bez sadržajnog pravila) |
| `patt` source | payload repositories + IMDb |
| `gkfold` | grouped 5-fold validation |
| `same_sites` / `other_sites` / `diversity` | E5S "isti veb-sajtovi" / "drugi veb-sajtovi" / 1, 5, 25 sites |

## Automatic check against the paper

`python3 scripts/verify_paper_numbers.py` recomputes 316 printed values (Tables 6, 8–12, S12, Sections 6.3–6.7,
E7 averages and Table 13) from `results/` and compares them at the printed precision. All 316 values match the paper.
(Two cells of Table 12 — logistic regression, *same sites*, K = 1,000 and K = 10,000 — were corrected in the paper to
6.52 % and 0.90 %, the values given by `E5S_runs.csv`.)

## Not included / known gaps

- **Manual review labels** (Tables S2 and S5): the sampling code is included, the annotated sample files are not
  in this folder. Add them under `results/manual_review/` (without request text, or with it if the licence allows).
- **Common Crawl sampling**: `commoncrawl_CC-MAIN-2026-39_seed42.parquet` (457,743 URLs with parameters,
  CC-MAIN-2026-39, seed 42) is the input of the CC screening; the script that drew this sample from the
  Common Crawl index is not in this folder.
- E5S content overlap: the executed paper notebook (`notebooks/executed/`) has the E5S cell without the read-only
  overlap check, so the paper runs did not write `E5S_overlap.csv`. `scripts/e5s/12_e5s_content_overlap.py` rebuilds
  the same site folds and adaptation/evaluation index sets without training (checked against
  `E5S_site_folds_seed*.csv` and `n_eval` in `E5S_runs.csv`) and writes the file. The 269 records in Section 5.3
  are OpenAppSec benign records that share their CNN input (first 512 bytes) with another record (corpus-wide upper bound).
- Figures 1–2 (`fig1_pipeline_overview.png`, `fig2_corpus_versions.png` in `results/figures_paper/`) are the
  final illustrated versions. `scripts/figures/` can also render them from HTML with Playwright/Chromium; without
  the *Inter* font installed that render uses a fallback font, so its typography can differ from the paper.
