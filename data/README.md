# `data/` — local working folder

Everything in this folder except this file is ignored by git. The finished corpus can be downloaded from
Zenodo (https://doi.org/10.5281/zenodo.25126752); to rebuild it, obtain the sources as described in
[`docs/DATA_SOURCES.md`](../docs/DATA_SOURCES.md) and build the rest with the steps in
[`docs/REPRODUCIBILITY.md`](../docs/REPRODUCIBILITY.md).

```
data/
├── raw/                                  # original sources (input of everything)
│   ├── toniot/                           # benign.csv, xss.csv, sql_injection.csv
│   ├── zaker/access.log
│   ├── openappsec/{Legitimate,Malicious}/*.json
│   ├── payload_repos/{xss,sql_injection,path_traversal,command_injection,benign}/*.txt
│   └── commoncrawl/commoncrawl_CC-MAIN-2026-39_seed42.parquet
├── crs/                                  # outputs of scripts/crs and scripts/e7 (contain request text)
│   ├── zaker_pl1/                        # keys.parquet, lines.parquet, parts/, e1_sample.csv   ← pipeline input
│   ├── toniot/benign_pl1/                # toniot_benign_crs_pl1_clean.parquet                  ← pipeline input
│   ├── toniot/ablation/                  # Table 4 measurements
│   ├── commoncrawl/                      # commoncrawl_crs_pl1_clean.parquet                    ← pipeline input (D2-CC)
│   │   └── excluded_rules_rerun/         # rule-logging re-run on the 1,701 excluded URLs (Table S10)
│   ├── openappsec/                       # PL1 decisions on full OpenAppSec requests (Table S11)
│   ├── corpus_d2cc_pl1-4/                # CRS PL1–4 status of every D2-CC payload (Table 5, S8)
│   └── e7_replay_pl4/                    # crs_pl4/ parts + audit log of the E7 PL4 replay
├── processed/                            # output of notebooks/01 and 02
│   ├── waf_dataset_{D0_raw,D0S_screened,D1_cleaned,D2_deduped,D2CC}.parquet
│   ├── screening_decisions.parquet
│   └── E4_nonlatin/                      # non-Latin variants used by E6
└── e7_families/                          # per-group CSVs and review workbook with request text (manual review)
```

Integrity checks:

```bash
(cd data/processed && sha256sum -c ../../results/corpus/SHA256SUMS.txt)        # corpus versions
(cd data/raw && sha256sum -c ../../results/corpus/raw_sources_SHA256SUMS.txt)  # raw inputs used for the paper
```
