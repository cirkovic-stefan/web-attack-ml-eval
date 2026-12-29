# web-attack-ml-eval

Code, evaluation protocols and results for the paper

> **A Reproducible Framework for Evaluating Data Quality and Generalization in Machine Learning-Based Web Attack Detection**

The repository contains the pipeline that builds a versioned, provenance-tracked web-request corpus from ten public
sources (D0 → D0S → D1 → D2, plus the D2-CC extension), the OWASP CRS scripts used for label checking and source
screening, the notebook that runs experiments E1–E7 with three classifiers (XGBoost, logistic regression, 1D CNN),
every result file reported in the paper, and the scripts that regenerate all figures.

The complete corpus (versions D0–D2-CC, with the CRS group map and the OpenAppSec site map) is openly available on
Zenodo: **[https://doi.org/10.5281/zenodo.25126752](https://doi.org/10.5281/zenodo.25126752)** (see [Data](#data)). The pipeline also rebuilds it from the original sources, and
`results/corpus/SHA256SUMS.txt` lets you check that a rebuilt corpus is identical to the published version.

## Overview

![Overview of the framework: sources, CRS label checking, corpus versions and evaluation protocols E1–E7](results/figures_paper/fig1_pipeline_overview.png)

<sub>**Figure 1.** Sources, CRS label checking, the versioned corpus and the evaluation protocols E1–E7.</sub>

![Corpus versions D0 → D0S → D1 → D2 → D2-CC with record counts](results/figures_paper/fig2_corpus_versions.png)

<sub>**Figure 2.** Corpus versions. Each version is frozen (Parquet + SHA-256 manifest) and differs from the
previous one by a single operation.</sub>

## Video: the paper in a few minutes

https://github.com/user-attachments/assets/a1afc5d5-d156-4f7b-bc2e-b625b1c4f449


▶ **[Watch the explainer video (English, with narration)](docs/media/WAF_paper_explainer_voice_EN.mp4)** — an animated
walkthrough of the corpus pipeline, the evaluation protocols E1–E7 and the main findings.

<sub>English narration: Kokoro TTS (Apache 2.0).</sub>

---
## Repository layout

```
.
├── notebooks/
│   ├── 01_corpus_pipeline.ipynb        # builds D0, D0S, D1, D2, D2-CC + manifests (Sections 3–4)
│   ├── 02_corpus_audits.ipynb          # non-Latin filter variants (E6), near-duplicate audit
│   ├── 03_evaluation_E1_E7.ipynb       # all classifier experiments E1–E7 (Sections 5–6)
│   └── executed/                       # the notebook as executed for the paper (outputs + papermill logs)
├── scripts/
│   ├── verify_paper_numbers.py         # recomputes 316 numbers of the paper from results/ and compares them
│   ├── crs/                            # OWASP CRS 3.3.9 screening, replay and measurement (Section 3, S1–S5)
│   ├── e5s/                            # OpenAppSec recordings → web sites; Common Crawl ↔ OpenAppSec overlap
│   ├── e7/                             # CRS PL4 replay of attacks and assignment of CRS-defined groups
│   ├── figures/                        # Figures 1–2; run_all.sh also calls figures_v2
│   └── figures_v2/                     # scripts of the paper Figures 3–8 (from results/experiments)
├── results/
│   ├── experiments/                    # E1–E7 per-run and summary CSVs (source of Tables 8–13, S12, S13)
│   ├── corpus/                         # SHA-256 manifests, record reconciliation, validation report (Table 6, S6)
│   ├── crs_screening/                  # CRS summaries per source (Tables 3–5, S1, S7, S8, S10, S11)
│   ├── e5s/                            # recording → site mapping (Table S14), CC ↔ OpenAppSec overlap
│   ├── e7/                             # index of the CRS-defined groups
│   ├── maps/                           # hash-key maps: E7 group per attack record, web site per OpenAppSec record
│   ├── figures_paper/                  # Figures 1–2 (overview) and Figures 3–8 regenerated from results/
│   └── figures_audit/                  # figures of the corpus audits
├── data/                               # local working folder (not in git) — raw sources, CRS outputs, built corpora
├── docs/
│   ├── REPRODUCIBILITY.md              # step-by-step commands, from raw sources to tables and figures
│   ├── DATA_SOURCES.md                 # where to obtain each of the ten sources and where to put it
│   └── EXPERIMENTS.md                  # RQ ↔ experiment ↔ code ↔ result file ↔ table/figure
├── requirements.txt
├── CITATION.cff
└── LICENSE
```

## Where to start

| You want to … | Go to |
|---|---|
| see which file gives a number / table / figure of the paper | [docs/EXPERIMENTS.md](docs/EXPERIMENTS.md) |
| check the published results against the paper | `python3 scripts/verify_paper_numbers.py` |
| see exactly what ran on the GPU server | [notebooks/README.md](notebooks/README.md) → `notebooks/executed/` |
| rebuild the corpus and re-run everything | [docs/REPRODUCIBILITY.md](docs/REPRODUCIBILITY.md) |
| obtain the ten data sources | [docs/DATA_SOURCES.md](docs/DATA_SOURCES.md) |

## Experiments at a glance

| Exp. | Protocol | RQ | Code | Results | Paper |
|---|---|---|---|---|---|
| E1 | Random stratified 80/20 split + exact-overlap audit | RQ1 | `03_evaluation` § E1 | `E1_*.csv` | Table 8, Fig. 3a |
| E2 | Group-disjoint split (no exact overlap), identical test set per pair | RQ2, RQ3 | § E2 | `E2_*.csv` | Table 9, Fig. 3b–c |
| E3 | OpenAppSec held out of training | RQ4 | § E3 | `E3_*.csv` | Table 10, Fig. 4 |
| E4 | K Common Crawl records replace K benign records (fixed budget) | RQ5 | § E4 | `E4_*.csv` | Fig. 5a |
| E5 | Adaptation with K held-out benign requests vs. threshold shift | RQ5 | § E5 | `E5_*.csv` | Table 11, S12, Fig. 5b |
| E5S | Site-disjoint adaptation (542 web sites, 5 folds) | RQ5 | § E5S + `scripts/e5s` | `E5S_*.csv` | Table 12, Fig. 6 |
| E6 | Removal of benign records with high non-ASCII share | — | `02_corpus_audits` + § E6 | `E6_*.csv` | Section 6.7 |
| E7 | Leave-one-group-out + grouped 5-fold over 52 CRS-defined groups | RQ6 | § E7 + `scripts/e7` | `E7_*.csv` | Table 13, S13, Fig. 7 |

Details, including which CSV column gives which number, are in [docs/EXPERIMENTS.md](docs/EXPERIMENTS.md).

## Quick start

```bash
python3 -m venv venv && source venv/bin/activate
pip install -r requirements.txt
```

**Regenerate the figures from the published results** (no data needed):

```bash
cd scripts/figures && ./run_all.sh          # Figures 1–8 → results/figures_paper/
bash scripts/figures_v2/run.sh               # only Figures 3–8 (run from the repo root)
```

**Rebuild everything from the original sources**: put the sources in `data/raw/` as described in
[docs/DATA_SOURCES.md](docs/DATA_SOURCES.md), then follow [docs/REPRODUCIBILITY.md](docs/REPRODUCIBILITY.md):

1. CRS screening of the benign sources and CRS measurements (`scripts/crs/`, Docker, pinned CRS image)
2. `notebooks/01_corpus_pipeline.ipynb` → `data/processed/` (check with `sha256sum -c results/corpus/SHA256SUMS.txt`)
3. `notebooks/02_corpus_audits.ipynb` → non-Latin variants for E6
4. `scripts/e5s/10_oas_sites.py` and `scripts/e7/9_crs_families.py` → the two maps in `results/maps/`
5. `notebooks/03_evaluation_E1_E7.ipynb` → `results/experiments/`
6. `scripts/figures/run_all.sh` → figures

## Data

The pipeline reads ten public sources in five groups: ToN-IoT HTTP logs, the Zaker e-commerce access log,
OpenAppSec WAF Comparison Project, five payload repositories (PayloadsAllTheThings, SecLists, Offensive-Payloads,
OS_Command_Payload_List, command-injection-payload-list) with IMDb reviews, and Common Crawl (D2-CC only).
They have to be obtained from their publishers; see [docs/DATA_SOURCES.md](docs/DATA_SOURCES.md).

The complete corpus — D0, D0S, D1, D2 and D2-CC, the CRS family map and the OpenAppSec site map — is openly
available on Zenodo: **[https://doi.org/10.5281/zenodo.25126752](https://doi.org/10.5281/zenodo.25126752)**. Licence: CC BY-NC 4.0 (OpenAppSec attack records: GPL-3.0, following the
upstream payload collection); users also follow the terms of the original datasets. The copies of the maps in
`results/maps/` contain only MD5 keys of the normalized text, CRS rule IDs and web-site names.

## OWASP CRS

All CRS decisions use OWASP CRS 3.3.9 with ModSecurity 3.0.14 in the pinned container image

```
owasp/modsecurity-crs:nginx@sha256:d5075e29201de332751b1a691186944ae0af1f4d9dda37275daa342d18117902
```

with paranoia level 1 and inbound anomaly threshold 5 for screening, PL1–4 for the reference measurement
(Table 5) and PL4 for the E7 group assignment. See [scripts/crs/README.md](scripts/crs/README.md).

## Hardware and determinism

The paper results were produced with Python 3.13, the library versions in `requirements.txt`, an NVIDIA H200 and
Intel Xeon Platinum 8480C (`results/experiments/hardware.json`). Seeds: 42–51 (E1–E3, grouped 5-fold in E7),
42–46 (E5S, LoFO), 42–44 (E4–E6). XGBoost and the CNN train on the GPU, so a re-run with the same seed can differ
slightly because of non-deterministic GPU operations.

## Citation

See [CITATION.cff](CITATION.cff). The DOI will be added when the archived release is published.

## Licence

Code: MIT ([LICENSE](LICENSE)). Result files and documentation: CC BY 4.0. Corpus on Zenodo: CC BY-NC 4.0 (OpenAppSec attack records:
GPL-3.0). Third-party sources keep their own licences.
The Lucide icons in `scripts/figures/icons/` are under the ISC licence.
