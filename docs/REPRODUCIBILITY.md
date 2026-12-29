# Reproducing the paper, step by step

All commands are run from the repository root unless stated otherwise. Paths follow the layout in
[`data/README.md`](../data/README.md). Steps 1–4 need the original sources; steps 5–6 can also be checked against
the published results without re-running anything (`results/`).

| Step | Produces | Approx. time (paper hardware) |
|---|---|---|
| 1. CRS screening and measurements | `data/crs/…` | hours (≈10 M Zaker lines, 1.8 M ToN-IoT rows, 1.1 M OpenAppSec requests) |
| 2. Corpus pipeline | `data/processed/` D0 … D2-CC + manifests | ≈1 h, ≥64 GB RAM |
| 3. Corpus audits | non-Latin variants (E6) | minutes |
| 4. Maps for E5S and E7 | `results/maps/` | CRS PL4 replay of ≈1 M attacks: hours |
| 5. Evaluation E1–E7 | `results/experiments/` | ≈1–2 days on one H200 |
| 6. Figures | `results/figures_paper/` | minutes |

---

## 0. Environment

```bash
python3 -m venv venv && source venv/bin/activate
pip install -r requirements.txt
docker pull owasp/modsecurity-crs:nginx@sha256:d5075e29201de332751b1a691186944ae0af1f4d9dda37275daa342d18117902
```

The CRS scripts start the container themselves with `--auto` (they need access to the Docker socket, e.g.
`sudo -E DOCKER_HOST=unix:///var/run/docker.sock $(which python) …`). Without `--auto` they print the
`docker run` command and read the audit log from a file. See [`scripts/crs/README.md`](../scripts/crs/README.md).

## 1. OWASP CRS screening and measurements (Section 3, Tables 3–5, S1–S11)

```bash
# Zaker access log — screening D0 → D0S (PL1) + comparison with the regex validator (Table S1)
#   + stratified sample for the manual review (S2)
python3 scripts/crs/crs_accesslog_validate.py --log data/raw/zaker/access.log \
        --out data/crs/zaker_pl1 --auto --serve-backend --compare-validator --e1-sample 300

# ToN-IoT — benign screening (PL1) and attack-label diagnostics (Table 4)
python3 scripts/crs/6_crs_replay_toniot.py --data-dir data/raw/toniot --out-dir data/crs/toniot/benign_pl1 --auto
python3 scripts/crs/7_crs_ablation_screen_toniot.py --data-dir data/raw/toniot \
        --out-dir data/crs/toniot/ablation --auto
# (the "cleaned variant" this script also writes is NOT used by the pipeline: attacks are corrected with
#  the payload-presence rule in 01_corpus_pipeline, never by CRS decisions — Section 3.3)

# Common Crawl — screening of the D2-CC extension (PL1)
python3 scripts/crs/4_crs_screen_commoncrawl.py --data "data/raw/commoncrawl/*.parquet" \
        --out-dir data/crs/commoncrawl --auto

# OpenAppSec — reference measurement on the held-out source (no filtering; Table S11)
python3 scripts/crs/5_crs_replay_openappsec.py --legit-dir data/raw/openappsec/Legitimate \
        --malicious-dir data/raw/openappsec/Malicious --out-dir data/crs/openappsec --auto --pls 1
```

Only two of these outputs are inputs of the pipeline: `data/crs/zaker_pl1/{keys,lines}.parquet` and
`data/crs/toniot/benign_pl1/toniot_benign_crs_pl1_clean.parquet` (+ `data/crs/commoncrawl/commoncrawl_crs_pl1_clean.parquet`
for D2-CC). The others are measurements reported in the paper; their summaries are in `results/crs_screening/`.

## 2. Corpus pipeline (Section 4, Table 6, S3–S7)

Open `notebooks/01_corpus_pipeline.ipynb` (Jupyter's working directory is `notebooks/`) and run all cells.
The only cell to edit is *2. Configuration*. Output in `data/processed/`:

```
waf_dataset_D0_raw.parquet  waf_dataset_D0S_screened.parquet  waf_dataset_D1_cleaned.parquet
waf_dataset_D2_deduped.parquet  waf_dataset_D2CC.parquet  screening_decisions.parquet
corpus_manifest.json  SHA256SUMS.txt  validation_report.json  stage_summary.csv  reconciliation_*.csv
```

Check that the rebuilt corpus is identical to the paper version:

```bash
cd data/processed && sha256sum -c ../../results/corpus/SHA256SUMS.txt
```

## 3. Corpus audits (Section 6.7 / E6, near-duplicate audit)

Run `notebooks/02_corpus_audits.ipynb`. It writes `data/processed/E4_nonlatin/waf_dataset_D2_nonlatin_t0{20,40,60}.parquet`
(inputs of E6; the folder name is historical — the experiment is E6 in the paper) and the audit figures in
`results/figures_audit/`.

## 4. Maps for E5S and E7

```bash
# OpenAppSec recordings (692) → web sites (542), Table S14
python3 scripts/e5s/10_oas_sites.py --oas-dir data/raw/openappsec/Legitimate \
        --data data/processed/waf_dataset_D2CC.parquet --out results/maps/oas_sites.parquet

# E5S: adaptation ↔ evaluation content overlap on three levels (no training; writes E5S_overlap.csv)
python3 scripts/e5s/12_e5s_content_overlap.py --data data/processed/waf_dataset_D2_deduped.parquet \
        --sites results/maps/oas_sites.parquet --results results/experiments

# Common Crawl ↔ OpenAppSec content and domain overlap (Section 4.3)
python3 scripts/e5s/11_cc_oas_overlap.py --data data/processed/waf_dataset_D2CC.parquet \
        --cc-urls data/crs/commoncrawl/commoncrawl_crs_pl1_clean.parquet \
        --oas-dir data/raw/openappsec/Legitimate --out results/e5s/cc_oas_overlap

# E7: CRS PL4 replay of all attack records (resumable, 50k-record parts), then group assignment (Section 4.5)
python3 scripts/e7/9_crs_families.py replay --data data/processed/waf_dataset_D2CC.parquet \
        --out data/crs/e7_replay_pl4/crs_pl4 --audit-log data/crs/e7_replay_pl4/auditlog/audit.json \
        --image owasp/modsecurity-crs:nginx@sha256:d5075e29201de332751b1a691186944ae0af1f4d9dda37275daa342d18117902
python3 scripts/e7/9_crs_families.py assign --rules data/crs/e7_replay_pl4/crs_pl4 \
        --data data/processed/waf_dataset_D2CC.parquet --out results/maps/crs_families_D2CC_PL4
```

`assign` also writes `…_report.xlsx` and a per-group CSV folder with request text for manual review; keep those
under `data/` (they contain request text). Details: [`scripts/e7/README.md`](../scripts/e7/README.md).

### CRS reference measurement on the corpus (Table 5, S8)

```bash
python3 scripts/crs/3_crs_recall_fpr_v3.py --data data/processed/waf_dataset_D2CC.parquet \
        --pls 1,2,3,4 --auto --out data/crs/corpus_d2cc_pl1-4/crs_D2CC.xlsx
```

## 5. Evaluation E1–E7 (Sections 5–6)

Open `notebooks/03_evaluation_E1_E7.ipynb` and run it top to bottom. Inputs and outputs can be overridden with
environment variables:

| variable | default |
|---|---|
| `WAF_DATA_DIR` | `../data/processed` |
| `WAF_RESULTS_DIR` | `../results/experiments` |
| `WAF_OAS_SITES` | `../results/maps/oas_sites.parquet` |
| `WAF_E7_FAMILIES` | `../results/maps/crs_families_D2CC_PL4.parquet` |
| `WAF_SMOKE=1` | synthetic data, a few minutes, to check the environment |

Every experiment appends one row per run to `E*_runs.csv` and skips runs that are already there, so an interrupted
notebook continues where it stopped. **Delete (or move) the published `results/experiments/E*_runs.csv` first if you
want a fresh run** — otherwise all runs are found and skipped. Switches `RUN_E1_…`–`RUN_E6_…` in cell 1 select the
experiments. `notebooks/executed/` holds the notebook with the outputs printed during the paper run.

## 6. Figures

```bash
cd scripts/figures && ./run_all.sh
# with Figure 4b recomputed from the corpus:
WAF_DATA=../../data/processed/waf_dataset_D2CC.parquet ./run_all.sh
```

Figures 1 and 2 are HTML rendered with Playwright/Chromium; their numbers are written in the scripts.
Figures 3–8 are computed from `results/experiments/`. See [`scripts/figures_v2/README.md`](../scripts/figures_v2/README.md).
