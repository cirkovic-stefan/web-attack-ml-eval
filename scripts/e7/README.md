# E7 — CRS-defined attack groups (Section 4.5, 5.3, 6.6)

`9_crs_families.py` replays every attack record of D2-CC through CRS 3.3.9 at **paranoia level 4** (coverage only:
benign records are not sent) and assigns each record to a group.

Assignment rule: the primary group of a record is the rule of its own class (941xxx XSS, 942xxx SQLi, 930xxx path
traversal, 932xxx command execution) with the lowest paranoia level, then the lowest frequency within the class.
libinjection (941100, 942100) and the PL4 special-character counters (942420–942432, 942460) never define a group.
A rule becomes a group if it is primary for ≥ 1,000 records. Records without a content rule are split into
deterministic subtypes; together with "libinjection only" this gives the 6 supplementary groups → 46 + 6 = 52.
`crs339_rules.json` (paranoia level and message of every CRS 3.3.9 rule) must stay next to the script.

```bash
# 1. replay (resumable, 50k-record parts; starts the container at PL4 with a JSON audit log)
python3 scripts/e7/9_crs_families.py replay --data data/processed/waf_dataset_D2CC.parquet \
        --out data/crs/e7_replay_pl4/crs_pl4 --audit-log data/crs/e7_replay_pl4/auditlog/audit.json \
        --image owasp/modsecurity-crs:nginx@sha256:d5075e29201de332751b1a691186944ae0af1f4d9dda37275daa342d18117902
#    quick check: add --per-class 5000 ; manual container: add --no-auto

# 2. group assignment
python3 scripts/e7/9_crs_families.py assign --rules data/crs/e7_replay_pl4/crs_pl4 \
        --data data/processed/waf_dataset_D2CC.parquet --out results/maps/crs_families_D2CC_PL4
```

Outputs:

- `crs_families_D2CC_PL4.parquet` — one row per attack record: `_k` (MD5 of lower-cased, whitespace-collapsed
  text), label, source, CRS status, fired rules, `family`, `family_kind`, `primary_rule`, `holdout`. **No request
  text**; published in `results/maps/`.
- `crs_families_D2CC_PL4_report.xlsx` and `crs_families_D2CC_PL4_Family/` (one CSV per group + `_index.csv`) —
  contain request text for manual review; keep them in `data/e7_families/`. `_index.csv` is published as
  `results/e7/crs_families_index.csv`.

For a CRS image other than 3.3.9: `python3 9_crs_families.py meta --crs-rules-dir <rules/> --out crs_rules.json`
and pass `--rule-meta crs_rules.json` to `assign`.

## Training protocol (notebook `03_evaluation_E1_E7.ipynb`, section E7)

- **LoFO**: each of the 52 groups left out alone → 52 models per seed, seeds 42–46.
- **Grouped 5-fold**: the groups of each class are spread over 5 folds and left out together → 5 models per seed,
  seeds 42–51, new split per seed (`E7_folds_seed*.csv`).
- The "seen" model is shared by both protocols (one per seed). Half of every group (≤ 10,000 records) and 20,000
  benign records are the test set and never enter training. Per-class training size is the same for all models of a
  seed: 100,000 benign / XSS / SQLi, 39,178 path traversal, 12,443 command execution (group-balanced sampling).
- About 320 training sets × 3 models; ≈10–14 h on one H200. The cell resumes where it stopped.
