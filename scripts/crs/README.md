# OWASP CRS scripts (Section 3, Supplementary S1–S5)

All scripts send real HTTP requests through OWASP CRS 3.3.9 / ModSecurity 3.0.14 in the pinned image

```
owasp/modsecurity-crs:nginx@sha256:d5075e29201de332751b1a691186944ae0af1f4d9dda37275daa342d18117902
```

and read the fired rules from the ModSecurity JSON audit log. Defaults: inbound anomaly threshold 5,
paranoia level 1 unless stated. A small built-in backend (port 8081, always `200`) sits behind CRS.

| Script | Source | Role in the paper | Main output |
|---|---|---|---|
| `crs_accesslog_validate.py` | Zaker access log | Filter D0 → D0S (CRS PL1 on the original request: method, target, User-Agent, Referer); Table S1 with `--compare-validator`; S2 review sample with `--e1-sample` | `keys.parquet`, `lines.parquet`, `summary_*.csv`, `compare_validator.csv`, `run_meta.json` |
| `validacija.py` | — | Regex validator for XSS/SQLi used as the contrast in Table S1 (imported by the script above) | — |
| `6_crs_replay_toniot.py` | ToN-IoT | Benign screening (21 excluded); attack replay for diagnostics only | `toniot_benign_crs_pl1_clean.parquet`, `toniot_crs_*.{csv,json,xlsx}` |
| `7_crs_ablation_screen_toniot.py` | ToN-IoT | Table 4: representations A (raw), B (payload in parameter), C/D (decoded), neutral headers | `toniot_ablation_*` |
| `4_crs_screen_commoncrawl.py` | Common Crawl | Filter of the D2-CC extension (1,701 of 457,743 excluded) | `commoncrawl_crs_pl1_{clean,excluded,decisions}.parquet` |
| `5_crs_replay_openappsec.py` | OpenAppSec | Reference measurement on the held-out source, full requests; **no filtering** | `oas_crs_decisions_pl1.parquet`, `oas_crs_summary.csv` |
| `3_crs_recall_fpr_v3.py` | D2 / D2-CC payloads | Table 5 and S8: PL1–4, each payload in one GET parameter | `crs_D2CC.csv`, `crs_D2CC_PL{1..4}_status.parquet` |

Common options: `--auto` (the script starts and removes the container; needs Docker access), `--limit N`
(quick check), `--workers`, `--image`. Without `--auto` the script prints the `docker run` command and reads the
audit log from `--audit-log`.

CRS decides only about **benign** records (filter) and about **sources/subsets** of attacks (diagnostics). No single
attack record is removed because of a CRS decision; ToN-IoT attacks are corrected by the payload-presence rule in
`notebooks/01_corpus_pipeline.ipynb` (Section 3.3).

Encoding check (Supplementary S5): the client code was verified with a local echo server — 1,199 payloads
including `%`, `&`, `+`, `=`, `#`, null bytes, line breaks and non-ASCII text arrived byte-identical.
<!-- TODO(authors): the echo-server check script is not in this repository yet. -->

The `--compare-validator` option imports `validacija.py` from this folder, so run the script from `scripts/crs/`
or put this folder on `PYTHONPATH`.
