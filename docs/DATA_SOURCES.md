# Data sources

Ten public sources in five groups (paper, Table 2). None of them is redistributed here; download them from the
publisher, respect their licences, and place them as shown. Folder names are the defaults used by the notebooks
and scripts (`data/` is ignored by git).

| Group | Source | Where to get it | Place in |
|---|---|---|---|
| 1 | **ToN-IoT** HTTP logs (Zeek `http.log` style CSV) — `benign.csv`, `xss.csv`, `sql_injection.csv` | UNSW ToN_IoT datasets, N. Moustafa (2021), doi:10.1016/j.scs.2021.102994 | `data/raw/toniot/` |
| 2 | **Zaker** e-commerce access log (10,365,152 lines, January 2019) | Harvard Dataverse, doi:10.7910/DVN/3QBYB5 | `data/raw/zaker/access.log` |
| 3 | **OpenAppSec** WAF Comparison Project — `Legitimate/*.json` (692 recordings), `Malicious/*.json` | https://github.com/openappsec/waf-comparison-project (malicious payloads from https://github.com/mgm-sp/WAF-Payload-Collection) | `data/raw/openappsec/{Legitimate,Malicious}/` |
| 4 | Payload repositories: PayloadsAllTheThings, SecLists, Offensive-Payloads, OS_Command_Payload_List, command-injection-payload-list | GitHub (refs [17]–[21] of the paper) | `data/raw/payload_repos/{xss,sql_injection,path_traversal,command_injection}/*.txt` |
| 4 | IMDb reviews (Maas et al., 2011) — natural-language benign text | https://ai.stanford.edu/~amaas/data/sentiment/ | `data/raw/payload_repos/benign/IMDb.txt` (one review per line) |
| 5 | **Common Crawl** URLs with parameters (D2-CC only; 457,743 URLs, ~50k domains, CC-MAIN-2026-39, seed 42) | https://commoncrawl.org (URL index) | `data/raw/commoncrawl/commoncrawl_CC-MAIN-2026-39_seed42.parquet` (column `url`) |

## Payload repository files

The pipeline reads every `*.txt` file in each class folder (`notebooks/01_corpus_pipeline.ipynb`, configuration
`PATT_SOURCES`); the class is taken from the folder name, and files with other extensions (`.md`, `.csv`, no
extension) are not read. The exact files used for the paper, with SHA-256, are listed in
`results/corpus/raw_sources_SHA256SUMS.txt` (lines starting with `payload_repos/`), together with the hashes of all
other raw inputs.

Three of the lists were compiled by the authors from the public repositories and are part of the payload
repository group: `xss/xss_payloads_stefan_rad.txt`, `sql_injection/sqli_clean_le300_stefan_rad.txt` and
`command_injection/command_injection_payloads_stefan_rad_novi.txt`. Like the other lists they stay in
`data/raw/payload_repos/` (not redistributed here); their SHA-256 is in `results/corpus/raw_sources_SHA256SUMS.txt`.

```bash
(cd data/raw && sha256sum -c ../../results/corpus/raw_sources_SHA256SUMS.txt)
```

## Licences and privacy

- Check the licence of each source before redistributing anything derived from it.
- Some original requests (Zaker, OpenAppSec, Common Crawl) contain strings that look like personal data,
  tokens or session identifiers. For that reason the processed corpora D0–D2-CC are not published without
  restriction; this repository publishes only hash-key maps, rule IDs, web-site names and aggregate results.
- The SHA-256 manifest `results/corpus/SHA256SUMS.txt` lets you check that a rebuilt corpus matches the paper.
