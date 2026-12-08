# Figure rada (WAF Paper 1): kod za ponovno generisanje

Svaka figura u radu se pravi jednom skriptom iz ovog foldera. Skripte čitaju CSV rezultate
iz `results/experiments/` (izlaz notebook-a `notebooks/03_evaluation_E1_E7.ipynb`) i snimaju PNG (600 dpi) i PDF u `results/figures_paper/`.

## Pokretanje

```bash
pip install -r requirements.txt
python -m playwright install chromium        # samo jednom; potrebno za Sliku 1 i Sliku 2

# sve figure odjednom
./run_all.sh

# ili jedna figura
python3 fig6_e5s.py
```

Promenljive okruženja:

| promenljiva | značenje | podrazumevano |
|---|---|---|
| `WAF_RESULTS` | folder sa `E1_runs.csv` … `E7_runs.csv` | `<repo>/results/experiments` |
| `WAF_DATA` | `waf_dataset_D2CC.parquet`, samo za ponovni proračun Slike 4b | nije postavljeno → koristi `data/coverage.npz` |
| `WAF_OUT` | gde se snimaju figure | `<repo>/results/figures_paper` |

## Šta pravi koja skripta

| slika u radu | skripta | ulazni podaci | brojevi upisani u kod |
|---|---|---|---|
| Slika 1 – pregled istraživanja | `fig1_overview.py` (HTML → PNG/PDF) | — | **da**: tekst kartica (broj zapisa, FPR 37–51%, 542 veb-sajta, E7 …) |
| Slika 2 – pipeline i verzije korpusa | `fig2_pipeline.py` (HTML → PNG/PDF) | — | **da**: broj zapisa po verziji |
| Slika 3 – preokret zaključka o deduplikaciji | `fig3_reversal.py` | `E1_runs.csv`, `E2_runs.csv` | ne |
| Slika 4 – prenos na izostavljeni izvor | `fig4_transfer.py` | `E1_runs`, `E2_runs`, `E3_runs`, `E5_runs`, `coverage.npz` | ne |
| (Slika 4b, pomoćno) | `coverage.py` | `waf_dataset_D2CC.parquet` | ne; ispisuje medijanu (0,32 / 0,21) i udeo (43% / 8,9%) |
| Slika 5 – E4 i E5 | `fig5_dose_adapt.py` | `E4_runs.csv`, `E5_runs.csv` | ne |
| Slika 6 – E5S | `fig6_e5s.py` | `E5S_runs.csv`, `E4_runs.csv` | ne (osim oznake ose „all (~434)“ = broj adaptacionih veb-sajtova po foldu) |
| Slika 7 – E7 po grupama | `fig7_e7.py` | `E7_runs.csv`, `E7_families.csv`, `data/crs339_rules.json` | ne; usput snima `results/figures_paper/e7_family_table.csv` (izvor za Tabelu 13 i S13) |

Kada se rezultati promene, Slike 3–7 se same ažuriraju ponovnim pokretanjem. Kod Slika 1 i 2 brojeve
treba ručno promeniti u tekstu HTML-a unutar skripte (funkcije `src`, `ver`, `exp` u `fig1_overview.py`
i `blk` u `fig2_pipeline.py`).

## Struktura

```
common/style.py    zajednički izgled (font Inter, boje modela, 600 dpi, snimanje PNG+PDF)
common/figlib.py   pomoćne funkcije za HTML figure (ikone, renderovanje)
common/paths.py    putanje (WAF_RESULTS, WAF_DATA, WAF_OUT)
icons/             Lucide SVG ikone korišćene na Slikama 1 i 2 (ISC licenca)
data/              crs339_rules.json (opisi CRS 3.3.9 pravila) i coverage.npz (Slika 4b, D2-CC v1.0)
```

Font: figure koriste Inter. Ako nije instaliran, matplotlib koristi podrazumevani font
(`sudo apt install fonts-inter` ili sa https://rsms.me/inter/).

Napomena: Slika 3 sada računa vrednosti direktno iz CSV-a, a ranije su bile prepisane i zaokružene
na pet decimala. Zato se oznake mogu razlikovati u poslednjoj cifri (npr. −0,022 umesto −0,021).
