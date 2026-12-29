# Slike 3–8 rada (nova verzija)

Sve slike se prave direktno iz CSV rezultata u `results/experiments/`, bez ručno upisanih brojeva.

## Pokretanje (iz korena repozitorijuma)

```bash
pip install matplotlib pandas numpy
bash scripts/figures_v2/run.sh                 # sve slike
bash scripts/figures_v2/run.sh fig5_dose_adapt # jedna slika
```

Izlaz: `results/figures_paper/figN_*.pdf`, `.svg` (vektorski) i `.png` (600 dpi).
Drugi folderi se mogu zadati promenljivama `WAF_RESULTS` i `WAF_OUT`.

Slika 4(b) koristi `data/coverage.npz` (izračunato na D2-CC v1.0). Da se ponovo izračuna iz korpusa:

```bash
WAF_DATA=data/processed/waf_dataset_D2CC.parquet python3 scripts/figures_v2/coverage.py   # zahteva scikit-learn
```

| Slika | Skripta | Ulaz |
|---|---|---|
| 3 | fig3_reversal.py | E1_runs.csv, E2_runs.csv |
| 4 | fig4_transfer.py | E1, E2, E3, E5 runs; data/coverage.npz |
| 5 | fig5_dose_adapt.py | E4_runs.csv, E5_runs.csv |
| 6, 7 | fig6_7_e5s.py | E5S_runs.csv |
| 8 | fig8_e7.py | E7_runs.csv, E7_families.csv, data/crs339_rules.json |

Zajednički stil (`common/style2.py`):
- isti model ima istu boju, marker, tip linije i šrafuru u svim slikama (XGBoost plavo/krug/puna linija/bez šrafure,
  logistička regresija narandžasto/kvadrat/isprekidano/kose linije, 1D CNN zeleno/trougao/tačkasto/tačkice),
  pa se modeli razlikuju i u crno-beloj štampi; boje su provereno čitljive za daltoniste;
- stubić/tačka = srednja vrednost, brk = min–max preko seed-ova (Slika 7(a): ±1 SD preko 25 kombinacija seed/fold);
  procenti (%) i procentni poeni (pp) su naznačeni na osama;
- širina 7,16 in (IEEE dvokolonski format), slova 7–8 pt u stvarnoj veličini, oznake (a), (b) ispod panela, bez naslova panela.
