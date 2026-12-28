# Notebooks

Run them in this order (Jupyter's working directory must be `notebooks/`; all paths are relative to it).

| Notebook | What it does | Reads | Writes |
|---|---|---|---|
| `01_corpus_pipeline.ipynb` | Builds the corpus versions D0 → D0S → D1 → D2 and D2-CC, freezes them with SHA-256 manifests and validates invariants | `../data/raw/`, `../data/crs/` | `../data/processed/` |
| `02_corpus_audits.ipynb` | Non-Latin filter variants (used by E6), near-duplicate (Levenshtein / SimHash) audit | `../data/processed/` | `../data/processed/E4_nonlatin/`, `../results/figures_audit/` |
| `03_evaluation_E1_E7.ipynb` | Trains and evaluates XGBoost, logistic regression and 1D CNN in experiments E1–E7 | `../data/processed/`, `../results/maps/` | `../results/experiments/` |

`03_evaluation_E1_E7.ipynb` is saved **without outputs**. Its code is the code of the paper run; the only
differences are the default paths (repository layout) and the E5S cell, which additionally writes
`E5S_overlap.csv` / `E5S_variability.csv` (read-only checks that do not change any model result).
The paper runs did not include these checks; `E5S_overlap.csv` in `results/experiments/` was written afterwards by
`scripts/e5s/12_e5s_content_overlap.py`, which rebuilds the same index sets without training.

## `executed/` — what was actually run for the paper

The evaluation ran on a GPU server with `papermill`, in two runs. Results never get overwritten: every cell appends
to `E*_runs.csv` and skips runs that already exist, so a later run only computes what is missing.

| File | Run | Content |
|---|---|---|
| `executed/03_evaluation_E1_E7_executed.ipynb` | **final run** | All cells with outputs. E5S with the final merge of OpenAppSec recordings into **542 web sites** — the numbers in Table 12 and Figure 6. |
| `executed/logs/run2_E5S542_final.log` | final run | papermill log of the run above |
| `executed/03_evaluation_run1_E7_full_log.ipynb` | first run | Full training log of **E7** (every LoFO / grouped 5-fold model). Its E5S section used an earlier merge (576 sites) and is **superseded** by the final run; its E5S numbers are not in the paper. |
| `executed/logs/run1_E5S576_E7.log` | first run | papermill log of the run above |

All result files in `../results/experiments/` correspond to the final state after both runs
(check: `python3 ../scripts/verify_paper_numbers.py`).
