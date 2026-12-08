#!/usr/bin/env python3
"""Recompute the numbers reported in the paper from results/ and compare them with the printed values.

    python3 scripts/verify_paper_numbers.py            # all checks
    python3 scripts/verify_paper_numbers.py --verbose  # also list the checks that pass

A check passes when the value recomputed from the CSV files rounds to the value printed in the paper
(tolerance = half a unit of the last printed digit, plus a small margin). Exit code 1 if any check fails.
"""
import argparse, pathlib, sys
import numpy as np
import pandas as pd

ROOT = pathlib.Path(__file__).resolve().parent.parent
R = ROOT / "results" / "experiments"
C = ROOT / "results" / "corpus"
MODELS = ["xgboost", "logreg", "cnn1d"]
FAILS, PASSES = [], []


def check(name, got, paper, decimals):
    """got and paper in the same unit; decimals = digits printed in the paper."""
    tol = 0.5 * 10 ** (-decimals) + 1e-9 + 0.0001 * 10 ** (-decimals + 2)
    ok = abs(got - paper) <= tol
    (PASSES if ok else FAILS).append(f"{'OK  ' if ok else 'FAIL'} {name}: results={got:.{decimals + 2}f} paper={paper}")


def check_int(name, got, paper):
    (PASSES if int(got) == int(paper) else FAILS).append(
        f"{'OK  ' if int(got) == int(paper) else 'FAIL'} {name}: results={int(got)} paper={paper}")


# ── Table 6: corpus versions ──────────────────────────────────────────────────────────────────────
st = pd.read_csv(C / "stage_summary.csv").set_index("version")
for v, n in {"D0S": 13_347_527, "D1": 11_414_425, "D2": 2_248_288, "D2-CC": 2_543_951}.items():
    check_int(f"Table 6 records {v}", st.loc[v, "records"], n)
for v, p in {"D0": 74.3, "D0S": 74.0, "D1": 80.3, "D2": 0.0}.items():
    check(f"Table 6 duplicate share {v} %", st.loc[v, "duplicate share %"], p, 1)

# ── Table 8: E1 random split ──────────────────────────────────────────────────────────────────────
e1 = pd.read_csv(R / "E1_summary.csv").set_index(["model", "variant", "metric"])["mean"]
T8 = {  # variant: (F1 xgb, lr, cnn), (FPR % xgb, lr, cnn)
    "D0": ((.9948, .9923, .9951), (.05, .16, .06)), "D0S": ((.9988, .9964, .9991), (.04, .13, .04)),
    "D1": ((.9988, .9954, .9991), (.05, .24, .05)), "D2": ((.9986, .9945, .9989), (.05, .20, .07)),
    "D2-CC": ((.9982, .9932, .9988), (.07, .23, .06))}
for v, (f1, fpr) in T8.items():
    for m, a, b in zip(MODELS, f1, fpr):
        check(f"Table 8 Macro-F1 {v} {m}", e1[(m, v, "macro_f1")], a, 4)
        check(f"Table 8 FPR {v} {m} %", 100 * e1[(m, v, "fpr_benign")], b, 2)
ov = pd.read_csv(R / "E1_overlap_summary.csv").set_index(["variant", "metric"])["mean"]
for v, (a, b, c) in {"D0": (30.7, 31.4, 34.8), "D0S": (25.2, 25.9, 29.5), "D1": (28.0, 28.0, 28.0),
                     "D2": (0, 0, 0), "D2-CC": (0, 0, 0)}.items():
    for lvl, p in zip(["overlap_norm", "overlap_hash_input", "overlap_cnn_input"], (a, b, c)):
        check(f"Table 8 overlap {v} {lvl} %", 100 * ov[(v, lvl)], p, 1)

# ── Table 9: E2 paired ────────────────────────────────────────────────────────────────────────────
e2 = pd.read_csv(R / "E2_paired.csv").set_index(["comparison", "model", "metric"])
e2s = pd.read_csv(R / "E2_summary.csv").set_index(["pair", "model", "variant", "metric"])["mean"]
T9 = {("D0 → D0S", "xgboost"): (+.010, 9, 1, .014, .21, .19), ("D0 → D0S", "logreg"): (+.009, 6, 4, .232, .78, .76),
      ("D0 → D0S", "cnn1d"): (0.000, 7, 3, .322, .13, .12), ("D1 → D2", "xgboost"): (+.079, 10, 0, .002, .23, .06),
      ("D1 → D2", "logreg"): (+.082, 10, 0, .002, 1.03, .20), ("D1 → D2", "cnn1d"): (+.054, 10, 0, .002, .18, .08),
      ("D2 → D2-CC", "xgboost"): (-.016, 1, 9, .006, .06, .05), ("D2 → D2-CC", "logreg"): (-.128, 0, 10, .002, .20, .18),
      ("D2 → D2-CC", "cnn1d"): (-.009, 3, 7, .160, .06, .08)}
for (cmp_, m), (d, up, dn, p, fa, fb) in T9.items():
    row = e2.loc[(cmp_, m, "macro_f1")]
    check(f"Table 9 ΔMacro-F1 {cmp_} {m} pp", 100 * row.mean_delta, d, 3)
    check_int(f"Table 9 seeds up {cmp_} {m}", row.n_increase, up)
    check_int(f"Table 9 seeds down {cmp_} {m}", row.n_decrease, dn)
    check(f"Table 9 Wilcoxon p {cmp_} {m}", row.wilcoxon_p, p, 3)
    a, b = cmp_.split(" → "); pair = f"{a} vs {b}"
    check(f"Table 9 FPR a {cmp_} {m} %", 100 * e2s[(pair, m, a, "fpr_benign")], fa, 2)
    check(f"Table 9 FPR b {cmp_} {m} %", 100 * e2s[(pair, m, b, "fpr_benign")], fb, 2)

# ── Table 10: E3 held-out source ──────────────────────────────────────────────────────────────────
e3 = pd.read_csv(R / "E3_runs.csv")
sd = e3[e3.setting == "source-disjoint"]
T10 = {"D0": [(24.7, 22.3, 26.7), (42.5, 41.1, 43.7), (50.8, 35.4, 69.6)],
       "D0S": [(19.2, 14.9, 23.1), (36.4, 35.4, 37.8), (33.5, 21.9, 52.7)],
       "D1": [(40.7, 31.6, 49.4), (35.1, 33.5, 36.3), (32.3, 18.6, 62.5)],
       "D2": [(51.0, 44.1, 61.5), (36.8, 34.8, 37.5), (37.6, 21.1, 49.7)],
       "D2-CC": [(7.6, 6.4, 8.9), (3.7, 3.5, 3.8), (5.8, 2.7, 9.0)]}
DET10 = {"D0": (99.9, 100.0, 100.0), "D0S": (99.8, 99.9, 99.9), "D1": (99.9, 99.8, 100.0),
         "D2": (99.9, 99.7, 100.0), "D2-CC": (99.6, 98.8, 99.6)}
for v, vals in T10.items():
    for m, (mu, lo, hi), det in zip(MODELS, vals, DET10[v]):
        x = 100 * sd[(sd.variant == v) & (sd.model == m)].fpr_benign
        check(f"Table 10 FPR {v} {m} mean", x.mean(), mu, 1)
        check(f"Table 10 FPR {v} {m} min", x.min(), lo, 1)
        check(f"Table 10 FPR {v} {m} max", x.max(), hi, 1)
        check(f"Table 10 detection {v} {m}", 100 * sd[(sd.variant == v) & (sd.model == m)].attack_detection.mean(), det, 1)
ins = e3[(e3.setting == "in-source (random split)") & (e3.variant == "D2")]
for m, p in zip(MODELS, (.02, .23, .04)):
    check(f"Table 10 known source FPR {m} %", 100 * ins[ins.model == m].fpr_benign.mean(), p, 2)
for m, (a, b) in zip(MODELS, ((93.5, 91.0), (90.5, 86.7), (96.5, 93.9))):
    for v, p in (("D2", a), ("D2-CC", b)):
        check(f"Sec 6.3 SQLi recall {v} {m}", 100 * sd[(sd.variant == v) & (sd.model == m)].recall_sql_injection.mean(), p, 1)

# ── E4 (Section 6.4) ──────────────────────────────────────────────────────────────────────────────
e4 = pd.read_csv(R / "E4_runs.csv").groupby(["variant", "model"]).fpr_benign.mean() * 100
for m, (a, b) in zip(MODELS, ((50.8, 13.2), (37.1, 7.5), (25.6, 4.5))):
    check(f"E4 FPR K=0 {m}", e4[("K=0", m)], a, 1)
    check(f"E4 FPR K=10000 {m}", e4[("K=10000", m)], b, 1)

# ── Table 11: E5 ──────────────────────────────────────────────────────────────────────────────────
e5 = pd.read_csv(R / "E5_summary.csv").set_index(["model", "method", "metric"])["mean"] * 100
T11 = {"retrain K=0": [(50.8, 99.9, 1), (37.1, 99.7, 1), (36.5, 100.0, 1)],
       "retrain K=100": [(7.81, 99.9, 2), (25.3, 99.7, 1), (4.87, 100.0, 2)],
       "retrain K=1000": [(0.90, 99.7, 2), (6.81, 99.6, 2), (1.52, 100.0, 2)],
       "retrain K=10000": [(0.09, 99.4, 2), (1.04, 99.4, 2), (0.18, 99.9, 2)],
       "threshold FPR=0.01": [(0.98, 96.0, 2), (0.99, 93.4, 2), (1.06, 97.6, 2)],
       "threshold FPR=0.001": [(0.12, 77.9, 2), (0.10, 50.2, 2), (0.11, 69.8, 2)]}
for meth, vals in T11.items():
    for m, (fpr, det, d) in zip(MODELS, vals):
        check(f"Table 11 FPR {meth} {m}", e5[(m, meth, "fpr_benign")], fpr, d)
        check(f"Table 11 detection {meth} {m}", e5[(m, meth, "attack_detection")], det, 1)
for m, p in zip(MODELS, (65.8, 68.4, 62.7)):
    check(f"Table S12 SQLi recall threshold 1% {m}", e5[(m, "threshold FPR=0.01", "recall_sql_injection")], p, 1)

# ── Table 12: E5S ─────────────────────────────────────────────────────────────────────────────────
e5s = pd.read_csv(R / "E5S_summary.csv").set_index(["model", "condition", "dose", "method"])
T12 = {("K0", 0, "retrain"): [(49.2, 99.9, 1), (36.9, 99.7, 1), (38.7, 100.0, 1)],
       ("same_sites", 100, "retrain"): [(7.28, 99.9, 2), (24.7, 99.7, 1), (5.33, 100.0, 2)],
       ("other_sites", 100, "retrain"): [(7.62, 99.9, 2), (25.1, 99.7, 1), (5.24, 100.0, 2)],
       ("same_sites", 1000, "retrain"): [(0.84, 99.7, 2), (6.52, 99.6, 2), (1.08, 100.0, 2)],
       ("other_sites", 1000, "retrain"): [(0.97, 99.7, 2), (6.96, 99.6, 2), (1.39, 100.0, 2)],
       ("same_sites", 10000, "retrain"): [(0.08, 99.4, 2), (0.90, 99.4, 2), (0.12, 99.9, 2)],
       ("other_sites", 10000, "retrain"): [(0.10, 99.4, 2), (1.07, 99.4, 2), (0.17, 99.9, 2)],
       ("diversity_S1", 1000, "retrain"): [(6.60, 99.8, 2), (13.6, 99.7, 1), (6.41, 100.0, 2)],
       ("diversity_S5", 1000, "retrain"): [(2.09, 99.7, 2), (9.19, 99.6, 2), (2.12, 100.0, 2)],
       ("diversity_S25", 1000, "retrain"): [(1.21, 99.7, 2), (7.60, 99.6, 2), (1.46, 100.0, 2)],
       ("other_sites", 1000, "threshold FPR=0.01"): [(1.11, 96.5, 2), (1.09, 93.1, 2), (1.15, 98.5, 2)],
       ("other_sites", 1000, "threshold FPR=0.001"): [(0.23, 81.3, 2), (0.16, 53.2, 2), (0.23, 85.3, 2)]}
for (cond, k, meth), vals in T12.items():
    for m, (fpr, det, d) in zip(MODELS, vals):
        row = e5s.loc[(m, cond, k, meth)]
        check(f"Table 12 FPR {cond} K={k} {meth} {m}", 100 * row.fpr_benign_mean, fpr, d)
        check(f"Table 12 detection {cond} K={k} {meth} {m}", 100 * row.attack_detection_mean, det, 1)

# ── E6 (Section 6.7) ──────────────────────────────────────────────────────────────────────────────
e6 = pd.read_csv(R / "E6_runs.csv").groupby(["variant", "model"])[["macro_f1", "fpr_benign"]].mean()
base = e6.xs("D2", level="variant")
dF1 = max(abs(e6.xs(v, level="variant").macro_f1 - base.macro_f1).max() for v in ("D2 non-Latin 0.20", "D2 non-Latin 0.40", "D2 non-Latin 0.60"))
dFPR = max(abs(e6.xs(v, level="variant").fpr_benign - base.fpr_benign).max() for v in ("D2 non-Latin 0.20", "D2 non-Latin 0.40", "D2 non-Latin 0.60"))
(PASSES if dF1 <= 0.00045 else FAILS).append(f"{'OK  ' if dF1 <= 0.00045 else 'FAIL'} E6 max |ΔMacro-F1| = {dF1:.5f} (paper: ≤ 0.0004)")
(PASSES if dFPR <= 0.0015 else FAILS).append(f"{'OK  ' if dFPR <= 0.0015 else 'FAIL'} E6 max |ΔFPR| = {100 * dFPR:.3f} pp (paper: ≤ 0.1 pp)")

# ── E7 (Section 6.6, Table 13) ────────────────────────────────────────────────────────────────────
r7 = pd.read_csv(R / "E7_runs.csv")
kind = pd.read_csv(R / "E7_families.csv").set_index("family").family_kind
r7["kind"] = r7.family.map(kind)
LOFO_SEEDS = range(42, 47)


def macro(df):  # mean over seeds per group, then unweighted mean over groups
    return 100 * df.groupby("family").detection.mean().mean()


for m, (s_p, u_p, g_p) in zip(MODELS, ((99.92, 99.28, 99.23), (99.20, 98.53, 98.37), (100.0, 99.9, 99.82))):
    rule = r7[(r7.model == m) & (r7.kind == "rule")]
    seen = rule[(rule.setting == "seen") & rule.seed.isin(LOFO_SEEDS)]
    lofo = rule[(rule.setting == "unseen") & (rule.protocol == "lofo")]
    gk = rule[(rule.setting == "unseen") & (rule.protocol == "gkfold")]
    dec = 2 if m != "cnn1d" else 1
    check(f"E7 macro detection seen (46 rule groups, LoFO seeds) {m}", macro(seen), s_p, dec)
    check(f"E7 macro detection LoFO unseen (46 rule groups) {m}", macro(lofo), u_p, dec)
    check(f"E7 macro detection grouped 5-fold unseen {m}", macro(gk), g_p, 2)
    n99 = (lofo.groupby("family").detection.mean() >= 0.99).sum()
    check_int(f"E7 rule groups ≥ 99 % when unseen {m}", n99, {"xgboost": 41, "logreg": 34, "cnn1d": 44}[m])
    sup = r7[(r7.model == m) & (r7.kind != "rule")]
    s6 = sup[(sup.setting == "seen") & sup.seed.isin(LOFO_SEEDS)]
    u6 = sup[(sup.setting == "unseen") & (sup.protocol == "lofo")]
    sp, up = {"xgboost": (99.1, 81.3), "logreg": (97.2, 74.2), "cnn1d": (99.6, 81.4)}[m]
    check(f"E7 supplementary 6 groups seen {m}", macro(s6), sp, 1)
    check(f"E7 supplementary 6 groups LoFO unseen {m}", macro(u6), up, 1)
utf7 = [f for f in r7.family.unique() if "utf7" in f.lower() or "utf-7" in f.lower()]
if utf7:
    for m, p in zip(MODELS, (32.6, 18.4, 5.6)):
        x = r7[(r7.family == utf7[0]) & (r7.model == m) & (r7.setting == "unseen") & (r7.protocol == "lofo")]
        check(f"Table 13 UTF-7 XSS LoFO unseen {m}", 100 * x.detection.mean(), p, 1)
else:
    FAILS.append("FAIL Table 13: UTF-7 group not found in E7_runs.csv (family names: see E7_families.csv)")

# ── report ────────────────────────────────────────────────────────────────────────────────────────
ap = argparse.ArgumentParser(); ap.add_argument("--verbose", action="store_true"); a = ap.parse_args()
if a.verbose:
    print("\n".join(PASSES))
print("\n".join(FAILS))
print(f"\n{len(PASSES)} checks match the paper, {len(FAILS)} differ.")
sys.exit(1 if FAILS else 0)
