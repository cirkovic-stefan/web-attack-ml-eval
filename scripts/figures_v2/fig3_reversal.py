"""Slika 3 - efekat deduplikacije D1 -> D2: E1 (slucajna podela) naspram E2 (isti test skup bez egzaktnog preklapanja).
Ulaz: E1_runs.csv, E2_runs.csv (10 seed-ova). Stubic = srednja vrednost, brk = min-max preko seed-ova.
(a) razlika Macro-F1 D2 - D1 u procentnim poenima; (b) benign FPR za D1 i D2 na istom E2 test skupu."""
import sys, pathlib; sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent / "common"))
from style2 import *
import pandas as pd, numpy as np
import matplotlib.patches as mp
e1 = pd.read_csv(res("E1_runs.csv")); e2 = pd.read_csv(res("E2_runs.csv")); e2 = e2[e2.pair == "D1 vs D2"]
def piv(d, col): return d[d.variant.isin(["D1", "D2"])].pivot_table(index=["model", "seed"], columns="variant", values=col)
D = {n: (lambda p: (p["D2"] - p["D1"]) * 100)(piv(d, "macro_f1")) for n, d in (("E1", e1), ("E2", e2))}
F = piv(e2, "fpr_benign") * 100
fig, (a, b) = plt.subplots(1, 2, figsize=(W, 2.35), gridspec_kw=dict(wspace=.28))
x = np.arange(3); w = .36
def pbar(ax, xs, s, m, solid):
    v = s.loc[m]
    ax.bar(xs, v.mean(), w, color=MC[m] if solid else "white", edgecolor=MC[m], hatch="" if solid else "////", lw=.9)
    ax.errorbar(xs, v.mean(), yerr=[[v.mean() - v.min()], [v.max() - v.mean()]], fmt="none", **EB)
    return v.mean()
for i, m in enumerate(MODELS):
    for xs, n, solid in ((i - w / 2, "E1", False), (i + w / 2, "E2", True)):
        mu = pbar(a, xs, D[n], m, solid); v = D[n].loc[m]
        a.text(xs, (v.max() + .008) if mu > 0 else (v.min() - .008), f"{mu:+.2f}".replace("-", "\u2212"),
               ha="center", va="bottom" if mu > 0 else "top", fontsize=7.5)
    for xs, n, solid in ((i - w / 2, "D1", False), (i + w / 2, "D2", True)):
        v = F[n].loc[m]
        b.bar(xs, v.mean(), w, color=MC[m] if solid else "white", edgecolor=MC[m], hatch="" if solid else "////", lw=.9)
        b.errorbar(xs, v.mean(), yerr=[[v.mean() - v.min()], [v.max() - v.mean()]], fmt="none", **EB)
        b.text(xs, v.max() + .03, f"{v.mean():.2f}", ha="center", va="bottom", fontsize=7.5)
a.axhline(0, color=INK, lw=.7); a.set_ylim(-.25, .19)
a.set_ylabel("Macro-F1 change, D2 \u2212 D1 (pp)")
a.text(.02, .97, "D2 higher", transform=a.transAxes, fontsize=7.5, color=MUT, va="top")
a.text(.02, .03, "D2 lower", transform=a.transAxes, fontsize=7.5, color=MUT, va="bottom")
b.set_ylim(0, 1.3); b.set_ylabel("Benign FPR on the E2 test set, %")
for ax in (a, b):
    ax.set_xticks(x); ax.set_xticklabels([MN[m] for m in MODELS]); ax.tick_params(axis="x", length=0); ax.grid(axis="x", visible=False)
fig.legend(handles=[mp.Patch(facecolor="white", edgecolor=MUT, hatch="////", label="(a) E1: random split;  (b) D1"),
                    mp.Patch(facecolor=MUT, label="(a) E2: identical test set;  (b) D2"), whisker_handle("min\u2013max over 10 seeds")],
           loc="lower center", ncol=3, bbox_to_anchor=(.5, .97), columnspacing=1.4, handletextpad=.4)
sublabel(a, "a"); sublabel(b, "b")
save(fig, "fig3_reversal")
