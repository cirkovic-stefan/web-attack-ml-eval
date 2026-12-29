"""Slika 4 - prenos na izostavljeni izvor. Ulaz: E1, E2, E3, E5 runs; coverage.npz (iz coverage.py ili data/).
(a) benign FPR u pet ODVOJENIH eksperimenata (log skala); stubic = srednja vrednost, brk = min-max preko seed-ova.
(b) udeo OpenAppSec benignih zahteva ciji je najblizi trening zapis napad, i izmereni FPR u E3."""
import sys, pathlib; sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent / "common"))
from style2 import *
import pandas as pd, numpy as np
e1 = pd.read_csv(res("E1_runs.csv")); e2 = pd.read_csv(res("E2_runs.csv")); e3 = pd.read_csv(res("E3_runs.csv")); e5 = pd.read_csv(res("E5_runs.csv"))
C = [("E1\nrandom split\ntrain D2", e1[e1.variant == "D2"]),
     ("E2\nmatched test\ntrain D2", e2[(e2.pair == "D1 vs D2") & (e2.variant == "D2")]),
     ("E3\nheld-out\ntrain D2", e3[(e3.setting == "source-disjoint") & (e3.variant == "D2")]),
     ("E3\nheld-out\ntrain D2-CC", e3[(e3.setting == "source-disjoint") & (e3.variant == "D2-CC")]),
     ("E5\nheld-out\nD2 + 10k target", e5[e5.method == "retrain K=10000"])]
fig = plt.figure(figsize=(W, 2.6)); gs = fig.add_gridspec(1, 2, width_ratios=[2.05, 1], wspace=.27)
ax = fig.add_subplot(gs[0]); w = .26
for i, (lab, d) in enumerate(C):
    for j, m in enumerate(MODELS):
        v = d[d.model == m].fpr_benign * 100
        bars(ax, i + (j - 1) * w, [v.mean()], [v.min()], [v.max()], m, w * .92)
    if i: ax.axvline(i - .5, color="#d1d5db", lw=.6)
ax.axvline(1.5, color=INK, lw=.8, ls="--")
ax.set_yscale("log"); ax.set_ylim(.015, 400); ax.set_yticks([.1, 1, 10, 100]); ax.yaxis.set_major_formatter(mpl.ticker.FuncFormatter(pct))
ax.set_xticks(range(5)); ax.set_xticklabels([l for l, _ in C], fontsize=7.5, linespacing=1.1); ax.tick_params(axis="x", length=0)
ax.set_xlim(-.5, 4.5); ax.grid(axis="x", visible=False); ax.set_ylabel("Benign FPR, % (log scale)")
ax.text(.5, 200, "test: training sources", ha="center", fontsize=7.5, color=MUT)
ax.text(3, 200, "test: held-out source (OpenAppSec)", ha="center", fontsize=7.5, color=MUT)
sublabel(ax, "a")
cvp = OUT / "coverage.npz" if (OUT / "coverage.npz").exists() else STATIC / "coverage.npz"
cv = np.load(cvp)
nn = [np.mean(cv["da"] < cv["d2"]) * 100, np.mean(cv["da"] < cv["d2cc"]) * 100]
fp = [e3[(e3.setting == "source-disjoint") & (e3.variant == v)].groupby("model").fpr_benign.mean().mean() * 100 for v in ["D2", "D2-CC"]]
a2 = fig.add_subplot(gs[1]); x = np.arange(2); w2 = .34
b1 = a2.bar(x - w2 / 2, nn, w2, color="#6b7280", label="nearest training\nrecord is an attack")
b2 = a2.bar(x + w2 / 2, fp, w2, color="white", edgecolor=INK, hatch="////", lw=.6, label="benign FPR in E3\n(mean of 3 models)")
for bb, v in list(zip(b1, nn)) + list(zip(b2, fp)):
    a2.text(bb.get_x() + bb.get_width() / 2, v + 1, f"{v:.1f}", ha="center", fontsize=7.5)
a2.set_xticks(x); a2.set_xticklabels(["D2 benign", "D2-CC benign"]); a2.tick_params(axis="x", length=0)
a2.set_ylim(0, 64); a2.set_ylabel("Share of OpenAppSec benign, %"); a2.grid(axis="x", visible=False)
a2.legend(loc="upper right", fontsize=7.2, handlelength=1.2)
sublabel(a2, "b")
fig.legend(handles=model_patches() + [whisker_handle("min\u2013max over seeds (a)")], loc="lower center", ncol=4,
           bbox_to_anchor=(.5, .97), columnspacing=1.3, handletextpad=.4)
save(fig, "fig4_transfer")
