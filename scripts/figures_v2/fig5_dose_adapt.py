"""Slika 5 - smanjenje laznih alarma na izostavljenom izvoru (3 seed-a). Ulaz: E4_runs.csv, E5_runs.csv.
Tacka/stubic = srednja vrednost, brk = min-max preko 3 seed-a.
(a)-(b) E4: FPR i detekcija u zavisnosti od K (Common Crawl zamene, fiksan benigni budzet, napadi nepromenjeni).
(c)-(d) E5: FPR i detekcija za retraining sa K ciljnih zahteva i za podesavanje praga (ceo kalibracioni skup)."""
import sys, pathlib; sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent / "common"))
from style2 import *
import pandas as pd, numpy as np
e4 = pd.read_csv(res("E4_runs.csv")); e5 = pd.read_csv(res("E5_runs.csv"))
fig = plt.figure(figsize=(W, 4.5)); gs = fig.add_gridspec(2, 2, hspace=.5, wspace=.3)
a = fig.add_subplot(gs[0, 0]); b = fig.add_subplot(gs[0, 1])
g = e4.groupby(["model", "dose"])[["fpr_benign", "attack_detection"]].agg(["mean", "min", "max"]) * 100
for j, m in enumerate(MODELS):
    q = g.loc[m]; x = q.index / 1000 + (j - 1) * .5
    for ax, c in ((a, "fpr_benign"), (b, "attack_detection")):
        mu = q[(c, "mean")]
        ax.errorbar(x, mu, yerr=[mu - q[(c, "min")], q[(c, "max")] - mu], color=MC[m], ls=LS[m], marker=MK[m], ms=5,
                    mec="white", mew=.5, elinewidth=.7, capsize=1.8, capthick=.7, ecolor=MC[m])
a.set_ylim(0, 55); a.set_ylabel("Benign FPR, %"); b.set_ylim(98, 100.1); b.set_ylabel("Attack detection, %")
for ax in (a, b):
    ax.set_xticks([0, 10, 30, 50]); ax.set_xticklabels(["0", "10k", "30k", "50k"]); ax.set_xlim(-3, 53)
    ax.set_xlabel("K: Common Crawl records replacing benign records")
b.text(.97, .05, "attack training data unchanged", transform=b.transAxes, ha="right", fontsize=7.5, color=MUT)
sublabel(a, "a"); sublabel(b, "b")
meth = [("retrain K=0", "No adaptation"), ("retrain K=100", "Retrain, K = 100"), ("retrain K=1000", "Retrain, K = 1,000"),
        ("retrain K=10000", "Retrain, K = 10,000"), ("threshold FPR=0.01", "Threshold, 1%*"), ("threshold FPR=0.001", "Threshold, 0.1%*")]
c = fig.add_subplot(gs[1, 0]); d = fig.add_subplot(gs[1, 1], sharey=c)
y = np.arange(len(meth))[::-1]; h = .27
q = e5.groupby(["method", "model"])[["fpr_benign", "attack_detection"]].agg(["mean", "min", "max"]) * 100
for j, m in enumerate(MODELS):
    yy = y + (1 - j) * h
    for ax, col in ((c, "fpr_benign"), (d, "attack_detection")):
        hbars(ax, yy, [q.loc[(k, m), (col, "mean")] for k, _ in meth], [q.loc[(k, m), (col, "min")] for k, _ in meth],
              [q.loc[(k, m), (col, "max")] for k, _ in meth], m, h * .9)
for ax in (c, d): ax.axhline(1.5, color=MUT, lw=.6, ls="--"); ax.grid(axis="y", visible=False); ax.tick_params(axis="y", length=0)
c.set_xscale("log"); c.set_xlim(.05, 100); c.set_xticks([.1, 1, 10, 100]); c.xaxis.set_major_formatter(mpl.ticker.FuncFormatter(pct))
c.set_yticks(y); c.set_yticklabels([l for _, l in meth]); c.set_xlabel("Benign FPR, % (log scale)")
d.set_xlim(40, 100); d.set_xlabel("Attack detection, %"); plt.setp(d.get_yticklabels(), visible=False)
c.text(2.2, .55, "* threshold set on the full 5%\n   calibration pool (36,075\n   requests), not on K requests", fontsize=7.2, color=MUT, va="center")
sublabel(c, "c"); sublabel(d, "d")
fig.legend(handles=model_handles() + [whisker_handle("min\u2013max over 3 seeds")], loc="lower center", ncol=4,
           bbox_to_anchor=(.5, .97), columnspacing=1.3)
save(fig, "fig5_dose_adapt")
