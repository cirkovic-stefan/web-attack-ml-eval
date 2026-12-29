"""Slike 6 i 7 - E5S (podela po veb-sajtovima, 5 seed-ova x 5 foldova). Ulaz: E5S_runs.csv.
Foldovi se usrednjavaju unutar seed-a; stubic = srednja vrednost 5 seed-ova, brk = min-max per-seed srednjih vrednosti.
Slika 6: FPR uz zahteve sa istih ili drugih sajtova, (a) K = 1,000, (b) K = 10,000; prikazan je i FPR bez adaptacije.
Slika 7: (a) uvek 1,000 zahteva sa 1, 5, 25 ili svih sajtova (brk = +-1 SD preko 25 kombinacija seed/fold);
         (b) FPR i (c) detekcija za retraining i prag pri istom K = 10,000."""
import sys, pathlib; sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent / "common"))
from style2 import *
import pandas as pd, numpy as np
import matplotlib.patches as mp
s = pd.read_csv(res("E5S_runs.csv"))
S = s.groupby(["condition", "dose", "method", "model", "seed"])[["fpr_benign", "attack_detection"]].mean() * 100   # per seed
A = S.groupby(["condition", "dose", "method", "model"]).agg(["mean", "min", "max"])
x = np.arange(3); w = .36
# ---- Slika 6
fig, axs = plt.subplots(1, 2, figsize=(W, 2.4), gridspec_kw=dict(wspace=.25))
base = {m: A.loc[("K0", 0, "retrain", m), ("fpr_benign", "mean")] for m in MODELS}
for ax, k, lab in zip(axs, [1000, 10000], "ab"):
    top = 0
    for i, m in enumerate(MODELS):
        for xs, cond, solid in ((i - w / 2, "same_sites", False), (i + w / 2, "other_sites", True)):
            r = A.loc[(cond, k, "retrain", m), "fpr_benign"]
            ax.bar(xs, r["mean"], w, color=MC[m] if solid else "white", edgecolor=MC[m], hatch="" if solid else "////", lw=.9)
            ax.errorbar(xs, r["mean"], yerr=[[r["mean"] - r["min"]], [r["max"] - r["mean"]]], fmt="none", **EB)
            ax.text(xs, r["max"] * 1.0 + .0, "", fontsize=1)
            ax.annotate(f"{r['mean']:.2f}", (xs, r["max"]), xytext=(0, 2), textcoords="offset points", ha="center", va="bottom", fontsize=7.5)
            top = max(top, r["max"])
    ax.set_ylim(0, top * 1.45); ax.set_xticks(x); ax.set_xticklabels([MN[m] for m in MODELS]); ax.tick_params(axis="x", length=0)
    ax.grid(axis="x", visible=False); ax.set_ylabel("Benign FPR on evaluation websites, %", fontsize=7.5)
    ax.text(.02, .97, f"K = {k:,} retraining requests\nwithout adaptation: {base['xgboost']:.1f} / {base['logreg']:.1f} / {base['cnn1d']:.1f}%",
            transform=ax.transAxes, fontsize=7.5, va="top", color=INK, linespacing=1.3)
    sublabel(ax, lab)
fig.legend(handles=[mp.Patch(facecolor="white", edgecolor=MUT, hatch="////", label="requests from the evaluation websites (held-back records)"),
                    mp.Patch(facecolor=MUT, label="requests from other websites"), whisker_handle("min\u2013max over 5 seeds")],
           loc="lower center", ncol=3, bbox_to_anchor=(.5, .97), columnspacing=1.2, handletextpad=.4, fontsize=7.5)
save(fig, "fig6_e5s_adaptation")
# ---- Slika 7
fig = plt.figure(figsize=(W, 2.5)); gs = fig.add_gridspec(1, 3, wspace=.4, width_ratios=[1.15, 1, 1])
a = fig.add_subplot(gs[0])
N_ALL = int(round(s[s.condition == "other_sites"].n_sites.mean()))
X = [("diversity_S1", "1"), ("diversity_S5", "5"), ("diversity_S25", "25"), ("other_sites", f"all\n(~{N_ALL})")]
rt = s[(s.method == "retrain") & (s.dose == 1000)]
for j, m in enumerate(MODELS):
    mu = [rt[(rt.condition == c) & (rt.model == m)].fpr_benign.mean() * 100 for c, _ in X]
    sd = [rt[(rt.condition == c) & (rt.model == m)].fpr_benign.std() * 100 for c, _ in X]
    a.errorbar(np.arange(4) + (j - 1) * .07, mu, yerr=sd, color=MC[m], ls=LS[m], marker=MK[m], ms=5, mec="white", mew=.5,
               elinewidth=.7, capsize=1.8, capthick=.7, ecolor=MC[m])
a.set_xticks(range(4)); a.set_xticklabels([l for _, l in X]); a.set_ylim(0, 21); a.set_xlim(-.3, 3.3)
a.set_xlabel("Number of adaptation websites"); a.set_ylabel("Benign FPR, %")
a.text(.97, .97, "total fixed:\n1,000 requests", transform=a.transAxes, ha="right", va="top", fontsize=7.5, color=INK,
       bbox=dict(boxstyle="round,pad=.3", fc="#f3f4f6", ec="none"))
sublabel(a, "a")
meth = [("retrain", "Retrain"), ("threshold FPR=0.01", "Thresh.\n1%"), ("threshold FPR=0.001", "Thresh.\n0.1%")]
b = fig.add_subplot(gs[1]); c = fig.add_subplot(gs[2]); w3 = .26
for j, m in enumerate(MODELS):
    xx = np.arange(3) + (j - 1) * w3
    for ax, col in ((b, "fpr_benign"), (c, "attack_detection")):
        r = [A.loc[("other_sites", 10000, k, m), col] for k, _ in meth]
        bars(ax, xx, [q["mean"] for q in r], [q["min"] for q in r], [q["max"] for q in r], m, w3 * .92)
for ax in (b, c):
    ax.set_xticks(range(3)); ax.set_xticklabels([l for _, l in meth], fontsize=7.5); ax.tick_params(axis="x", length=0); ax.grid(axis="x", visible=False)
    ax.set_title("same K = 10,000 requests", fontsize=7.5, color=MUT, loc="center", pad=3)
b.set_ylabel("Benign FPR, %"); b.set_ylim(0, 1.3); c.set_ylabel("Attack detection, %"); c.set_ylim(40, 100)
sublabel(b, "b"); sublabel(c, "c")
fig.legend(handles=model_handles() + [whisker_handle("(a) \u00b11 SD over 25 seed\u2013fold pairs; (b, c) min\u2013max over 5 seeds")],
           loc="lower center", ncol=4, bbox_to_anchor=(.5, .98), columnspacing=1, handletextpad=.3, fontsize=7.3)
save(fig, "fig7_e5s_websites")
