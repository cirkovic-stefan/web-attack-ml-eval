"""Shared style for Figures 3-8 (IEEE Access, two-column; figures span the page width 7.16 in).
Same color + marker + line style per classifier in every figure, so models stay distinguishable in grayscale."""
import matplotlib as mpl
from paths import OUT, res, STATIC
mpl.use("Agg")
import matplotlib.pyplot as plt
from matplotlib import font_manager as fm
from matplotlib.lines import Line2D
_names = {f.name for f in fm.fontManager.ttflist}
SANS = next((n for n in ("Arial", "Helvetica", "Liberation Sans", "DejaVu Sans") if n in _names), "sans-serif")
SERIF = next((n for n in ("Times New Roman", "Liberation Serif", "Nimbus Roman") if n in _names), "serif")
mpl.rcParams.update({"hatch.linewidth": .5,
    "font.family": SANS, "font.size": 8, "axes.labelsize": 8, "xtick.labelsize": 8, "ytick.labelsize": 8,
    "legend.fontsize": 8, "axes.linewidth": .6, "axes.edgecolor": "#4b5563", "axes.labelcolor": "#111827",
    "xtick.color": "#374151", "ytick.color": "#374151", "xtick.major.size": 2.5, "ytick.major.size": 2.5,
    "xtick.major.width": .6, "ytick.major.width": .6, "xtick.minor.size": 1.5, "ytick.minor.size": 1.5,
    "axes.spines.top": False, "axes.spines.right": False, "axes.grid": True, "grid.color": "#e5e7eb",
    "grid.linewidth": .5, "axes.axisbelow": True, "legend.frameon": False, "lines.linewidth": 1.4,
    "savefig.dpi": 600, "pdf.fonttype": 42, "svg.fonttype": "none"})
W = 7.16                                    # IEEE two-column text width, inches
INK, MUT, LIGHT = "#111827", "#4b5563", "#9ca3af"
MODELS = ["xgboost", "logreg", "cnn1d"]
MN = {"xgboost": "XGBoost", "logreg": "Logistic regression", "cnn1d": "1D CNN"}
MC = {"xgboost": "#257de0", "logreg": "#f47230", "cnn1d": "#00b894"}       # validated categorical slots 1-3
MK = {"xgboost": "o", "logreg": "s", "cnn1d": "^"}
MH = {"xgboost": "", "logreg": "////", "cnn1d": "...."}   # bar hatches: models stay distinguishable in grayscale
EB = dict(ecolor=INK if False else "#111827", elinewidth=.7, capsize=1.8, capthick=.7)   # whiskers
LS = {"xgboost": "-", "logreg": (0, (4, 1.6)), "cnn1d": (0, (1.2, 1.2))}
ALERT = "#c0262d"                           # reserved: held-out group with >= 5% missed (Fig. 8)
def model_handles(lines=True, ms=4.5):
    return [Line2D([], [], color=MC[m], marker=MK[m], ls=LS[m] if lines else "", lw=1.4, ms=ms,
                   mec="white", mew=.5, label=MN[m]) for m in MODELS]
def bars(ax, x, vals, lo, hi, m, width, **kw):
    """Bars for model m with min-max whiskers; color + hatch identify the model."""
    import numpy as np
    vals, lo, hi = map(np.asarray, (vals, lo, hi))
    ax.bar(x, vals, width, color=MC[m], hatch=MH[m], edgecolor="white", lw=.4, **kw)
    ax.errorbar(x, vals, yerr=[vals - lo, hi - vals], fmt="none", **EB)
def hbars(ax, y, vals, lo, hi, m, height):
    import numpy as np
    vals, lo, hi = map(np.asarray, (vals, lo, hi))
    ax.barh(y, vals, height, color=MC[m], hatch=MH[m], edgecolor="white", lw=.4)
    ax.errorbar(vals, y, xerr=[vals - lo, hi - vals], fmt="none", **EB)
def model_patches():
    import matplotlib.patches as mp
    return [mp.Patch(facecolor=MC[m], hatch=MH[m], edgecolor="white", lw=.4, label=MN[m]) for m in MODELS]
def whisker_handle(label):
    from matplotlib.lines import Line2D
    return Line2D([], [], color="#111827", lw=.7, marker="_", ms=5, mew=.7, label=label)
def pct(v, p=None):
    return f"{v:g}"
_SUB = []
def sublabel(axes, letter, pad=3):
    _SUB.append((axes if isinstance(axes, (list, tuple)) else [axes], letter, pad))
def _place(fig):
    fig.canvas.draw(); r = fig.canvas.get_renderer(); inv = fig.transFigure.inverted()
    mine = [x for x in _SUB if x[0][0].figure is fig]
    rows = {}
    for item in mine:                                   # labels of panels in the same row share one baseline
        rows.setdefault(round(min(a.get_position().y0 for a in item[0]), 2), []).append(item)
    for items in rows.values():
        y0 = min(a.get_tightbbox(r).y0 for axes, _, _ in items for a in axes)
        for axes, letter, pad in items:
            x0 = min(a.get_position().x0 for a in axes); x1 = max(a.get_position().x1 for a in axes)
            fig.text((x0 + x1) / 2, inv.transform((0, y0 - pad))[1], f"({letter})", ha="center", va="top",
                     fontsize=8, family=SERIF, color="black")
def save(fig, name):
    _place(fig)
    for ext in ("pdf", "svg", "png"):
        fig.savefig(OUT / f"{name}.{ext}", bbox_inches="tight", pad_inches=.02, facecolor="white")
    print("saved", name)
