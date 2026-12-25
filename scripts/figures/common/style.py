import matplotlib as mpl
from paths import OUT, res, RESULTS, DATA, STATIC
mpl.use("Agg")
import matplotlib.pyplot as plt
from matplotlib import font_manager as fm
for f in fm.findSystemFonts():
    if "Inter" in f: fm.fontManager.addfont(f)
mpl.rcParams.update({"font.family":"Inter","font.size":8,"axes.edgecolor":"#94a3b8","axes.linewidth":.6,
 "axes.labelcolor":"#334155","xtick.color":"#475569","ytick.color":"#334155","xtick.labelsize":7.5,"ytick.labelsize":8,
 "axes.spines.top":False,"axes.spines.right":False,"axes.grid":True,"grid.color":"#eef2f7","grid.linewidth":.6,
 "axes.axisbelow":True,"axes.titleweight":"bold","axes.titlesize":8.8,"axes.titlelocation":"left","axes.titlepad":6,
 "legend.frameon":False,"legend.fontsize":7.5,"savefig.dpi":600,"pdf.fonttype":42,"xtick.major.size":2.5,"ytick.major.size":0})
INK,MUT="#0f172a","#64748b"
MC={"xgboost":"#2a78d6","logreg":"#eb6834","cnn1d":"#1baf7a"}
MN={"xgboost":"XGBoost","logreg":"Logistic regression","cnn1d":"1D CNN"}
MODELS=["xgboost","logreg","cnn1d"]
GOOD,BAD,GREY="#0f8a68","#c0262d","#9aa5b4"
# IEEE Access: no panel titles; label each subfigure "(a)", "(b)", ... centered below it, Times New Roman 8 pt.
_names = {f.name for f in fm.fontManager.ttflist}
SERIF = next((n for n in ("Times New Roman", "Liberation Serif", "Nimbus Roman") if n in _names), "serif")
_SUBLABELS = []
def sublabel(axes, letter, pad=4):
    """Register a subfigure label; placed by save() below the lowest text of `axes` (one Axes or a list)."""
    _SUBLABELS.append((axes if isinstance(axes, (list, tuple)) else [axes], letter, pad))
def _place_sublabels(fig):
    fig.canvas.draw(); r = fig.canvas.get_renderer(); inv = fig.transFigure.inverted()
    mine = [x for x in _SUBLABELS if x[0][0].figure is fig]
    if not mine: return
    # all panels of one figure sit in one row, so the labels share one baseline below the lowest panel text
    y0 = min(a.get_tightbbox(r).y0 for axes, _, _ in mine for a in axes)
    for axes, letter, pad in mine:
        x0 = min(a.get_position().x0 for a in axes); x1 = max(a.get_position().x1 for a in axes)
        y = inv.transform((0, y0 - pad))[1]
        fig.text((x0 + x1) / 2, y, f"({letter})", ha="center", va="top", fontsize=8, family=SERIF, color="black")
def save(fig,name):
    _place_sublabels(fig)
    fig.savefig(OUT / f"{name}.png",bbox_inches="tight",facecolor="white")
    fig.savefig(OUT / f"{name}.pdf",bbox_inches="tight",facecolor="white")
