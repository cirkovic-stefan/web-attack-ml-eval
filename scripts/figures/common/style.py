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
def save(fig,name):
    fig.savefig(OUT / f"{name}.png",bbox_inches="tight",facecolor="white")
    fig.savefig(OUT / f"{name}.pdf",bbox_inches="tight",facecolor="white")
