import sys, pathlib; sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent / "common"))
from style import *
import numpy as np
import pandas as pd
_e1 = pd.read_csv(res("E1_runs.csv")).groupby(["variant", "model"]).macro_f1.mean()
_e2 = pd.read_csv(res("E2_runs.csv")); _e2 = _e2[_e2.pair == "D1 vs D2"].groupby(["variant", "model"])[["macro_f1", "fpr_benign"]].mean()
E1 = {m: (_e1["D1", m], _e1["D2", m]) for m in MODELS}                                   # E1: random split
E2 = {m: (_e2.loc[("D1", m), "macro_f1"], _e2.loc[("D2", m), "macro_f1"]) for m in MODELS}  # E2: identical test
F2 = {m: (_e2.loc[("D1", m), "fpr_benign"] * 100, _e2.loc[("D2", m), "fpr_benign"] * 100) for m in MODELS}
fig,axs=plt.subplots(1,3,figsize=(7.2,2.55),gridspec_kw=dict(wspace=.12,width_ratios=[1,1,1]))
def panel(ax,data,fmt,better_high,title,sub,xl,log=False):
    ys=np.arange(3)[::-1]
    for y,m in zip(ys,MODELS):
        a,b=data[m]; good=(b>a)==better_high; c=GOOD if good else BAD
        ax.annotate("",xy=(b,y),xytext=(a,y),arrowprops=dict(arrowstyle="-|>",color=c,lw=1.6,mutation_scale=9,shrinkA=4,shrinkB=4))
        ax.scatter([a],[y],s=34,color=GREY,zorder=3,edgecolor="white",lw=1)
        ax.scatter([b],[y],s=34,color=c,zorder=3,edgecolor="white",lw=1)
        lo,hi=(b,a) if b<a else (a,b)
        ax.text(lo,y+.24,fmt(lo),ha="center",fontsize=6.8,color=c if lo==b else MUT)
        ax.text(hi,y+.24,fmt(hi),ha="center",fontsize=6.8,color=c if hi==b else MUT)
    ax.set_yticks(ys); ax.set_yticklabels([MN[m] for m in MODELS],color=INK,fontweight="semibold")
    ax.set_ylim(-.6,2.7); ax.grid(axis="y",visible=False)
    if log: ax.set_xscale("log")
    ax.set_xlabel(xl,fontsize=7.4,color=MUT)
    ax.set_title(title,color=INK); ax.text(0,1.005,sub,transform=ax.transAxes,fontsize=7,color=MUT,va="bottom")
def dpanel(ax,data,title,sub):
    ys=np.arange(3)[::-1]
    for y,m in zip(ys,MODELS):
        a,b=data[m]; dv=(b-a)*100; c=GOOD if dv>0 else BAD
        ax.barh(y,dv,height=.5,color=c)
        ax.text(dv+(.006 if dv>0 else -.006),y,f"{dv:+.3f}".replace("-","−"),va="center",ha="left" if dv>0 else "right",fontsize=7.4,color=c,fontweight="bold")
    ax.axvline(0,color="#334155",lw=.8)
    ax.set_xlim(-.165,.14); ax.set_yticks(ys); ax.set_yticklabels([MN[m] for m in MODELS],color=INK,fontweight="semibold")
    ax.set_ylim(-.6,2.6); ax.grid(axis="y",visible=False)
    ax.set_xlabel("Δ Macro-F1, D2 − D1 (pp)",fontsize=7.4,color=MUT)
    ax.text(-.16,2.45,"D2 worse",fontsize=6.8,color=BAD,ha="left"); ax.text(.13,2.45,"D2 better",fontsize=6.8,color=GOOD,ha="right")
    ax.set_title(title,color=INK); ax.text(0,1.005,sub,transform=ax.transAxes,fontsize=7,color=MUT,va="bottom")
dpanel(axs[0],E1,"(a) Random split (E1)\n","test shares text with training")
dpanel(axs[1],E2,"(b) Overlap-free split (E2)\n","identical test, no shared text")
axs[1].set_yticklabels([])
panel(axs[2],F2,lambda v:f"{v:.2f}%",False,"(c) Overlap-free split (E2)\n","benign false positive rate",
      "Benign FPR, %  (lower is better, log scale)",log=True)
axs[2].set_xlim(.04,2); axs[2].set_yticklabels([])
axs[2].set_xticks([.05,.1,.2,.5,1]); axs[2].set_xticklabels(["0.05","0.1","0.2","0.5","1"])
axs[2].xaxis.set_minor_formatter(mpl.ticker.NullFormatter())
from matplotlib.lines import Line2D
h=[Line2D([],[],marker="o",ls="",color=GREY,ms=5,label="D1 (before deduplication)"),
   Line2D([],[],marker="o",ls="",color=GOOD,ms=5,label="D2 (after exact deduplication)")]
fig.legend(handles=h,loc="lower center",ncol=2,bbox_to_anchor=(.68,-.13),handletextpad=.2,columnspacing=1.6)
fig.text(.5,1.07,"Deduplication looks harmful under a random split, but helps once train–test overlap is removed",ha="center",fontsize=9,fontweight="bold",color=INK)
save(fig,"fig3_reversal")
