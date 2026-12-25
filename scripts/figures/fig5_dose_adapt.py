import sys, pathlib; sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent / "common"))
from style import *
import pandas as pd, numpy as np
e4=pd.read_csv(res("E4_runs.csv")); e5=pd.read_csv(res("E5_runs.csv"))
fig=plt.figure(figsize=(7.2,2.9)); gs=fig.add_gridspec(1,4,width_ratios=[1.05,.66,.85,.85],wspace=.1)
ax=fig.add_subplot(gs[0])
for m in MODELS:
    g=e4[e4.model==m].groupby("dose").fpr_benign.agg(["mean","min","max"])*100; x=g.index/1000
    ax.fill_between(x,g["min"],g["max"],color=MC[m],alpha=.14,lw=0)
    ax.plot(x,g["mean"],color=MC[m],lw=1.8,marker="o",ms=4,mec="white",mew=1)
ax.set_xlim(-3,54); ax.set_ylim(0,56); ax.set_xticks([0,10,30,50]); ax.set_xticklabels(["0","10k","30k","50k"])
ax.set_xlabel("K: Common Crawl records\n(fixed benign budget 100k)",fontsize=7.4,color=MUT)
ax.set_ylabel("Benign FPR on OpenAppSec, %")
det_min=np.floor(e4.groupby(["model","dose"]).attack_detection.mean().min()*1000)/10   # lowest mean detection, rounded down
ax.text(30,24,f"attack detection\nstays ≥ {det_min:.1f}%",fontsize=6.8,color=MUT,ha="center")
sublabel(ax,"a")
meth=[("retrain K=0","No adaptation"),("retrain K=100","Retrain, K = 100"),("retrain K=1000","Retrain, K = 1,000"),
      ("retrain K=10000","Retrain, K = 10,000"),("threshold FPR=0.01","Threshold, target 1%"),("threshold FPR=0.001","Threshold, target 0.1%")]
ys=np.arange(len(meth))[::-1]
axf=fig.add_subplot(gs[2]); axd=fig.add_subplot(gs[3],sharey=axf)
for y,(k,lab) in zip(ys,meth):
    for j,m in enumerate(MODELS):
        d=e5[(e5.method==k)&(e5.model==m)]; off=(j-1)*.18
        axf.scatter(d.fpr_benign.mean()*100,y+off,s=22,color=MC[m],zorder=3,edgecolor="white",lw=.6)
        axd.scatter(d.attack_detection.mean()*100,y+off,s=22,color=MC[m],zorder=3,edgecolor="white",lw=.6)
for a in (axf,axd):
    a.axhspan(1.55,2.45,color="#e9f7f1",lw=0,zorder=0)  # highlight K=10k row
axf.set_yticks(ys); axf.set_yticklabels([l for _,l in meth],color=INK)
for t in axf.get_yticklabels()[3:4]: t.set_fontweight("bold")
axf.axhspan(2.5+.1,2.5+.1,lw=0)
axf.set_xscale("log"); axf.set_xlim(.05,80); axf.set_xticks([.1,1,10]); axf.set_xticklabels(["0.1%","1%","10%"])
axf.xaxis.set_minor_formatter(mpl.ticker.NullFormatter()); axf.grid(axis="y",visible=False)
axf.set_xlabel("Benign FPR (lower = better)",fontsize=7.4,color=MUT)
axd.set_xlim(45,102); axd.set_xticks([50,75,100]); axd.set_xticklabels(["50%","75%","100%"]); axd.grid(axis="y",visible=False)
plt.setp(axd.get_yticklabels(),visible=False)
axd.set_xlabel("Detection (higher = better)",fontsize=7.4,color=MUT)
sublabel([axf,axd],"b")
axf.axhline(1.5,color="#cbd5e1",lw=.6); axd.axhline(1.5,color="#cbd5e1",lw=.6)
from matplotlib.lines import Line2D
fig.legend(handles=[Line2D([],[],marker="o",ls="",ms=4.5,color=MC[m],label=MN[m]) for m in MODELS],loc="lower center",ncol=3,bbox_to_anchor=(.5,.9),fontsize=7)
save(fig,"fig5_dose_adapt")
