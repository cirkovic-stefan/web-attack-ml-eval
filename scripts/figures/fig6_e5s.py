import sys, pathlib; sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent / "common"))
from style import *
import pandas as pd, numpy as np
s=pd.read_csv(res("E5S_runs.csv")); e4=pd.read_csv(res("E4_runs.csv"))
rt=s[s.method=="retrain"]
# Paper: Figure 6 = panels (a) and (b) below; Figure 7 = panels (c) and (d), labelled (a) and (b) in that figure.
fig,axs1=plt.subplots(1,2,figsize=(7.2,2.75),gridspec_kw=dict(wspace=.30))
fig7,axs2=plt.subplots(1,2,figsize=(7.2,2.75),gridspec_kw=dict(wspace=.30))
axs={(0,0):axs1[0],(0,1):axs1[1],(1,0):axs2[0],(1,1):axs2[1]}
POS={0:30,100:100,1000:1000,10000:10000,30000:30000,50000:50000}
# (a) generic diversity vs target data
ax=axs[0,0]
for m in MODELS:
    g=e4.groupby(["model","dose"]).fpr_benign.mean().loc[m]*100
    ax.plot([POS[k] for k in g.index],g.values,color=MC[m],lw=1.2,ls=(0,(3,2)),marker="^",ms=3.6,mfc="white",mec=MC[m],mew=.9)
    k0=rt[(rt.model==m)&(rt.condition=="K0")].fpr_benign.mean()*100
    o=rt[(rt.model==m)&(rt.condition=="other_sites")].groupby("dose").fpr_benign
    x=[POS[0]]+[POS[k] for k in [100,1000,10000]]
    y=[k0]+list(o.mean().values*100)
    lo=[k0]+list(o.min().values*100); hi=[k0]+list(o.max().values*100)
    ax.fill_between(x,lo,hi,color=MC[m],alpha=.12,lw=0)
    ax.plot(x,y,color=MC[m],lw=1.6,marker="o",ms=3.6,mec="white",mew=.6)
ax.set_xscale("log"); ax.set_yscale("log"); ax.set_ylim(0.05,90); ax.set_xlim(22,70000)
ax.set_xticks([30,100,1000,10000,50000]); ax.set_xticklabels(["0","100","1k","10k","50k"])
ax.yaxis.set_major_formatter(mpl.ticker.FuncFormatter(lambda v,p:("%g"%v)))
ax.axhline(1,color="#cbd5e1",lw=.7,ls=":"); ax.text(62000,1.1,"1%",fontsize=6.5,color=MUT,ha="right")
_pl=e4[e4.dose==e4.dose.max()].groupby("model").fpr_benign.mean()*100   # E4 at the largest K
ax.text(60000,32,f"generic benign data (Common Crawl, E4):\nplateau at {_pl.min():.0f}–{_pl.max():.0f}%",ha="right",fontsize=6.4,color=INK)

ax.set_xlabel("Added benign training records K (log)"); ax.set_ylabel("Benign FPR on OpenAppSec, % (log)")
sublabel(ax,"a")
from matplotlib.lines import Line2D
h=[Line2D([],[],color=MC[m],lw=1.6,label=MN[m]) for m in MODELS]+[Line2D([],[],color=MUT,lw=1.6,marker="o",ms=3.5,label="target requests from other websites (E5S)"),Line2D([],[],color=MUT,lw=1.2,ls=(0,(3,2)),marker="^",mfc="white",ms=3.5,label="Common Crawl URLs (E4)")]
lg=ax.legend(handles=h,loc="lower left",fontsize=5.9,ncol=1,handlelength=2.2,borderaxespad=.2,frameon=True,facecolor="white",edgecolor="none",framealpha=.6)
# (b) same vs other sites
ax=axs[0,1]
mk={100:"o",1000:"s",10000:"D"}
for m in MODELS:
    for k in [100,1000,10000]:
        p=rt[(rt.model==m)&(rt.dose==k)&rt.condition.isin(["same_sites","other_sites"])].pivot_table(index=["seed","fold"],columns="condition",values="fpr_benign")*100
        ax.scatter(p.same_sites,p.other_sites,s=9,marker=mk[k],color=MC[m],alpha=.75,lw=0)
lim=[0.03,40]; ax.plot(lim,lim,color="#475569",lw=.8); ax.plot(lim,[v*2 for v in lim],color="#cbd5e1",lw=.6,ls="--"); ax.plot(lim,[v/2 for v in lim],color="#cbd5e1",lw=.6,ls="--")
ax.set_xscale("log"); ax.set_yscale("log"); ax.set_xlim(lim); ax.set_ylim(lim)
for a in (ax.xaxis,ax.yaxis): a.set_major_formatter(mpl.ticker.FuncFormatter(lambda v,p:("%g"%v)))
ax.text(0.035,22,"dashed: ×2 / ×½",fontsize=6.3,color=MUT)
ax.set_xlabel("FPR, adaptation on the evaluated websites, %"); ax.set_ylabel("FPR, adaptation on other websites, %")
h=[Line2D([],[],ls="",marker=mk[k],color=MUT,ms=4,label=f"K = {k:,}") for k in mk]
ax.legend(handles=h,loc="lower right",fontsize=6.4)
sublabel(ax,"b")
save(fig,"fig6_e5s_adaptation")
# (c) diversity
ax=axs[1,0]
N_ALL=int(round(s[s.condition=="other_sites"].n_sites.mean()))   # adaptation websites per fold (433–434)
X={"diversity_S1":1,"diversity_S5":5,"diversity_S25":25,"other_sites":N_ALL}
rng=np.random.default_rng(3)
for j,m in enumerate(MODELS):
    d=rt[(rt.model==m)&(rt.dose==1000)&rt.condition.isin(X)]
    mu=[]
    for c,xv in X.items():
        v=d[d.condition==c].fpr_benign.values*100
        ax.scatter(xv*np.exp(rng.uniform(-.09,.09,len(v))+(j-1)*.16),v,s=5,color=MC[m],alpha=.35,lw=0)
        mu.append(v.mean())
    ax.plot([X[c]*np.exp((j-1)*.16) for c in X],mu,color=MC[m],lw=1.6,marker="o",ms=4,mec="white",mew=.6)
ax.set_xscale("log"); ax.set_yscale("log"); ax.set_xticks([1,5,25,N_ALL]); ax.set_xticklabels(["1","5","25",f"all (~{N_ALL})"])
ax.yaxis.set_major_formatter(mpl.ticker.FuncFormatter(lambda v,p:("%g"%v)))
ax.set_xlabel("Number of websites the 1,000 adaptation requests come from"); ax.set_ylabel("Benign FPR, % (log)")
sublabel(ax,"a")
ax.text(25,24,"beyond ~25 websites:\nlittle further gain",fontsize=6.5,color=INK,ha="center")
# (d) retrain vs threshold
ax=axs[1,1]
o=s[s.condition=="other_sites"].groupby(["model","dose","method"])[["fpr_benign","attack_detection"]].mean()*100
mm={"retrain":("o","-"),"threshold FPR=0.01":("s",":"),"threshold FPR=0.001":("v",":")}
for m in MODELS:
    for meth,(mk_,ls) in mm.items():
        q=o.loc[(m,slice(None),meth)]
        ax.plot(q.fpr_benign,q.attack_detection,color=MC[m],ls=ls if meth=="retrain" else "",lw=1.2,marker=mk_,ms=4 if meth=="retrain" else 3.6,
                mfc=MC[m] if meth=="retrain" else "white",mec=MC[m],mew=.9)
    q=o.loc[(m,slice(None),"retrain")]
    for k,(xv,yv) in zip([100,1000,10000],zip(q.fpr_benign,q.attack_detection)):
        if m=="xgboost": ax.annotate("K = "+f"{k:,}",(xv,yv),xytext=(-3,4),textcoords="offset points",fontsize=5.8,color=MUT,ha="left")
ax.set_xscale("log"); ax.set_xlim(0.08,40); ax.set_ylim(48,104)
ax.xaxis.set_major_formatter(mpl.ticker.FuncFormatter(lambda v,p:("%g"%v)))
ax.set_xlabel("Benign FPR, % (log)"); ax.set_ylabel("Attack detection, %")
h=[Line2D([],[],color=MUT,marker="o",ls="-",ms=4,label="retraining with K requests"),Line2D([],[],color=MUT,marker="s",ls="",mfc="white",ms=3.6,label="threshold from the same K, target 1%"),Line2D([],[],color=MUT,marker="v",ls="",mfc="white",ms=3.6,label="threshold from the same K, target 0.1%")]
ax.legend(handles=h,loc="lower right",fontsize=6.1)
sublabel(ax,"b")
save(fig7,"fig7_e5s_websites")
