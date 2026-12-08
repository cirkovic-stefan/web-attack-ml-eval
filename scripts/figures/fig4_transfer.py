import sys, pathlib; sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent / "common"))
from style import *
import pandas as pd, numpy as np
e1=pd.read_csv(res("E1_runs.csv")); e2=pd.read_csv(res("E2_runs.csv")); e3=pd.read_csv(res("E3_runs.csv"))
e5=pd.read_csv(res("E5_runs.csv"))
conds=[("Random split\n(E1, D2)",e1[e1.variant=="D2"]),
 ("Overlap-free\nsplit (E2, D2)",e2[(e2.pair=="D1 vs D2")&(e2.variant=="D2")]),
 ("Held-out source\n(E3, D2)",e3[(e3.setting=="source-disjoint")&(e3.variant=="D2")]),
 ("+ Common Crawl\n(E3, D2-CC)",e3[(e3.setting=="source-disjoint")&(e3.variant=="D2-CC")]),
 ("+ 10,000 target\nrequests (E5)",e5[e5.method=="retrain K=10000"])]
fig=plt.figure(figsize=(7.2,3.05)); gs=fig.add_gridspec(1,2,width_ratios=[1.75,1],wspace=.3)
ax=fig.add_subplot(gs[0]); means=[]
labs=["Random split\n(E1)","No overlap\n(E2)","Held-out\nsource (E3)","+ Common\nCrawl (E3)","+ 10k target\nrequests (E5)"]
ax.axvspan(-.5,1.5,color="#f1f5f9",lw=0,zorder=0); ax.axvspan(1.5,4.5,color="#fff7ea",lw=0,zorder=0)
for i,(lab,d) in enumerate(conds):
    mm=[]
    for j,m in enumerate(MODELS):
        mu=d[d.model==m].fpr_benign.mean()*100; mm.append(mu)
        ax.bar(i+(j-1)*.25,mu,.23,color=MC[m],zorder=3,label=MN[m] if i==0 else None)
    means.append(np.mean(mm))
    ax.text(i,max(mm)*1.6,(f"{np.mean(mm):.1f}%" if np.mean(mm)>=1 else f"{np.mean(mm):.2f}%"),ha="center",fontsize=7.4,fontweight="bold",color=INK,zorder=5)
ax.set_yscale("log"); ax.set_ylim(.01,2000)
ax.set_yticks([.01,.1,1,10,100]); ax.set_yticklabels(["0.01%","0.1%","1%","10%","100%"])
ax.set_xticks(range(5)); ax.set_xticklabels(labs,fontsize=7.2,color=INK); ax.tick_params(axis="x",length=0)
ax.set_xlim(-.5,4.5); ax.grid(axis="x",visible=False); ax.set_ylabel("Benign false positive rate (log scale)")
ax.text(.5,900,"test from training sources",ha="center",fontsize=7,color=MUT,fontweight="semibold")
ax.text(3,900,"test on unseen source (OpenAppSec)",ha="center",fontsize=7,color="#9a5b00",fontweight="semibold")
def chip(x,y,t,c): ax.text(x,y,t,ha="center",va="center",fontsize=7.4,fontweight="bold",color="white",zorder=6,bbox=dict(boxstyle="round,pad=.3",fc=c,ec="none"))
chip(1.5,300,f"×{means[2]/means[1]:.0f}",BAD); chip(2.5,300,f"÷{means[2]/means[3]:.0f}",GOOD); chip(3.5,300,f"÷{means[3]/means[4]:.0f}",GOOD)
ax.legend(loc="upper center",bbox_to_anchor=(.5,-.16),ncol=3,fontsize=7,handlelength=1)
ax.set_title("(a) Same models, different evaluation protocols")
# (b) coverage vs FPR
cv=np.load(OUT / "coverage.npz" if (OUT / "coverage.npz").exists() else STATIC / "coverage.npz")
nn=[np.mean(cv["da"]<cv["d2"])*100,np.mean(cv["da"]<cv["d2cc"])*100]
fp=[e3[(e3.setting=="source-disjoint")&(e3.variant==v)].groupby("model").fpr_benign.mean().mean()*100 for v in ["D2","D2-CC"]]
ax2=fig.add_subplot(gs[1]); x=np.arange(2); w=.36
b1=ax2.bar(x-w/2,nn,w,color="#7c8aa0",label="nearest training\nneighbour is an attack")
b2=ax2.bar(x+w/2,fp,w,color=BAD,label="measured benign FPR\n(mean of 3 models)")
for b,v in list(zip(b1,nn))+list(zip(b2,fp)): ax2.text(b.get_x()+b.get_width()/2,v+1,f"{v:.1f}%",ha="center",fontsize=7.4,fontweight="bold",color=INK)
ax2.set_xticks(x); ax2.set_xticklabels(["D2","D2-CC"],fontweight="bold",color=INK); ax2.set_ylim(0,58)
ax2.set_ylabel("Share of OpenAppSec benign requests, %"); ax2.grid(axis="x",visible=False)
ax2.legend(loc="upper right",fontsize=6.8)
ax2.set_title("(b) Why Common Crawl helps: coverage")
save(fig,"fig4_transfer"); print(means,nn,fp)
