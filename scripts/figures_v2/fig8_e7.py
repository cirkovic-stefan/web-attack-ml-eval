import sys, pathlib; sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent / "common"))
import pandas as pd
from style2 import *
def e7_table():
    """per group × protocol × model: s = seen detection, u = unseen detection, cu = unseen class recall,
    pb = unseen share predicted benign, d = (u − s)·100. Seen model averaged over the seeds of that protocol."""
    r = pd.read_csv(res("E7_runs.csv")); rows = []
    for proto in ["lofo", "gkfold"]:
        un = r[(r.setting == "unseen") & (r.protocol == proto)]
        se = r[(r.setting == "seen") & r.seed.isin(un.seed.unique())]
        t = un.groupby(["family", "model"]).agg(u=("detection", "mean"), cu=("class_recall", "mean"), pb=("pred_benign", "mean"))
        t = t.join(se.groupby(["family", "model"]).detection.mean().rename("s")).reset_index()
        t["protocol"] = proto; t["d"] = (t.u - t.s) * 100; rows.append(t)
    T = pd.concat(rows)[["family", "protocol", "model", "s", "u", "cu", "pb", "d"]]
    T.to_csv(OUT / "e7_family_table.csv", index=False)
    return T
import pandas as pd, numpy as np, json, re
T=e7_table()
fam=pd.read_csv(res("E7_families.csv")).set_index("family")
meta=json.load(open(STATIC / "crs339_rules.json"))
SPECIAL={"bez_pravila_utf7":"no content rule: UTF-7","bez_pravila_ton_sonda_hes":"no content rule: ToN probe (hash)",
 "bez_pravila_gola_komanda":"no content rule: bare command","bez_pravila_apsolutna_putanja":"no content rule: absolute path",
 "bez_pravila_enkodovani_traversal":"no content rule: encoded traversal","libinjection":"libinjection only"}
MAN={"942330":"Classic SQL injection probings 1/3","942370":"Classic SQL injection probings 2/3","942160":"Blind SQLi: sleep()/benchmark()",
 "942240":"MySQL charset switch, MSSQL DoS","942190":"MSSQL code execution","942350":"MySQL UDF / structure manipulation",
 "942280":"pg_sleep / waitfor delay","942360":"Concatenated SQL injection","942340":"SQL auth bypass 3/3","942180":"SQL auth bypass 1/3",
 "942210":"Chained SQL injection 1/2","942140":"Common DB names","942120":"SQL operator","942110":"Common injection testing",
 "942450":"SQL hex encoding","942380":"SQL injection (generic)","942390":"SQL injection (generic)","942400":"SQL injection (generic)",
 "941170":"Attribute injection (NoScript)","941160":"HTML injection (NoScript)","941320":"HTML tag handler","941150":"Disallowed HTML attributes",
 "941120":"Event handler vector","941110":"Script tag vector","941130":"Attribute vector","941140":"JavaScript URI vector","941180":"Node-validator keywords"}
def short(f):
    r=f.split(":")[1]
    if r in SPECIAL: return SPECIAL[r]
    if r in MAN: return f"{r} {MAN[r]}"
    m=meta.get(r,{}).get("msg","")
    m=re.sub(r"^(Remote Command Execution|SQL Injection Attack|XSS Filter - Category \d|NoScript XSS InjectionChecker|IE XSS Filters - Attack Detected|Possible XSS Attack Detected|Path Traversal Attack|Detects)\s*[:-]?\s*","",m)
    m=m.replace("attempts","").replace("Detected","").strip(" -:")
    if not m: m={"941":"IE XSS filter","942":"SQL injection"}.get(r[:3],"")
    m=m[0].upper()+m[1:] if m else m
    return f"{r} {m}"[:40]
CL=[("xss","XSS"),("sql_injection","SQL injection"),("path_traversal","Path traversal"),("cmd_exec","Command execution")]
lo=T[T.protocol=="lofo"]
x=lo[lo.model=="xgboost"].set_index("family")
supp=lambda f: not f.split(":")[1].isdigit()
blocks=[]
for c,lab in CL:
    fs=[f for f in fam.index if f.startswith(c+":") and not supp(f)]
    fs.sort(key=lambda f:-(1-x.loc[f,"u"])); blocks.append((f"{lab.upper()}  (CRS rule-defined, {len(fs)})",fs))
fs=[f for f in fam.index if supp(f)]; fs.sort(key=lambda f:-(1-x.loc[f,"u"]))
blocks.append((f"SUPPLEMENTARY GROUPS ({len(fs)}; no primary CRS rule)",fs))
ypos={}; y=0; heads=[]
for lab,fs in blocks:
    heads.append((y,lab)); y+=1
    for f in fs: ypos[f]=y; y+=1
FL=0.01
fig,axs=plt.subplots(1,3,figsize=(5.45,8.9),sharey=True,gridspec_kw=dict(wspace=.07))
for ax,m in zip(axs,MODELS):
    d=lo[lo.model==m].set_index("family")
    for f,yy in ypos.items():
        s_=max((1-d.loc[f,"s"])*100,FL); u_=max((1-d.loc[f,"u"])*100,FL); bad=u_>=5
        if supp(f): ax.axhspan(yy-.5,yy+.5,color="#fef2f2",lw=0,zorder=0)
        if bad: ax.plot([s_,u_],[yy,yy],color=ALERT,lw=1.2,zorder=1)
        ax.plot(s_,yy,marker=MK[m],ms=3.8,mfc="white",mec=MUT,mew=.7,ls="",zorder=2)
        ax.plot(u_,yy,marker=MK[m],ms=4.2,color=ALERT if bad else MC[m],mec="white",mew=.3,ls="",zorder=3)
        if bad: ax.text(min(u_*1.25,140),yy,f"{u_:.0f}" if u_>=10 else f"{u_:.1f}",va="center",ha="left",fontsize=6.8,color=ALERT)
    for yy,_ in heads: ax.axhspan(yy-.5,yy+.5,color="#e5e7eb",lw=0,zorder=0)
    ax.set_xscale("log"); ax.set_xlim(0.007,300)
    ax.set_xticks([0.01,0.1,1,10,100]); ax.set_xticklabels(["0.01","","1","","100"])
    ax.xaxis.set_minor_formatter(mpl.ticker.NullFormatter())
    ax.axvline(5,color=ALERT,lw=.6,ls="--",zorder=0)
    ax.text(.5,1.005,MN[m],transform=ax.transAxes,ha="center",va="bottom",fontsize=8,color=INK)
    ax.grid(axis="y",visible=False); ax.tick_params(axis="y",length=0)
axs[1].set_xlabel("Attacks of the group classified as benign, % (log scale)")
labels={yy:short(f) for f,yy in ypos.items()}
for yy,lab in heads: labels[yy]=lab
axs[0].set_yticks(list(labels)); axs[0].set_yticklabels([labels[k] for k in labels],fontsize=6.8)
for t,k in zip(axs[0].get_yticklabels(),labels):
    if k in [h for h,_ in heads]: t.set_fontweight("bold"); t.set_color(INK)
axs[0].set_ylim(y-.4,-.6)
h=[Line2D([],[],ls="",marker="o",mfc="white",mec=MUT,ms=4,label="seen-group reference"),
   Line2D([],[],ls="",marker="o",color=MUT,ms=4,label="held-out group (LOFO, mean of 5 seeds)"),
   Line2D([],[],ls="-",marker="o",color=ALERT,ms=4,lw=1.2,label="held out, \u2265 5% missed (value shown)"),
   Line2D([],[],ls="--",color=ALERT,lw=.7,label="5% missed")]
fig.legend(handles=h,loc="lower center",ncol=2,bbox_to_anchor=(0.5,0.02),columnspacing=1.5,fontsize=7.5)
save(fig,"fig8_e7")
