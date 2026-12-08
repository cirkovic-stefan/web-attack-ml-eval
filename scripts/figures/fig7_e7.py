import sys, pathlib; sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent / "common"))
import pandas as pd
from style import *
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
order=[]
for c,_ in CL:
    fs=[f for f in fam.index if f.startswith(c+":")]
    fs.sort(key=lambda f:-(1-x.loc[f,"u"]))
    order.append((c,fs))
n=sum(len(fs) for _,fs in order)+len(order)
fig,axs=plt.subplots(1,3,figsize=(7.2,9.0),sharey=True,gridspec_kw=dict(wspace=.06))
ypos={}; y=0; heads=[]
for c,fs in order:
    heads.append((y,c)); y+=1
    for f in fs: ypos[f]=y; y+=1
FL=0.01
for ax,m in zip(axs,MODELS):
    d=lo[lo.model==m].set_index("family")
    for f,yy in ypos.items():
        s_=max((1-d.loc[f,"s"])*100,FL); u_=max((1-d.loc[f,"u"])*100,FL)
        nr=("no content" in short(f)) or ("libinjection" in short(f))
        ax.plot([s_,u_],[yy,yy],color="#cbd5e1",lw=1.0,zorder=1)
        ax.scatter([s_],[yy],s=11,facecolor="white",edgecolor="#64748b",lw=.7,zorder=2)
        ax.scatter([u_],[yy],s=14,color=BAD if u_>=5 else MC[m],zorder=3,lw=0)
    for yy,c in heads:
        ax.axhspan(yy-.5,yy+.5,color="#f1f5f9",lw=0,zorder=0)
    ax.set_xscale("log"); ax.set_xlim(0.007,130)
    ax.set_xticks([0.01,0.1,1,10]); ax.set_xticklabels(["≤0.01","0.1","1","10"])
    ax.axvline(5,color="#fecaca",lw=.7,ls="--",zorder=0)
    ax.set_title(MN[m],loc="center",color=MC[m]); ax.grid(axis="y",visible=False)
    ax.tick_params(axis="y",length=0)
axs[1].set_xlabel("Attacks of the group classified as benign, % (log scale)")
labels={yy:short(f) for f,yy in ypos.items()}
for yy,c in heads: labels[yy]=dict(CL)[c].upper()
axs[0].set_yticks(list(labels)); axs[0].set_yticklabels([labels[k] for k in labels],fontsize=5.9)
for t,k in zip(axs[0].get_yticklabels(),labels):
    if k in [h for h,_ in heads]: t.set_fontweight("bold"); t.set_color(INK)
    elif "no content" in labels[k] or "libinjection" in labels[k]: t.set_color(BAD); t.set_style("italic")
axs[0].set_ylim(y-.4,-.6)
from matplotlib.lines import Line2D
h=[Line2D([],[],ls="",marker="o",mfc="white",mec="#64748b",ms=4,label="group seen in training (other half)"),
   Line2D([],[],ls="",marker="o",color=MC["xgboost"],ms=4,label="group left out (LoFO, mean of 5 seeds)"),
   Line2D([],[],ls="",marker="o",color=BAD,ms=4,label="left out, ≥ 5% missed")]
fig.legend(handles=h,loc="lower center",ncol=3,bbox_to_anchor=(0.55,0.025),fontsize=6.6)
save(fig,"fig7_e7")
