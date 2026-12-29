import sys, pathlib; sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent / "common"))
import pandas as pd, numpy as np, time
from paths import DATA, OUT
from sklearn.feature_extraction.text import HashingVectorizer
from sklearn.decomposition import TruncatedSVD
from sklearn.preprocessing import normalize
from sklearn.neighbors import NearestNeighbors
rng=np.random.default_rng(42)
df=pd.read_parquet(DATA)
df['text']=df.text.astype(str).str.slice(0,1200)
oas_b=df[(df.source=='openappsec')&(df.label=='benign')].sample(10000,random_state=1)
trb=df[(df.source!='openappsec')&(df.label=='benign')]
tra=df[(df.source!='openappsec')&(df.label!='benign')]
def prop(sub,n,seed):
    w=sub.source.value_counts(normalize=True)
    parts=[sub[sub.source==s].sample(max(1,int(round(n*p))),random_state=seed) for s,p in w.items()]
    return pd.concat(parts)
B={}
B['D2']=prop(trb[trb.source!='commoncrawl'],50000,2)
B['D2-CC']=prop(trb,50000,2)
A=tra.groupby('label',group_keys=False).apply(lambda g:g.sample(min(len(g),12500),random_state=3))
print({k:v.source.value_counts().to_dict() for k,v in B.items()}, len(A))
hv=HashingVectorizer(analyzer='char',ngram_range=(2,5),n_features=2**18,alternate_sign=False,norm='l2',lowercase=True)
allt=pd.concat([oas_b.text,B['D2'].text,B['D2-CC'].text,A.text])
X=hv.transform(allt)
svd=TruncatedSVD(128,random_state=0).fit(X[np.random.default_rng(0).choice(X.shape[0],40000,replace=False)])
Z=normalize(svd.transform(X))
n0=len(oas_b); n1=len(B['D2']); n2=len(B['D2-CC'])
Zo=Z[:n0]; Zb={'D2':Z[n0:n0+n1],'D2-CC':Z[n0+n1:n0+n1+n2]}; Za=Z[n0+n1+n2:]
res={}
nnA=NearestNeighbors(n_neighbors=1,metric='cosine').fit(Za); da,_=nnA.kneighbors(Zo)
for k in ['D2','D2-CC']:
    nn=NearestNeighbors(n_neighbors=1,metric='cosine').fit(Zb[k]); db,_=nn.kneighbors(Zo)
    res[k]=db[:,0]
    print(k,'median NN dist benign',np.median(db),'share nearest is attack',np.mean(da[:,0]<db[:,0]))
np.savez(OUT / 'coverage.npz',d2=res['D2'],d2cc=res['D2-CC'],da=da[:,0])
for k in ["D2", "D2-CC"]:
    print(f"{k}: median distance to nearest benign = {np.median(res[k]):.3f}; "
          f"nearest training record is an attack for {np.mean(da[:, 0] < res[k]) * 100:.1f}% of OpenAppSec requests")
print("✓", OUT / "coverage.npz")
