#!/usr/bin/env python3
"""E5S content overlap: adaptation pools vs. evaluation benign records, on three representation levels.

The paper runs (notebooks/executed/) used an E5S cell without this read-only check, so E5S_overlap.csv was
never written there. This script rebuilds exactly the same index sets as the E5S cell of
notebooks/03_evaluation_E1_E7.ipynb, without training any model:

  HO_TEST   = OpenAppSec records of D2 (same filtering and order as load_variant / heldout_setup)
  sites     = results/maps/oas_sites.parquet, joined on the normalized MD5 key
  folds     = e5s_folds(site_sizes, seed)            (checked against E5S_site_folds_seed*.csv)
  per fold  = the same RandomState(seed) draws, in the same order: P_in / EV_b, P_out, diversity pools
              (checked: len(EV_b) + attacks == n_eval in E5S_runs.csv)

Levels (as in the notebook):
  normalized    lower-case, whitespace collapsed        (corpus duplicate definition)
  hashed_input  first 1,200 characters, lower-case      (input of XGBoost / logistic regression)
  cnn_input     first 512 UTF-8 bytes                   (input of the 1D CNN)

pool_in_ev = number of adaptation records whose representation also occurs among the evaluation benign records.

    python3 scripts/e5s/12_e5s_content_overlap.py --data data/processed/waf_dataset_D2_deduped.parquet \
            --sites results/maps/oas_sites.parquet --results results/experiments
"""
import argparse
import hashlib
import os

import numpy as np
import pandas as pd

CLASSES = ["xss", "sql_injection", "cmd_exec", "path_traversal", "benign"]
HOLDOUT = "openappsec"
SEEDS = [42, 43, 44, 45, 46]          # E5S_SEEDS = SEEDS[:5]
FOLDS = 5
IN_SHARE = 0.20
DOSES = [100, 1_000, 10_000]
K_DIV = 1_000
SITE_COUNTS = [1, 5, 25]


def norm_key(s):
    return hashlib.md5(" ".join(s.lower().split()).encode("utf-8", "ignore")).hexdigest()


def load_holdout(path):
    df = pd.read_parquet(path, columns=["text", "label", "source"])
    df["text"] = df["text"].astype(str)
    df = df[df["label"].isin(CLASSES) & (df["text"].str.strip().str.len() > 0)].reset_index(drop=True)
    df["_k"] = df["text"].map(norm_key)
    return df[df["source"] == HOLDOUT].reset_index(drop=True)


def e5s_folds(site_sizes, seed):
    rs = np.random.RandomState(seed + 5000)
    order = list(site_sizes.index[rs.permutation(len(site_sizes))])
    order.sort(key=lambda s: -site_sizes[s])
    load = np.zeros(FOLDS); F = [[] for _ in range(FOLDS)]
    for s in order:
        k = int(np.argmin(load)); F[k].append(s); load[k] += site_sizes[s]
    return F


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--data", default="data/processed/waf_dataset_D2_deduped.parquet")
    ap.add_argument("--sites", default="results/maps/oas_sites.parquet")
    ap.add_argument("--results", default="results/experiments")
    a = ap.parse_args()

    T = load_holdout(a.data)
    s = pd.read_parquet(a.sites, columns=["_k", "site"]).drop_duplicates("_k")
    T = T.merge(s, on="_k", how="left")
    T.loc[T["label"] != "benign", "site"] = None
    ben = T[(T["label"] == "benign") & T["site"].notna()]
    att_idx = np.where(T["label"].values != "benign")[0]
    site_sizes = ben["site"].value_counts()
    print(f"OpenAppSec benign {int((T['label'] == 'benign').sum()):,}, with site {len(ben):,}, "
          f"sites {site_sizes.size}, attacks {len(att_idx):,}")

    txt = T["text"].values
    levels = {"normalized": lambda i: " ".join(txt[i].lower().split()),
              "hashed_input": lambda i: txt[i][:1200].lower(),
              "cnn_input": lambda i: txt[i].encode("utf-8", "ignore")[:512]}

    runs = pd.read_csv(os.path.join(a.results, "E5S_runs.csv"))
    n_eval = runs.groupby(["seed", "fold"])["n_eval"].unique()
    n_sites_div = runs[runs.condition.str.startswith("diversity")].groupby(["seed", "fold"]).condition.unique()

    rows = []
    for seed in SEEDS:
        rs = np.random.RandomState(seed)
        folds = e5s_folds(site_sizes, seed)
        saved = pd.read_csv(os.path.join(a.results, f"E5S_site_folds_seed{seed}.csv"))
        mine = pd.DataFrame([(seed, f, x, int(site_sizes[x])) for f, g in enumerate(folds) for x in g],
                            columns=["seed", "fold", "site", "n"])
        assert mine.astype(str).equals(saved.astype(str)), f"site folds differ from saved file (seed {seed})"
        for f, Esites in enumerate(folds):
            Eb = ben[ben["site"].isin(Esites)].index.values
            Eb = Eb[rs.permutation(len(Eb))]; n_in = int(round(IN_SHARE * len(Eb)))
            P_in, EV_b = Eb[:n_in], Eb[n_in:]
            A_sites = [x for g in folds[:f] + folds[f + 1:] for x in g]
            P_out = ben[ben["site"].isin(A_sites)].index.values; P_out = P_out[rs.permutation(len(P_out))]
            assert list(n_eval[(seed, f)]) == [len(EV_b) + len(att_idx)], f"n_eval differs (seed {seed}, fold {f})"
            div = {}
            for S in SITE_COUNTS:
                need = int(np.ceil(K_DIV / S))
                cand = [x for x in A_sites if site_sizes[x] >= need]
                if len(cand) < S: continue
                chosen = list(rs.choice(cand, S, replace=False))
                div[S] = np.concatenate([rs.choice(ben[ben["site"] == x].index.values, need, replace=False)
                                         for x in chosen])[:K_DIV]
            assert sorted(f"diversity_S{S}" for S in div) == sorted(n_sites_div[(seed, f)]), \
                f"diversity conditions differ (seed {seed}, fold {f})"
            pools = [("same_sites", k, None, P_in[:k]) for k in DOSES if k <= len(P_in)] + \
                    [("other_sites", k, len(A_sites), P_out[:k]) for k in DOSES if k <= len(P_out)] + \
                    [(f"diversity_S{S}", K_DIV, S, idx) for S, idx in div.items()] + \
                    [("whole_P_out", len(P_out), len(A_sites), P_out)]
            for lvl, fn in levels.items():
                evs = {fn(i) for i in EV_b}
                for cond, k, S, idx in pools:
                    rows.append(dict(seed=seed, fold=f, condition=cond, dose=k, level=lvl, n_pool=len(idx),
                                     n_ev=len(EV_b), pool_in_ev=sum(fn(i) in evs for i in idx)))
            print(f"  seed {seed} fold {f}: |EV_b|={len(EV_b):,} |P_in|={len(P_in):,} |P_out|={len(P_out):,} ok")

    O = pd.DataFrame(rows)
    out = os.path.join(a.results, "E5S_overlap.csv")
    O.to_csv(out, index=False)
    print(f"\nwritten {out} ({len(O)} rows)")
    print("\nAdaptation records whose representation also occurs in the evaluation benign set "
          "(sum / max over 25 seed-folds):")
    print(O.groupby(["condition", "dose", "level"])["pool_in_ev"].agg(["sum", "max"]).unstack("level").to_string())


if __name__ == "__main__":
    main()
