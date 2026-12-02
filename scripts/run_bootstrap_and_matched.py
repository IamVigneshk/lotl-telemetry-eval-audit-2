import json
import random
from pathlib import Path

import numpy as np
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import average_precision_score, roc_auc_score

import sys
sys.path.insert(0, "scripts")
from paper5_lotl_benchmark import payload_text

PAIRS_PATH = Path("data/curated/pairs.jsonl")
BG_PATH = Path("data/curated/background.jsonl")
OUT_PATH = Path("results/option_b_bootstrap_matched.json")


def load_jsonl(path: Path) -> list[dict]:
    with path.open("r", encoding="utf-8") as f:
        return [json.loads(line) for line in f if line.strip()]


def fit_and_score(train_x, train_y, val_x, val_y, test_x):
    vec = TfidfVectorizer(max_features=4096, ngram_range=(1, 2))
    x_tr = vec.fit_transform(train_x)
    clf = LogisticRegression(C=1.0, class_weight="balanced", max_iter=500, random_state=42)
    clf.fit(x_tr, train_y)
    val_scores = clf.predict_proba(vec.transform(val_x))[:, 1]
    test_scores = clf.predict_proba(vec.transform(test_x))[:, 1]
    return val_scores, test_scores


def val_threshold(val_scores, val_y, alpha: float) -> float:
    neg = np.sort(val_scores[np.array(val_y) == 0])
    k = int(alpha * len(neg))
    idx = max(0, min(len(neg) - 1, len(neg) - 1 - k))
    return float(neg[idx])


def eval_config(pairs, bg, mode: str):
    def fmt(raw_s):
        return payload_text(raw_s) if mode == "payload" else raw_s

    tr_x, tr_y = [], []
    va_x, va_y = [], []
    te_pos_x, te_neg_x, te_pos_host, te_neg_host = [], [], [], []

    for p in pairs:
        sp = p["split"]
        rp = fmt(p["raw_positive"])
        rn = fmt(p["raw_hard_negative"])
        if sp == "train":
            tr_x.extend([rp, rn])
            tr_y.extend([1, 0])
        elif sp == "val":
            va_x.extend([rp, rn])
            va_y.extend([1, 0])
        elif sp == "test":
            te_pos_x.append(rp)
            te_neg_x.append(rn)
            te_pos_host.append(p.get("positive_host") or p.get("host") or "unknown")
            te_neg_host.append(p.get("negative_host") or p.get("host") or "unknown")

    for b in bg:
        sp = b["split"]
        rb = fmt(b["raw_log"])
        if sp == "train":
            tr_x.append(rb)
            tr_y.append(0)
        elif sp == "val":
            va_x.append(rb)
            va_y.append(0)

    bg_test = [b for b in bg if b["split"] == "test"]
    te_bg_x = [fmt(b["raw_log"]) for b in bg_test]
    te_bg_host = [b.get("host") or "unknown" for b in bg_test]

    test_x = te_pos_x + te_neg_x + te_bg_x
    test_y = np.array([1] * len(te_pos_x) + [0] * (len(te_neg_x) + len(te_bg_x)))
    test_hosts = np.array(te_pos_host + te_neg_host + te_bg_host)

    val_scores, test_scores = fit_and_score(tr_x, tr_y, va_x, va_y, test_x)
    tau_1pct = val_threshold(val_scores, va_y, 0.01)
    tau_01pct = val_threshold(val_scores, va_y, 0.001)

    n_pos = len(te_pos_x)
    n_pair_neg = len(te_neg_x)

    auc = float(roc_auc_score(test_y, test_scores))
    ap = float(average_precision_score(test_y, test_scores))
    paired_y = np.array([1] * n_pos + [0] * n_pair_neg)
    paired_s = test_scores[: n_pos + n_pair_neg]
    paired_auc = float(roc_auc_score(paired_y, paired_s))

    rec_1 = float((test_scores[:n_pos] > tau_1pct).mean())
    rec_01 = float((test_scores[:n_pos] > tau_01pct).mean())
    fpr_1 = float((test_scores[n_pos:] > tau_1pct).mean())
    fpr_01 = float((test_scores[n_pos:] > tau_01pct).mean())

    return {
        "auc": auc,
        "ap": ap,
        "paired_auc": paired_auc,
        "recall_1pct": rec_1,
        "recall_01pct": rec_01,
        "fpr_1pct": fpr_1,
        "fpr_01pct": fpr_01,
        "test_y": test_y,
        "test_scores": test_scores,
        "test_hosts": test_hosts,
        "n_pos": n_pos,
        "n_pair_neg": n_pair_neg,
        "tau_1pct": tau_1pct,
        "tau_01pct": tau_01pct,
    }


def cluster_bootstrap(res: dict, n_boot: int = 1000, seed: int = 42) -> dict:
    rng = np.random.default_rng(seed)
    test_y = res["test_y"]
    test_scores = res["test_scores"]
    test_hosts = res["test_hosts"]
    n_pos = res["n_pos"]
    n_pair_neg = res["n_pair_neg"]
    tau_1 = res["tau_1pct"]
    tau_01 = res["tau_01pct"]

    unique_hosts = sorted(set(test_hosts.tolist()))
    host_to_idx = {h: np.where(test_hosts == h)[0] for h in unique_hosts}

    aucs, aps, rec1s, fpr1s = [], [], [], []
    for _ in range(n_boot):
        sampled = rng.choice(unique_hosts, size=len(unique_hosts), replace=True)
        idx = np.concatenate([host_to_idx[h] for h in sampled])
        yb = test_y[idx]
        sb = test_scores[idx]
        if yb.sum() == 0 or (1 - yb).sum() == 0:
            continue
        aucs.append(roc_auc_score(yb, sb))
        aps.append(average_precision_score(yb, sb))
        pos_mask = yb == 1
        neg_mask = yb == 0
        rec1s.append(float((sb[pos_mask] > tau_1).mean()))
        fpr1s.append(float((sb[neg_mask] > tau_1).mean()))

    # Pair-cluster bootstrap (resampling the N pairs with replacement)
    p_aucs = []
    pos_s = test_scores[:n_pos]
    neg_s = test_scores[n_pos : n_pos + n_pair_neg]
    for _ in range(n_boot):
        p_idx = rng.integers(0, n_pos, size=n_pos)
        yb = np.array([1] * n_pos + [0] * n_pos)
        sb = np.concatenate([pos_s[p_idx], neg_s[p_idx]])
        p_aucs.append(roc_auc_score(yb, sb))

    def ci95(arr):
        a = np.array(arr)
        return [round(float(np.percentile(a, 2.5)), 4), round(float(np.percentile(a, 97.5)), 4)]

    return {
        "n_host_clusters": len(unique_hosts),
        "n_boot_valid": len(aucs),
        "auc_ci95": ci95(aucs),
        "ap_ci95": ci95(aps),
        "paired_auc_pair_ci95": ci95(p_aucs),
        "recall_1pct_ci95": ci95(rec1s),
        "fpr_1pct_ci95": ci95(fpr1s),
    }


def main():
    pairs = load_jsonl(PAIRS_PATH)
    bg = load_jsonl(BG_PATH)

    results = {}
    for name, mode in [("grouped_raw", "raw"), ("grouped_payload", "payload")]:
        res = eval_config(pairs, bg, mode)
        boot = cluster_bootstrap(res)
        results[name] = {
            "auc": round(res["auc"], 4),
            "ap": round(res["ap"], 4),
            "paired_auc": round(res["paired_auc"], 4),
            "recall_1pct": round(res["recall_1pct"], 4),
            "recall_01pct": round(res["recall_01pct"], 4),
            "fpr_1pct": round(res["fpr_1pct"], 6),
            "cluster_bootstrap": boot,
        }

    # Matched-size random ablation (exact 30/87/96 pairs and 2045/1900/77872 BG)
    matched_runs = []
    for seed in range(42, 47):
        rng = random.Random(seed)
        sp_pairs = [dict(p) for p in pairs]
        rng.shuffle(sp_pairs)
        for i, p in enumerate(sp_pairs):
            p["split"] = "train" if i < 30 else ("val" if i < 30 + 87 else "test")
        sp_bg = [dict(b) for b in bg]
        rng.shuffle(sp_bg)
        for i, b in enumerate(sp_bg):
            b["split"] = "train" if i < 2045 else ("val" if i < 2045 + 1900 else "test")
        res = eval_config(sp_pairs, sp_bg, "raw")
        matched_runs.append({
            "seed": seed,
            "auc": round(res["auc"], 4),
            "ap": round(res["ap"], 4),
            "paired_auc": round(res["paired_auc"], 4),
            "recall_1pct": round(res["recall_1pct"], 4),
            "recall_01pct": round(res["recall_01pct"], 4),
            "fpr_1pct": round(res["fpr_1pct"], 6),
        })

    def mean_sd(key):
        vals = np.array([r[key] for r in matched_runs])
        return {"mean": round(float(vals.mean()), 4), "std": round(float(vals.std(ddof=1)), 4)}

    results["random_matched_size_raw"] = {
        "train_pairs": 30,
        "val_pairs": 87,
        "test_pairs": 96,
        "train_bg": 2045,
        "val_bg": 1900,
        "test_bg": 77872,
        "seeds": matched_runs,
        "summary": {k: mean_sd(k) for k in ("auc", "ap", "paired_auc", "recall_1pct", "recall_01pct", "fpr_1pct")},
    }

    OUT_PATH.write_text(json.dumps(results, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(results, indent=2))


if __name__ == "__main__":
    main()
