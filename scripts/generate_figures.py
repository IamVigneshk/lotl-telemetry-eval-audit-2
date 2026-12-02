import json
from pathlib import Path

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np

FIG_DIR = Path("figures")
FIG_DIR.mkdir(parents=True, exist_ok=True)

boot = json.loads(Path("results/option_b_bootstrap_matched.json").read_text())
sigma = json.loads(Path("results/option_b_sigmahq_results.json").read_text())

plt.rcParams.update({
    "font.family": "serif",
    "font.size": 8.5,
    "axes.titlesize": 9,
    "axes.labelsize": 8.5,
    "xtick.labelsize": 7.5,
    "ytick.labelsize": 7.5,
    "legend.fontsize": 7.5,
    "figure.dpi": 300,
})


def make_fig1():
    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(7.2, 2.7), constrained_layout=True)

    labels = [
        "Random\n(full)",
        "Random\n(matched)",
        "Grouped\n(raw)",
        "Grouped\n(payload)",
        "SigmaHQ\n(1,404)",
    ]
    pooled = [
        0.9975,
        boot["random_matched_size_raw"]["summary"]["auc"]["mean"],
        boot["grouped_raw"]["auc"],
        boot["grouped_payload"]["auc"],
        sigma["pooled_auc_by_rule_count"],
    ]
    paired = [
        0.8437,
        boot["random_matched_size_raw"]["summary"]["paired_auc"]["mean"],
        boot["grouped_raw"]["paired_auc"],
        boot["grouped_payload"]["paired_auc"],
        sigma["paired_auc_by_rule_count"],
    ]

    x = np.arange(len(labels))
    w = 0.35
    ax1.bar(x - w / 2, pooled, w, label="Pooled AUC", color="#183E73")
    ax1.bar(x + w / 2, paired, w, label="Paired-only AUC", color="#5B8FB9")
    ax1.axhline(0.5, color="#888888", linestyle="--", linewidth=0.8)
    ax1.set_ylim(0.4, 1.05)
    ax1.set_xticks(x)
    ax1.set_xticklabels(labels)
    ax1.set_ylabel("ROC-AUC")
    ax1.set_title("(a) Pooled vs. Paired-Only AUC")
    ax1.legend(frameon=False, loc="upper right")

    # Panel (b): Background dilution & rule FPR vs recall
    cats = ["Random\nTF-IDF (1%)", "Grouped\nTF-IDF (1%)", "Grouped\nRegex (1%)", "Grouped\nSigmaHQ"]
    paired_neg_fpr = [49 / 97 * 100, 3 / 96 * 100, 34 / 96 * 100, 1 / 96 * 100]
    bg_fpr = [273 / 49909 * 100, 851 / 77872 * 100, (6202 - 34) / 77872 * 100, 27 / 77872 * 100]

    x2 = np.arange(len(cats))
    ax2.bar(x2 - w / 2, paired_neg_fpr, w, label="Paired Neg. Flagged (%)", color="#B83A2D")
    ax2.bar(x2 + w / 2, bg_fpr, w, label="Background Flagged (%)", color="#E09F3E")
    ax2.set_xticks(x2)
    ax2.set_xticklabels(cats, fontsize=7.0)
    ax2.set_ylabel("Test Flag Rate (%)")
    ax2.set_title("(b) Paired-Negative vs. Background Flag Rates")
    ax2.legend(frameon=False, loc="upper right")

    fig.savefig(FIG_DIR / "fig1_leakage_and_dilution.pdf")
    fig.savefig(FIG_DIR / "fig1_leakage_and_dilution.png")
    plt.close(fig)


def make_fig2():
    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(7.2, 2.7), constrained_layout=True)

    axes_names = ["lineage_\ninversion", "entropy_\nobfuscation", "access_mask_\nboundary", "benign_\nadmin_twin"]
    tfidf_rec = [0.1020 * 100, 0.6364 * 100, 0.5000 * 100, 1.0000 * 100]
    sigma_rec = [
        sigma["by_axis"]["lineage_inversion"]["pos_recall"] * 100,
        sigma["by_axis"]["entropy_obfuscation"]["pos_recall"] * 100,
        sigma["by_axis"]["access_mask_boundary"]["pos_recall"] * 100,
        sigma["by_axis"]["benign_admin_twin"]["pos_recall"] * 100,
    ]

    x = np.arange(len(axes_names))
    w = 0.35
    ax1.bar(x - w / 2, tfidf_rec, w, label="TF-IDF (Grouped/raw, 1%)", color="#183E73")
    ax1.bar(x + w / 2, sigma_rec, w, label="SigmaHQ (1,404 rules)", color="#2D7D5E")
    ax1.set_ylim(0, 112)
    ax1.set_xticks(x)
    ax1.set_xticklabels(axes_names)
    ax1.set_ylabel("Rule Recall (%)")
    ax1.set_title("(a) Test Recall by Heuristic Axis")
    ax1.legend(frameon=False, loc="upper left")

    # Panel (b): Calibration thresholds vs max test score on Grouped/payload & Grouped/raw
    configs = ["Rand\n(1%)", "Rand\n(0.1%)", "Grp/raw\n(1%)", "Grp/raw\n(0.1%)", "Payload\n(1%/0.1%)"]
    thresholds = [0.689379, 0.974520, 0.467520, 0.924746, 0.931336]
    recalls = [85.57, 68.04, 34.38, 1.04, 0.00]

    x2 = np.arange(len(configs))
    bars = ax2.bar(x2, recalls, 0.5, color=["#183E73", "#183E73", "#5B8FB9", "#5B8FB9", "#B83A2D"])
    for bar, tau in zip(bars, thresholds):
        ax2.text(
            bar.get_x() + bar.get_width() / 2,
            bar.get_height() + 2.5,
            f"τ={tau:.3f}",
            ha="center",
            va="bottom",
            fontsize=6.5,
        )
    ax2.set_ylim(0, 105)
    ax2.set_xticks(x2)
    ax2.set_xticklabels(configs, fontsize=7.0)
    ax2.set_ylabel("Test Rule Recall (%)")
    ax2.set_title("(b) Calibration Collapse (τ > max test 0.923)")

    fig.savefig(FIG_DIR / "fig2_calibration_and_axes.pdf")
    fig.savefig(FIG_DIR / "fig2_calibration_and_axes.png")
    plt.close(fig)


if __name__ == "__main__":
    make_fig1()
    make_fig2()
    print("Generated figures in", FIG_DIR)
