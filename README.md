# Beyond Pooled AUC: LOTL Telemetry Evaluation Audit

Companion artifact repository for **"Beyond Pooled AUC: Diagnosing Label Circularity, Background Dilution, and Low-FPR Calibration Collapse in LOTL Telemetry"**.

## Repository Structure

```text
.
├── adjudication/
│   ├── ADJUDICATION_INSTRUCTIONS.md            # Blinded annotation rubric
│   ├── blinded_adjudication_mini_100.csv       # Annotator 1 blinded 100-event verdicts
│   ├── blinded_adjudication_mini_100_annotator2.csv  # Annotator 2 independent verdicts
│   └── blinded_adjudication_key.json           # Unblinding key (SHA-256 + split + legacy role)
├── optc_study/
│   ├── PROTOCOL.md                             # DARPA OpTC Option A evaluation protocol
│   ├── optc_core.py                            # Deterministic host/partition & sampling helpers
│   ├── optc_collect.py                         # Remote HTTP Range collection from DARPA OpTC + Inria
│   ├── optc_controls.py                        # Same-host pre-attack & attack-day control pools
│   ├── optc_eval.py                            # 3-fold cyclic TF-IDF + BGE + SecBERT + Qwen3 probes
│   ├── test_core.py                            # Unit tests for OpTC core helpers
│   ├── attribution_results.json                # Completed 3-fold OpTC evaluation metrics
│   ├── collection_audit.json                   # Collection counts & SHA-256 provenance
│   └── controls_audit.json                     # Control-pool audit summary
├── results/
│   ├── option_b_sigmahq_results.json           # 1,404-rule pySigma/SigmaHQ baseline results
│   ├── option_b_bootstrap_matched.json         # 1,000-replicate cluster CIs & 5-seed matched ablation
│   ├── option_b_human_audit_100.json           # Wilson 95% CIs on 100-event audit
│   └── option_b_cohen_kappa_100.json           # Two-annotator Cohen's kappa (0.6340 / 0.9677)
├── scripts/
│   ├── run_sigmahq_baseline.py                 # pySigma v2.2.0 SigmaHQ evaluator
│   ├── run_bootstrap_and_matched.py            # Cluster-bootstrap & matched-size random ablation
│   └── generate_figures.py                     # Generates Fig. 1 and Fig. 2
├── figures/
│   ├── fig1_leakage_and_dilution.pdf
│   └── fig2_calibration_and_axes.pdf
├── requirements.txt
└── LICENSE
```

## Key Verified Findings

1. **Two-Annotator Blinded Audit (`n = 100`):** 3-class Cohen's $\kappa = 0.6340$ (80.0% raw agreement) and binary-decided $\kappa = 0.9677$ ($n = 77$, 98.7% agreement). Among 76 unanimous consensus items, **24/40 (60.0%)** legacy positives are benign and **5/36 (13.9%)** legacy negatives are malicious.
2. **Matched-Size Random vs. Host-Grouped Splits:** With identical `30/87/96` pair and `2,045/1,900/77,872` background counts across 5 seeds, random splitting still achieves `0.9888 ± 0.0038` AUC (`0.7240 ± 0.0134` paired AUC) vs. `0.7688` (`0.6500` paired AUC, 95% CI `[0.6081, 0.6956]`) under host-grouped evaluation.
3. **SigmaHQ (`1,404` Windows rules via `pySigma`):** `19/96` (`19.79%`) legacy recall at `0.0359%` negative flag rate (`0/8` benign flags and `4/16` recall on unanimous human-consensus test items).
4. **DARPA OpTC `PROCESS/CREATE` (`n = 820`, 3 cyclic folds):** `Qwen3-Embedding-0.6B` (`0.8413` macro-mean AUC) > `TFIDF-LogReg` (`0.8156`) > `BGE-small-en-v1.5` (`0.7807`) > `SecBERT` (`0.6517`), with `SecBERT` dropping to `0.5002` against same-host pre-attack controls.

## Upstream Datasets & Licensing

Raw third-party telemetry is not redistributed here. Scripts operate on:
- **OTRF Security Datasets:** https://github.com/OTRF/Security-Datasets
- **Splunk Attack Data:** https://github.com/splunk/attack_data
- **SigmaHQ Rules:** https://github.com/SigmaHQ/sigma
- **DARPA OpTC v1.0 & Inria Host Attribution:** https://doi.org/10.57745/UXCWOC

## Running Unit Tests

```bash
python3 -m unittest optc_study/test_core.py
```
