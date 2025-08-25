# Two-Stage IDS on CIC IoT-DIAD 2024

## Overview

This project implements a two-stage Intrusion Detection System (IDS) on the CIC IoT-DIAD 2024 dataset — a large-scale benchmark for IoT device identification and anomaly detection.

### Two Stages

- **Stage A (Unsupervised)**: Packet-level anomaly gate using `RobustScaler → PCA → Isolation Forest`.
  - Trained only on benign packets.
  - Threshold set to keep FPR ≤ 1%.

- **Stage B (Supervised)**: Flow-level multiclass classifier using **LightGBM**.
  - Classifies flows into 6 classes (Benign + 5 attack types).

### Two-Stage Cascade

Stage A flags suspicious packets → Stage B refines these at the flow level → Final predictions mapped back to packets.  
Design emphasizes **low false positive rate**, with **group-based data splits** to avoid leakage.

---

## Dataset

- **Source**: CIC IoT-DIAD 2024 (Canadian Institute for Cybersecurity)
- **Attack Classes**: Brute Force, XSS, DNS Spoofing, DDoS-HTTP Flood, DoS-HTTP Flood
- **Benign Traffic**: Majority class with realistic class imbalance
- **Features**:
  - Packet-level and flow-level CSVs
  - Extracted using CICFlowMeter and custom packet parsers
  - Flows are segmented every 2 minutes and packets are mapped to flows using:
    ```
    FlowKey = srcIP-dstIP-sport-dport + timestamps
    ```

---

## Project Structure

```
├── artifacts/                      # Experiment outputs
│   ├── packet_gate_grp_metrics.json     # Stage A metrics
│   ├── flow_stageB_grp_metrics.json     # Stage B metrics
│   ├── two_stage_grp_metrics.json       # Final IDS metrics
│   ├── plots/                          # All figures
│   └── ...                             # CM, feature importance, threshold sweeps
│
├── 572project.ipynb                # Main notebook (Colab environment)
├── Final Report.md                 # Formal project report
├── requirements.txt                # Dependencies
└── README.md                       # This file
```

---

## Key Results

### Stage A (Packet-Level, Isolation Forest)

- ROC AUC ≈ 0.90
- Recall ≈ 0.60
- Binary F1 ≈ 0.61

### Stage B (Flow-Level, LightGBM)

- Micro-F1 ≈ 0.99
- Macro-F1 ≈ 0.67
- High performance on flooding attacks
- Lower recall on subtle attacks (XSS, DNS Spoofing)

### Two-Stage System (End-to-End)

- Final FPR: 0.0 (no benign flagged)
- Micro-F1: ≈ 0.975
- Macro-F1: ≈ 0.17–0.27 (varies with threshold/split)
- **Design choice**: Favor **zero false positives** over recall

---

## How to Run

1. Clone the repository and install dependencies:
   ```bash
   pip install -r requirements.txt
   ```

2. Run the notebook:
   ```bash
   jupyter notebook 572project.ipynb
   ```

> Note: Developed and tested in **Google Colab** (CPU runtime is sufficient)

All outputs will be saved under `artifacts/`.

---

## Reproducibility & Leakage Control

- Random seeds fixed (numpy, sklearn, lightgbm)
- Group-based splits:
  - Packets grouped by `FlowKey`
  - Flows grouped by `FlowID`
- Guarantees no overlap between train/val/test
- Split indices stored in JSON files

---

## Figures

- **Packet Gate ROC** → `artifacts/plots/packet_gate_grp_roc.png`
- **Feature Importances** → `artifacts/plots/flow_stageB_grp_featimp.png`
- **FP Reduction Comparison** → `artifacts/plots/two_stage_fp_reduction.png`
- **Threshold Sweeps**:
  - Validation → `artifacts/plots/two_stage_grp_threshold_sweep_val.png`
  - Test → `artifacts/plots/two_stage_grp_threshold_sweep_test.png`

---

## Limitations

- Evaluated only on 5 attack types (out of 33 available in the dataset)
- Conservative threshold causes high false negative rate (FNR)
- Some confusion matrices are empty due to severe class imbalance
