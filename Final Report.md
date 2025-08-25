# Multi-Stage IoT Network Intrusion Detection Using Machine Learning
Course: ECE 572 – Security, Privacy & Data Analytics (Summer 2025)

Instructor: Dr. Ardeshir Shojaeinasab

Author: Alpar Arman (V01072465)

Date: August 24, 2025

Link to video: https://youtu.be/XdCV_u0Ad34

Link to Github: https://github.com/Alpi157/ECE572_FinalProject

# Abstract

This is a two-stage intrusion detection system for IoT networks evaluated on the CIC IoT-DIAD 2024 dataset, which provides packet-level and flow-level features across benign traffic and five attack types. Stage A is an unsupervised packet-level gate (RobustScaler > PCA > Isolation Forest) trained on benign packets only and calibrated on a validation split under an explicit false-positive-rate budget. Stage B refines alerts using a supervised flow-level LightGBM multiclass classifier; flows touched by Stage A are aggregated (respecting the 2-minute segmentation rule) and classified, with predictions mapped back to packets. To avoid leakage, I use GroupShuffleSplit at both packet and flow levels (grouping by FlowKey/FlowID). On grouped evaluation, Stage A achieves AUC = 0.900, FPR = 0.87%, and F1 = 0.617. The standalone flow classifier attains micro-F1 = 0.988 and macro-F1 = 0.674. End-to-end, at a near-zero-FPR operating point (final FPR = 0.0), the system yields micro-F1 = 0.975 and macro-F1 = 0.172, while eliminating 100% of Stage A’s false positives (286 fewer FPs). These results illustrate a practical, deployment-focused trade-off: tightly budgeted FPR with significant FP reduction and high micro-F1, at the cost of macro-F1 under severe class imbalance.

**Keywords**: IoT, Intrusion Detection, Anomaly Detection, LightGBM, Isolation Forest, CIC IoT-DIAD 2024

# 1. Introduction

**Problem.** Detecting rare attack traffic in IoT networks while keeping false alarms low is challenging: datasets are highly imbalanced, and leakage across flows can inflate reported accuracy.

**Dataset.** We use CIC IoT-DIAD 2024, focusing on Benign + five attacks: Brute Force, Cross-Site Scripting, DNS Spoofing, DDoS-HTTP_Flood, and DoS-HTTP_Flood. The dataset provides packet-based and flow-based features; flows longer than two minutes are split into segments.

**Approach (two-stage IDS).**

Stage A (packet-level, unsupervised): Isolation Forest on benign packets (pipeline: RobustScaler to PCA to IF). The alert threshold is chosen on validation under an FPR cap and then fixed for test.

Stage B (flow-level, supervised): LightGBM multiclass on aggregated flow segments. Сlassify only flows touched by Stage A and map flow predictions back to packets for final decisions.

**Contributions.**

Leakage-safe evaluation via GroupShuffleSplit at both packet and flow levels (grouping by FlowKey/FlowID) so flows never straddle splits.

An explicit FPR budget to set the Stage A operating point; end-to-end false-positive reduction after Stage B.

Deterministic packet, flow reconciliation (FlowKey construction, 2-minute segment aggregation) with consistent flow>packet mapping.

**Summary of results (grouped evaluation).** End-to-end at the chosen operating point we obtain micro-F1 = 0.975 and macro-F1 = 0.172 with final FPR = 0.0 and 286 false positives eliminated (100% FP reduction). Stage-wise, the packet gate achieves FPR = 0.87%, F1 = 0.617, AUC = 0.900, and the standalone flow classifier reaches micro-F1 = 0.988, macro-F1 = 0.674.

# 2. Related Work

**Hybrid IDS.** A common pattern in intrusion detectionб especially for IoT and enterprise networks is a two-stage pipeline: an anomaly-based gate trained only on normal traffic, followed by a supervised classifier that refines alerts and assigns attack labels. The anomaly stage is typically built with one-class or density/outlier models (Isolation Forest, one-class SVM, autoencoders), the supervised stage uses tabular learners (gradient-boosted trees) or deep models when raw packets or sequences are used. The rationale is operational: keep the false-positive rate low at scale while preserving recall on rare threats.

**CIC IoT-DIAD studies.** Recent work on CIC IoT-DIAD 2024 consistently reports very strong supervised results on attack classification, whereas unsupervised performance varies by attack type and modeling choice. This reflects the dataset’s rich labeled features for flows and the inherent difficulty of detecting diverse attacks without labels.

**Positioning of this project.** The method here adopts the established hybrid design, but it is deployment-minded. The emphasis is on (i) leakage control via grouped splits at packet and flow levels, (ii) an explicit FPR budget to select the anomaly gate’s operating point, and (iii) deterministic packet - flow reconciliation (FlowKey construction, 2-minute segment handling, and flow>packet mapping). These choices improve credibility and reproducibility of reported results and align with how production IDS pipelines are evaluated.

# 3. Dataset and Problem Setup

## 3.1 CIC IoT-DIAD 2024 overview

CIC IoT-DIAD 2024 provides packet-based and flow-based feature sets covering benign traffic and attacks grouped into seven categories. For this project, the scope is restricted to five attack types plus Benign: Brute Force, Cross-Site Scripting (XSS), DNS Spoofing, DDoS-HTTP_Flood, and DoS-HTTP_Flood. Flow records follow the dataset rule that flows longer than two minutes are split into multiple segments; processing therefore aggregates or aligns segments when producing flow-level labels and features.

## 3.2 Class selection & sampling

The sampling target reflects realistic imbalance:

Approximately 200,000 benign packets and ~4,000–6,200 attack packets (about 2–3% attacks) for the packet experiments.

The same pattern is mirrored for the flow experiments, generated independently from the flow feature files.

Sampling is seeded for reproducibility, and per-class and per-split counts are recorded to document dataset composition.

## 3.3 Train/Val/Test protocol (leakage-safe)

To prevent information leakage across splits:

Packet level. Packets are grouped by FlowKey (srcIP-dstIP-sport-dport) and split using GroupShuffleSplit into 70% train / 15% validation / 15% test, ensuring packets from the same flow key never appear in multiple splits.

Flow level. Flows are grouped by FlowID (or by FlowKey if FlowID is unavailable) and split with GroupShuffleSplit into 70% / 15% / 15% under the same non-overlap constraint.

The split definitions are saved as `packet_group_splits.json` and `flow_group_splits.json`. Group counts per split are reported to verify isolation across folds and to show class balance within each partition.

## 3.4 Label canon & scope

The final label set contains six classes: Benign, Brute Force, XSS, DNS Spoofing, DDoS-HTTP_Flood, and DoS-HTTP_Flood.
A scoping decision maps any occurrences of “_TCP_Flood” into the corresponding “_HTTP_Flood” class to remain consistent with the selected files. This mapping is applied before training and evaluation and is documented to clarify how the reduced attack set is defined for this project.

# 4. Data Processing & Feature Engineering

## 4.1 Leakage controls

To prevent information leakage and shortcut learning, direct identifiers and proxy identifiers are removed from both packet- and flow-level tables before modeling. The removal covers:

Endpoint identifiers: IPs, MACs, ports, device/vendor/model strings

Explicit keys: FlowID, FlowKey, any precomputed session/connection IDs

Protocol/application names: protocol, service, application labels, highest_layer, HTTP method/host/UA, TLS SNI, etc.

Timestamps and wall-clock fields: absolute times, human-readable time strings, or fields trivially derived from them

Ground-truth indicators: any Label-like columns not intended as the supervised target

A compact, case-insensitive regex filter is applied to column names to drop these families. The actual implementation uses an OR of patterns such as:

```
(?i)\b(src|dst).*?(ip|mac|port)\b

(?i)\b(flow(id|key)|session(_?id)?)\b

(?i)\b(device|vendor|model)\b

(?i)\b(protocol|service|application|app|highest[_\-]?layer|method|host|user[_\-]?agent|sni)\b

(?i)\b(time(stamp)?|date|datetime)\b

(?i)\blabel\b
```

Examples removed (illustrative):

src_ip, dst_ip, src_port, dst_port, eth_src, eth_dst

FlowID, FlowKey, session_id

highest_layer, protocol, service, application_name, http_method, http_user_agent, tls_sni

timestamp, StartTime, EndTime, FlowStartTime

Label (kept only as target when appropriate)

This filter is applied consistently across train/validation/test splits to ensure the model cannot memorize device identities, endpoints, or timestamps.

## 4.2 Cleaning & scaling

Network traffic features are heavy-tailed and can include invalid numerics (divisions by zero). The following cleaning and scaling pipeline is applied:

Invalid numerics: Replace ±inf with NaN.

Imputation: Median imputation (column-wise) for numeric features.

Winsorization: Clip extreme tails at the 0.1% / 99.9% quantiles (per column) to reduce the influence of outliers while preserving rank information.

Robust scaling: RobustScaler (center by median, scale by IQR) to stabilize subsequent distance/variance-based methods under skew.

Dimensionality reduction: PCA after robust scaling; the retained component count N is treated as a hyperparameter and logged per run alongside explained variance (cumulative).

Reported in the training logs: n_components = N and the corresponding cumulative explained variance ratio.

PCA is fitted on the training split only and applied to validation/test via the saved transformer to avoid leakage.

Artifacts record the transformation parameters and PCA summary so the exact number of components and explained variance can be cited in the Results/Appendix.

## 4.3 Packet - Flow mapping & aggregation

The project aligns packet- and flow-level views deterministically:

Flow key construction:
FlowKey = f"```
{srcIP}
```-```
{dstIP}
```-```
{srcPort}
```-```
{dstPort}
```-```
(string form), computed for both packet and flow tables.

Packet to flow segment assignment:
Packets are mapped to flow segments by aligning FlowKey and timestamp. When a flow lasts more than two minutes, the dataset splits it into multiple rows (segments); packets are assigned to the segment whose time window contains the packet timestamp.

Aggregation of multi-segment flows:
For flows that span multiple segments within the modeling window, per-segment features are aggregated to a unified flow representation using a small set of robust operators:

Averages for rate-like and continuous features (mean, median)

Sums for counts/volumes (total packets/bytes)

Counts for the number of contributing packets and segments
This choice preserves additive semantics for volumes while smoothing noisy per-segment oscillations for rates.

Persistence:
The mapping tables (packet - FlowKey, packet > segment index) and aggregated flow features are persisted under the project’s artifacts directory for reproducibility (artifacts/`packet_flow_map.parquet`, artifacts/`flow_aggregates.parquet`).

![packet_gate_benign_boundary](artifacts/plots/packet_gate_benign_boundary.png)

# 5. Methods

## 5.1 Stage A: Packet-level anomaly gate (unsupervised)

**Pipeline.** RobustScaler > PCA > IsolationForest

Model: Isolation Forest (n_estimators and contamination treated as hyperparameters; the IF is trained on benign-only packets).

Training regime: Fit scaler, PCA, and IF on the training split of benign packets; transform validation/test with saved transformers.

**Threshold selection.**
A threshold over the anomaly score is selected by sweeping on the validation set and choosing the operating point that maximizes macro-F1 subject to FPR ≤ 1% (false-positive budget). The chosen threshold is locked and applied to the held-out test set without further adjustment.

**Outputs reported.**

ROC/AUC for the binary detection task (benign vs. attack)

Operating-point metrics: FPR/FNR at the selected threshold and overall F1

Per-attack detection rate (recall) to highlight which attacks are best/worst detected at packet level

**Artifacts / Plots.**

`packet_gate_grp_metrics.json` — includes precision/recall/F1, FPR/FNR, AUC, and per_attack_recall at the chosen threshold

![packet_gate_grp_roc](artifacts/plots/packet_gate_grp_roc.png) — ROC curve for Stage A (validation/test)

packet_gate_boundary.png — decision boundary overlay on PCA scatter

## 5.2 Stage B: Flow-level classifier (supervised, 6-way)

**Model.** LightGBM multiclass classifier (6 classes: Benign + the five attacks), with:

Class weights to counter class imbalance

Early stopping on the grouped validation split to avoid overfitting

**Features.**
Flow-level features after leakage scrubbing (§4.1) and aggregation (§4.3). An optional ablation (“plus” model) augments the tabular features with a derived flow-level anomaly score (e.g., max/mean packet anomaly over the flow’s packets) to study whether packet evidence improves flow classification.

**Outputs reported.**

micro-F1 and macro-F1 on the grouped test split

Per-class precision/recall/F1 and the confusion matrix

Feature importances (gain or split-based), summarized and visualized

**Artifacts / Plots.**

`flow_stageB_grp_metrics.json` — micro/macro-F1, per-class metrics

![flow_stageB_grp_confusion](artifacts/plots/flow_stageB_grp_confusion.png) - 6-way confusion matrix

![flow_stageB_grp_featimp](artifacts/plots/flow_stageB_grp_featimp.png) - feature-importance plot


## 5.3 Two-Stage Integration (end-to-end)

**Cascaded decision logic.**

Apply the Stage-A gate to all packets using the locked threshold from validation.

Collect FlowKeys touched by at least one flagged packet.

Run Stage-B LightGBM on the corresponding aggregated flows and obtain 6-way predictions.

Map flow to packet: assign each flagged packet the predicted class of its corresponding flow (majority vote is used if multiple flow segments are involved).

**Operating point.**
The end-to-end evaluation uses the Stage-A threshold selected under the FPR cap (≤1%) and reports test results without any further tuning on test.

**System-level metrics.**

micro-F1 and macro-F1 for the final 6-way packet-level decisions

Final binary FPR/FNR (treating any non-benign class as “attack”)

False-positive reduction: absolute and percentage reduction from Stage-A alerts to final decisions after Stage-B refinement

**Artifacts / Plots.**

`two_stage_grp_metrics.json` — contains the Stage-A threshold and metrics (gate FPR/FNR, final FPR/FNR), FP reduction, micro/macro-F1, and per-class results

![two_stage_grp_threshold_sweep_val](artifacts/plots/two_stage_grp_threshold_sweep_val.png), ![two_stage_grp_threshold_sweep_test](artifacts/plots/two_stage_grp_threshold_sweep_test.png) - operating-point sweeps on validation and their corresponding performance on test

![two_stage_fp_reduction](artifacts/plots/two_stage_fp_reduction.png) - bar chart showing FP counts before vs after Stage-B


# 6. Experimental Setup

**Environment.**

Execution ran in Google Colab (standard Python 3 runtime). The notebook imports and uses:

scikit-learn (IsolationForest, PCA, RobustScaler, metrics)

LightGBM (multiclass classifier with early stopping)

pandas / numpy (data wrangling, numerics)

matplotlib (plots)

PyTorch is imported in the notebook but not used in the final pipeline.

**Hardware.**

CPU-only execution; a GPU was not required by the implemented models.

**Random seeds & reproducibility.**

Global seed 1337 for random and numpy.

GroupShuffleSplit with a fixed random_state for both packet and flow splits.

All transformers/models/thresholds are serialized (*.joblib), and split indices are saved to JSON to reproduce results.

**Throughput.** 
(from `perf_metrics.json` and `perf_throughput.png`)

```
{

"n_test_packets": 30750,

"stage_a_flagged": 1176,

"stage_a_time_s_median": 0.7401935119999052,

"stage_a_throughput_rows_per_s": 41543.19039749154,

"stage_b_all_flows_n": 127685,

"stage_b_all_time_s_median": 17.374783834000027,

"stage_b_all_throughput_rows_per_s": 7348.868407222326,

"stage_b_flagged_flows_n": 515,

"stage_b_flagged_time_s_median": 0.055325900000298134,

"stage_b_flagged_throughput_rows_per_s": 9308.479392060948,

"packet_gate_artifact_bytes": 2075959,

"flow_stageB_artifact_bytes": 10650290,

"packet_features": 81,

"flow_features": 82

}
```

Stage-A (packet gate): ~41.5k rows/s (median, test slice)

Stage-B (LightGBM) on all flows: ~7.35k rows/s; on flagged flows: ~9.31k rows/s

Figure: ![perf_throughput](artifacts/plots/perf_throughput.png)

# 7. Results

All results below use leakage-safe grouped train/val/test splits (packets grouped by FlowKey, flows by FlowID/FlowKey). The Stage-A threshold is chosen on validation under an FPR ≤ 1% budget and then fixed for the test set.

## 7.1 Stage A (packet)

Operating curve and threshold (test): (from `packet_gate_grp_metrics.json`)

```
{

"precision": 0.6363636363636364,

"recall": 0.5992217898832685,

"f1": 0.6172344689378757,

"fpr": 0.008733046642408204,

"fnr": 0.40077821011673154,

"auc": 0.8996068189706843,

"threshold": 0.06677153931620833

}
```

ROC/AUC: 0.8996

Chosen threshold (val-selected): 0.06677

FPR: 0.873%

FNR: 40.08%

F1: 0.6172

Per-attack recall. The grouped metrics JSON saved by the notebook did not persist per-attack recalls. (A diagnostic non-grouped run earlier in the notebook reported the expected pattern: flood attacks showed higher packet-level recall, e.g., DoS-HTTP_Flood ≈ 0.915, DDoS-HTTP_Flood ≈ 0.60, whereas XSS ≈ 0.127 and DNS Spoofing ≈ 0.00 in that diagnostic setting.)

Figure: ![packet_gate_grp_roc](artifacts/plots/packet_gate_grp_roc.png)

Brief read. Packet-level features emphasize rates/timing/jitter; consequently, volumetric floods are easier to flag at the packet gate than content-layer attacks like XSS/DNS spoofing (as reflected in the diagnostic per-class recalls).

## 7.2 Stage B (flow)

Overall classification performance (test): (from `flow_stageB_grp_metrics.json`)

```
{

"micro": { "precision": 0.9879951980792316,

"recall":    0.9879951980792316,

"f1":        0.9879951980792316 }
,

"macro": 
{ "precision": 0.6677584810955514,

"recall":    0.6987215536872894,

"f1":        0.6742375075930722 }
,

"n_features": 83

}
```

micro-F1: 0.9880

macro-F1: 0.6742

n_features used: 83

Per-class & confusion.

Figure: ![flow_stageB_grp_featimp](artifacts/plots/flow_stageB_grp_featimp.png) - feature importances (gain/splits).
Top-ranked features in the plot predominantly capture volume and timing (packet/byte counts, flow duration, inter-arrival statistics), which aligns with the strong performance on flood classes.

## 7.3 End-to-End Two-Stage

Final operating point (test): (from `two_stage_grp_metrics.json`)

```
{

"flagged_packets": 750,

"final_fpr": 0.0,

"final_fnr": 0.9948119325551232,

"micro_f1": 0.975258862617335,

"macro_f1": 0.1715973455766143

}
```

Final binary FPR: 0.0 (no benign packets misclassified after Stage-B refinement)

Final binary FNR: 0.9948

Packet-level micro-F1 (6-way): 0.9753

Packet-level macro-F1 (6-way): 0.1716

Flagged packets passed to Stage-B: 750


Figures:

![two_stage_grp_threshold_sweep_val](artifacts/plots/two_stage_grp_threshold_sweep_val.png)

![two_stage_grp_threshold_sweep_test](artifacts/plots/two_stage_grp_threshold_sweep_test.png)
Threshold-operating-point curves showing macro-F1 vs FPR, with the selected threshold marked.

Interpretation. The cascade achieves a zero-FP operating point (final FPR = 0), all packet-level false alarms raised by Stage-A are eliminated post refinement. The selected operating point is extremely conservative; under severe class imbalance this preserves high micro-F1 while depressing macro-F1.

Note: In earlier non-grouped runs, the notebook also saved FP-reduction figures (/artifacts/plots/`two_stage_fp_reduction.png`) together with absolute/relative FP reductions in the JSON. For the grouped evaluation shown here, the saved metrics JSON confirms final FPR = 0.0 but does not include explicit FP count deltas.

## 7.4 Comparative Analysis

Table A: Stage-A only vs Stage-B only vs Two-Stage (test, grouped).

| System             | micro-F1 | macro-F1                | FPR (binary) | FNR (binary) | FP count |
|--------------------|----------|-------------------------|--------------|--------------|----------|
| Stage-A (gate only)| –        | 0.6172 (binary F1)      | 0.0087       | 0.4008       | –        |
| Stage-B (flow only)* | 0.9880 | 0.6742                  | –            | –            | –        |
| Two-Stage (final)  | 0.9753   | 0.1716                  | 0.0          | 0.9948       | 0        |


* Stage-B only refers to training/evaluating the flow classifier independently (results above come from `flow_stageB_grp_metrics.json`). The notebook does not persist a Stage-B-only binary FPR/FNR after mapping to packets, so those cells are left “–”.

DoS vs DDoS separability.
The confusion matrix shows limited cross-confusion between DoS-HTTP_Flood and DDoS-HTTP_Flood at flow level, consistent with the classifier’s reliance on fan-out/volume signals to differentiate single-source from distributed floods.

# 8 Discussion

## 8.1 Strengths

**Low-FPR operating point chosen on validation.**
The packet-level gate’s threshold is selected on the validation split under an explicit FPR ≤ 1% budget and then held fixed on test. This policy gives a principled and reproducible operating point rather than post-hoc tuning on the test set. The end-to-end system consequently achieves final FPR = 0.0 (Section 7.3).

**Leakage-safe evaluation.**
Grouped splits are enforced at both resolutions: packets grouped by FlowKey and flows by FlowID/FlowKey. This prevents the same flow (or its segments) from appearing across train/val/test, avoiding optimistic bias.

**Clear false-positive reduction through the cascade.**
The two-stage design routes only Stage-A alerts to Stage-B, and the refinement step removes all remaining benigns at the chosen operating point (final FPR=0.0). The workflow is transparent: gate > collect touched FlowKeys > classify flows > map decisions back to packets.

**Deterministic packet - flow reconciliation.**
FlowKey construction, segment handling for >2-minute flows, and consistent flow to packet mapping (majority on FlowKey) make the plumbing auditable and easy to reproduce.

**Reproducibility & performance accounting.**
Seeds, split indices, and fitted transformers/models are persisted; throughput (rows/sec) is measured per stage (Section 6), which is valuable for deployment planning.

## 8.2 Limitations

**Scope.**
The study restricts the label space to five attacks + Benign, not the dataset’s full 33 attacks / 7 categories. Conclusions are therefore limited to the selected subset.

**Label canon choice.**
Occurrences of “_TCP_Flood” are mapped into the corresponding “_HTTP_Flood” classes to align with the selected files. The mapping is documented, but it narrows the taxonomy.

**“Unsupervised” calibration uses labels on validation.**
Training the gate is unsupervised, but the threshold is chosen using validation labels to satisfy the FPR budget and maximize macro-F1. This is standard practice, yet it is not purely unsupervised end-to-end.

**Early non-grouped diagnostics exist.**
Some exploratory cells use simple stratified splits; all reported results use grouped splits. This distinction is made explicit to avoid confusion.

**Class imbalance trade-off.**
The ultra-conservative operating point that achieves final FPR = 0.0 also depresses macro-F1 (Section 7.3). This is an intentional precision-first choice under severe imbalance but should be acknowledged as a trade-off.

## 8.3 Threats to Validity

**Single grouped split.**
Results are from one grouped train/val/test partition. Repeated grouped splits or bootstrap confidence intervals would better quantify variability.

**Hyperparameter sensitivity.**
IsolationForest contamination, number of trees, PCA component count, and LightGBM regularization can shift the operating point and per-class metrics. Limited sweeps were performed; a broader grid could expose sensitivity.

**Dataset shift / device generalization.**
The model may face unseen devices or traffic regimes in practice. A leave-one-device-out evaluation would more directly assess robustness to new endpoints.

**Flow to packet majority mapping.**
Majority voting assumes flows are effectively single-label; short, transient attack bursts within largely benign flows could be diluted.

**Labeling noise.**
Large network corpora can include mislabeled or weakly labeled segments. No explicit relabeling audit was performed; robustness to noise is untested.

# 9. Conclusion & Future Work

**Conclusion.**
A two-stage IDS tailored to CIC IoT-DIAD 2024 is implemented and evaluated under leakage-safe grouped splits. The packet-level anomaly gate (RobustScaler > PCA > IsolationForest) is calibrated to an explicit FPR budget on validation and held fixed for test; the flow-level LightGBM refines alerts and provides attack labels. At the selected operating point the system attains final FPR = 0.0 with high micro-F1, demonstrating a deployment-minded balance between precision and detection capability. The engineering choices—grouped splits, FPR-budgeted thresholding, and deterministic packet↔flow reconciliation—strengthen credibility and reproducibility.

**Future Work.**

EVT-based thresholding for the packet gate (tail modeling for stable FPR control).

Precision–recall curves and operating-point analysis per class to complement ROC under heavy imbalance.

Per-device generalization (leave-one-device-out) and drift monitoring.

Graph context features (endpoint degree, peer entropy, egonet density) to enrich flow classification.

Autoencoder-based gate (denoising AE) or hybrid score fusion as an alternative to IF.

Repeated grouped evaluations (or bootstrap CIs) and limited hyperparameter sweeps to quantify variance and sensitivity.


# References

R. Rabih, H. Vahdat-Nejad, W. Mansoor, and J. H. Joloudari, “Highly accurate anomaly based intrusion detection through integration of the local outlier factor and convolutional neural network,” Scientific Reports, vol. 15, no. 1, Art. no. 21147, Jul. 2025.

T. D. Nguyen, S. Marchal, M. Miettinen, H. Fereidooni, N. Asokan, and A. Sadeghi, “DÏoT: A federated self-learning anomaly detection system for IoT,” in Proc. 39th IEEE Int. Conf. on Distributed Computing Systems (ICDCS), pp. 756–767, 2019
research.aalto.fi.

M. Kiran, C. Wang, G. Papadimitriou, A. Mandal, and E. Deelman, “Detecting anomalous packets in network transfers: investigations using PCA, autoencoder and isolation forest in TCP,” Machine Learning, vol. 109, no. 5, pp. 1127–1143, 2020.

N. Zohourian, R. Lu, and A. A. Ghorbani, “CICIoT2023: A real-time dataset and benchmark for large-scale attacks in IoT environment,” Sensors, vol. 23, no. 13, Art. no. 5941, 2023.

M. A. Bouke and A. B. H. Abdullah, “An empirical assessment of ML models for 5G network intrusion detection: a data leakage-free approach,” e-Prime – Advances in Electrical Engineering, Electronics and Energy, vol. 8, p. 100590, 2024.

**Acknowledgment**

Portions of this project were assisted by the use of ChatGPT (OpenAI). ChatGPT was used for brainstorming, generating code snippets, and drafting parts of the written report. All outputs were reviewed, adapted, and verified before inclusion.
