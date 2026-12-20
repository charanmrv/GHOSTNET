# GHOSTNET ? Technical Report

## 1. Abstract

GHOSTNET (Graph-based Explainable Hybrid Outlier and Network Threat Detection) is a CPU-oriented network anomaly detection platform designed to identify unusual network-flow behaviour and support defensive investigation.

The system combines CSV-based network-flow ingestion, Isolation Forest anomaly detection, graph-based endpoint analysis where endpoint data is available, hybrid risk scoring, and evidence-based explanations.

The frozen machine-learning model was trained and evaluated using UNSW-NB15. A separate CIC-IDS2017 research pipeline evaluates flow-only, graph-only, and hybrid detectors using a chronological cross-day protocol.

## 2. Objectives

The main objectives are:

1. Inspect and process network-flow CSV datasets.
2. Identify anomalous network flows using unsupervised machine learning.
3. Analyse relationships between network endpoints when source and destination information is available.
4. Produce risk rankings to prioritize suspicious flows.
5. Generate understandable investigation evidence.
6. Provide an API and dashboard for interactive analysis.
7. Evaluate detection performance using held-out datasets and controlled evaluation protocols.

## 3. System Architecture

The main application processing pipeline is:

```text
Network Flow CSV
       |
       v
CSV Inspection and Validation
       |
       v
Feature Preparation
       |
       v
Isolation Forest Detection
       |
       v
Graph Relationship Analysis
       |
       v
Hybrid Risk Scoring
       |
       v
Explainability and Evidence
       |
       v
FastAPI Backend
       |
       v
Web Dashboard
```

The graph stage requires source and destination endpoint information. The UNSW-NB15 CSV files used for the frozen-model evaluation do not contain those endpoint columns, so graph-based endpoint detection is not evaluated in that experiment.

The CIC-IDS2017 research pipeline is separate from the FastAPI application and is described in Section 11.

## 4. Technology Stack

| Component | Technology |
|---|---|
| Programming language | Python 3.13 |
| Data processing | Pandas, NumPy |
| Machine learning | Scikit-learn |
| Anomaly detection | Isolation Forest |
| Graph analysis | NetworkX and temporal graph features |
| API | FastAPI |
| Dashboard | HTML, CSS, JavaScript |
| Testing | Pytest |
| Code quality | Ruff |
| Model persistence | Joblib |

The implementation is designed to run on a CPU without requiring a dedicated GPU.

## 5. Dataset: UNSW-NB15

The UNSW-NB15 network intrusion detection dataset was used for frozen-model development and evaluation.

The supplied files contain:

- Training records: 175,341
- Testing records: 82,332
- Total records: 257,673
- Input columns: 45

The dataset contains normal network traffic and multiple attack categories, including Generic, Exploits, Fuzzers, DoS, Reconnaissance, Analysis, Backdoor, Shellcode, and Worms.

The dataset contains numerical and categorical network-flow attributes.

### 5.1 Dataset limitation

The supplied CSV files do not contain source and destination IP addresses. Consequently, endpoint graph construction and graph-based detection cannot be independently evaluated using these files.

## 6. Machine Learning Methodology

### 6.1 Feature preparation

The frozen model uses numerical and categorical network-flow attributes.

Preprocessing includes:

- Median imputation for missing numerical values.
- Most-frequent imputation for categorical values.
- One-hot encoding for categorical features.

The preprocessing pipeline is fitted using training data and reused during evaluation.

### 6.2 Isolation Forest

Isolation Forest is an unsupervised anomaly detection algorithm. It isolates observations through randomized feature selection and splitting. Observations that are easier to isolate receive more anomalous scores.

The frozen model configuration:

| Parameter | Value |
|---|---:|
| Algorithm | Isolation Forest |
| Number of estimators | 100 |
| Maximum samples | 2,048 |
| Random state | 42 |
| Parallel jobs | -1 |
| Threshold percentile | 90 |

### 6.3 Threshold selection

The training dataset was divided into development and validation subsets. Normal development records were further divided into model-fitting and calibration subsets.

The anomaly threshold was selected using the 90th percentile of anomaly scores from normal calibration records. The untouched test dataset was reserved for final evaluation and was not used to select the final configuration.

Final threshold:

`-0.05393582752845392`

## 7. UNSW-NB15 Final Evaluation Results

The frozen model was evaluated on the held-out UNSW-NB15 test dataset.

| Metric | Result |
|---|---:|
| Accuracy | 68.81% |
| Precision | 83.64% |
| Recall | 53.90% |
| F1-score | 65.55% |
| ROC-AUC | 80.52% |
| Training time | 2.41 seconds |

### 7.1 Confusion matrix

| | Predicted Normal | Predicted Anomaly |
|---|---:|---:|
| Actual Normal | 32,220 | 4,780 |
| Actual Attack | 20,899 | 24,433 |

Interpretation:

- True negatives: 32,220
- False positives: 4,780
- False negatives: 20,899
- True positives: 24,433

The results show that the model identifies a substantial portion of attacks while maintaining relatively high precision. However, missed attacks remain an important limitation.

## 8. UNSW-NB15 Attack Category Analysis

| Attack category | Detected | Total | Detection rate |
|---|---:|---:|---:|
| Analysis | 270 | 677 | 39.88% |
| Backdoor | 280 | 583 | 48.03% |
| DoS | 1,230 | 4,089 | 30.08% |
| Exploits | 3,027 | 11,132 | 27.19% |
| Fuzzers | 1,413 | 6,062 | 23.31% |
| Generic | 18,005 | 18,871 | 95.41% |
| Reconnaissance | 191 | 3,496 | 5.46% |
| Shellcode | 9 | 378 | 2.38% |
| Worms | 8 | 44 | 18.18% |

The model performs particularly well on the Generic category but has substantially lower detection rates for several other attack categories. Overall performance metrics can hide differences between attack types.

## 9. Explainability

GHOSTNET provides investigation information for suspicious network flows.

The explanation module identifies numerical features that deviate from dataset-level statistical baselines. Evidence ranking uses robust deviation measures based on the median and median absolute deviation, with a standard-deviation fallback.

The investigation output includes:

- Source and destination information when available.
- Risk score and priority.
- Anomaly score.
- Graph score.
- Unusual feature evidence.
- Defensive investigation recommendations.
- Limitations of the analysis.

These explanations identify statistical deviations. They do not establish causal reasons for an attack.

## 10. Application Hybrid Risk Analysis

The adaptive application detection pipeline supports anomaly scoring and endpoint-degree-based graph scoring when source and destination columns are available.

The frozen UNSW-NB15 model evaluation does not include endpoint graph information. For that evaluation:

- Graph score is set to zero.
- The frozen model's anomaly score drives the risk ranking.
- Risk scores are ranking indicators, not calibrated probabilities.

The separate CIC-IDS2017 research experiment evaluates temporal graph features independently and in combination with flow features. Its results do not automatically validate or replace the application's existing risk-scoring implementation.

## 11. CIC-IDS2017 Cross-Day Research Evaluation

### 11.1 Purpose

A separate experimental pipeline compares three unsupervised detectors using CIC-IDS2017 captures that contain source and destination endpoint information:

1. **Flow-only:** Isolation Forest over numeric flow statistics.
2. **Graph-only:** Isolation Forest over ten causal temporal graph features.
3. **Hybrid:** Equal-weight average of independently calibrated flow and graph scores.

The experiment is kept separate from the FastAPI application and frozen UNSW-NB15 model.

### 11.2 Data protocol

The cleaned dataset contains eight captures:

- Monday: 529,918 benign flows.
- Tuesday: 445,909 flows.
- Wednesday: 692,703 flows.
- Thursday Infiltration: 288,602 flows.
- Thursday WebAttacks: 170,366 flows.
- Friday PortScan: 286,467 flows.
- Friday DDoS: 225,745 flows.
- Friday Morning: 191,033 flows.

CIC timestamps are interpreted using the day-first `DD/MM/YYYY` convention. Monday is sorted chronologically and split into the first 70% for fitting (370,942 flows) and final 30% for calibration (158,976 flows). Tuesday through Friday are held out.

The seven held-out captures contain 2,300,825 flows, including 557,646 attack-labelled flows.

Friday captures are processed in timestamp order: PortScan, DDoS, then Morning. Graph history resets at each capture boundary.

### 11.3 Temporal graph features

The graph extractor uses a five-minute rolling history. Each flow is scored using strictly earlier flows in the same capture. Flows sharing a timestamp are scored as a simultaneous group before any group member updates graph history.

The ten features represent prior directed endpoint activity, prior unique peers, directed edge frequency, reverse-edge observations, and new-peer behaviour.

Invalid endpoints or timestamps produce zero-valued graph features and do not update graph history.

### 11.4 Leakage controls and calibration

The following fields are excluded from model inputs:

- Flow ID
- Source IP and Destination IP
- Timestamp
- Label
- Source Port and Destination Port
- Protocol

Numeric feature selection, duplicate and constant-column removal, median imputation, model fitting, and score calibration are fitted using Monday data only.

The Monday calibration distribution converts raw Isolation Forest scores to empirical percentiles. Flow-only and graph-only thresholds target the 99th percentile. The hybrid score is the equal-weight mean of the two calibrated percentiles, with its own 99th-percentile Monday calibration threshold.

The calibration target does not guarantee a 1% false-positive rate on later days.

### 11.5 Aggregate results

The following results are micro-averaged across all seven held-out captures by summing their confusion-matrix counts before calculating metrics.

| Detector | Precision | Recall | F1-score | False-positive rate |
|---|---:|---:|---:|---:|
| Flow-only | 80.27% | 30.34% | 44.04% | 2.39% |
| Graph-only | 79.77% | 87.10% | 83.28% | 7.06% |
| Hybrid | 82.50% | 45.15% | 58.36% | 3.06% |

Graph-only achieved the highest aggregate recall and F1-score. It also generated the highest aggregate false-positive rate. Hybrid achieved the highest aggregate precision, but its recall and F1-score were substantially below graph-only.

These aggregate metrics are dominated by larger captures and should not be interpreted as uniform performance across attack types.

### 11.6 Selected capture-level findings

| Capture | Detector | Precision | Recall | F1-score | False-positive rate |
|---|---|---:|---:|---:|---:|
| Wednesday | Flow-only | 94.04% | 57.94% | 71.70% | 2.11% |
| Wednesday | Graph-only | 89.25% | 88.06% | 88.65% | 6.09% |
| Wednesday | Hybrid | 93.67% | 67.42% | 78.41% | 2.62% |
| Friday PortScan | Flow-only | 2.54% | 0.02% | 0.05% | 1.14% |
| Friday PortScan | Graph-only | 98.37% | 86.59% | 92.11% | 1.79% |
| Friday PortScan | Hybrid | 48.91% | 0.76% | 1.50% | 0.99% |
| Friday DDoS | Flow-only | 55.63% | 17.72% | 26.88% | 18.52% |
| Friday DDoS | Graph-only | 80.55% | 98.10% | 88.46% | 31.04% |
| Friday DDoS | Hybrid | 71.89% | 62.62% | 66.93% | 32.09% |

### 11.7 Attack-level observations

- Graph-only detected 137,623 of 158,930 PortScan flows (86.59% recall), while flow-only detected 38 and hybrid detected 1,214.
- Graph-only detected 125,589 of 128,027 DDoS flows (98.10% recall), with a 31.04% false-positive rate on that capture.
- On Wednesday, graph-only recall was 92.25% for DoS Hulk and 81.99% for DoS GoldenEye, but it detected none of the 5,796 DoS slowloris flows.
- All three detectors had effectively zero recall on Tuesday's FTP-Patator and SSH-Patator traffic.
- None of the graph-only or hybrid detections identified the 2,180 WebAttacks flows on Thursday.
- Friday Morning Bot recall was low for all three detectors.
- Thursday Infiltration contained only 36 attack-labelled flows; recall estimates from this capture are highly sensitive to a small number of detections.

### 11.8 Interpretation

The results indicate that temporal graph behaviour can provide useful signals for some attack patterns, particularly the tested PortScan and DDoS traffic. The results do not establish that graph features are universally effective.

The graph-only detector's higher recall comes with a higher false-positive rate on some captures. The equal-weight hybrid does not consistently improve over either individual detector. In particular, averaging calibrated scores can suppress strong signals from one component when the other component assigns a lower score.

This experiment measures one Monday-to-Tuesday?Friday cross-day distribution shift. It is not evidence of broad real-world generalization, zero-day detection, or production readiness.

The complete protocol and output descriptions are in `docs/CIC_EVALUATION.md`. Machine-readable results are stored in `reports/cic_evaluation_corrected/`.

## 12. API and Dashboard

GHOSTNET exposes a FastAPI backend.

| Method | Endpoint | Description |
|---|---|---|
| GET | `/api/health` | API and model health |
| POST | `/api/analyze` | Upload and analyse a CSV |
| GET | `/dashboard/` | Access the dashboard |

The dashboard provides:

- Dataset upload.
- Detection summary.
- Normal and anomalous flow counts.
- Risk-priority information.
- Flow-level analysis.
- Explainability reports.

## 13. Testing and Quality Assurance

The project includes automated tests for:

- CSV inspection.
- Missing and invalid input handling.
- Hybrid detector behaviour.
- Graph feature validity and temporal ordering.
- CIC dataset validation and date parsing.
- CIC model evaluation and metrics.
- Explainability output.
- API health and dashboard routes.
- CSV upload validation.
- Adaptive analysis.

Run the complete test suite with:

```powershell
.\.venv\Scripts\python.exe -m pytest -q
```

Run static checks with:

```powershell
.\.venv\Scripts\ruff.exe check .
```

The corrected CIC evaluation was completed and its reports were written to `reports/cic_evaluation_corrected/`. The complete test suite and static checks should be rerun after documentation and code changes are finalized.

## 14. Limitations

1. Isolation Forest does not identify every attack type equally well.
2. Performance may change on different network environments and capture days.
3. An anomaly is not proof of malicious activity.
4. The UNSW-NB15 CSV files used here do not support endpoint graph evaluation.
5. Statistical feature deviations are not causal explanations.
6. Risk scores are not calibrated probabilities.
7. The frozen model requires its separately stored model artifact.
8. The current application analyses uploaded CSV files rather than performing live network packet capture.
9. The CIC experiment is one cross-day split and does not establish broad real-world generalization.
10. CIC attack classes vary considerably in sample count; very small classes produce unstable recall estimates.
11. The Monday calibration target does not guarantee the same false-positive rate on later captures.
12. The CIC research hybrid is an experimental equal-weight score and has not been established as superior.

## 15. Future Improvements

Potential future work includes:

- Evaluating graph analysis on additional datasets containing endpoint information.
- Measuring graph feature contribution across multiple chronological splits.
- Comparing additional anomaly detection algorithms.
- Improving detection of underrepresented attack categories.
- Studying score fusion and calibration methods using training-only validation.
- Measuring false-positive and detection trade-offs under distribution shift.
- Supporting larger datasets with optimized processing.
- Adding authorized live-network monitoring in a controlled environment.
- Improving investigation evidence and dashboard reporting.

## 16. Conclusion

GHOSTNET demonstrates a CPU-oriented approach to explainable network anomaly detection using Isolation Forest, endpoint graph analysis capabilities, risk ranking, and statistical investigation evidence.

The frozen UNSW-NB15 evaluation achieved an F1-score of 65.55% and ROC-AUC of 80.52%.

A separate CIC-IDS2017 cross-day experiment found that graph-only detection achieved the highest micro-averaged F1-score (83.28%) among the three tested research detectors, with a 7.06% false-positive rate. The hybrid detector did not consistently outperform the individual components, and attack-level performance varied substantially.

These experiments provide useful evidence about the potential and limitations of flow and temporal graph features. Further evaluation across independent datasets, environments, and chronological splits is necessary before making broader effectiveness claims.

---

**Project:** GHOSTNET
**Full name:** Graph-based Explainable Hybrid Outlier and Network Threat Detection
**Frozen model evaluation dataset:** UNSW-NB15
**Separate graph research evaluation:** CIC-IDS2017
**Implementation:** Python, FastAPI, Scikit-learn, NetworkX
**Execution target:** CPU-based environment
