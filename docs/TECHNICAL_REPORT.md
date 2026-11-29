# GHOSTNET — Technical Report

## 1. Abstract

GHOSTNET (Graph-based Explainable Hybrid Outlier and Network Threat Detection) is a CPU-oriented network anomaly detection platform designed to identify unusual network-flow behaviour and support defensive investigation.

The system combines CSV-based network-flow ingestion, Isolation Forest anomaly detection, graph-based endpoint analysis where endpoint data is available, hybrid risk scoring, and evidence-based explanations.

The current frozen machine-learning model was trained and evaluated using the UNSW-NB15 dataset.

## 2. Objectives

The main objectives are:

1. Inspect and process network-flow CSV datasets.
2. Identify anomalous network flows using unsupervised machine learning.
3. Analyse relationships between network endpoints when source and destination information is available.
4. Produce risk rankings to prioritize suspicious flows.
5. Generate understandable investigation evidence.
6. Provide an API and dashboard for interactive analysis.
7. Evaluate detection performance using a held-out test dataset.

## 3. System Architecture

The main processing pipeline is:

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

The graph stage requires source and destination endpoint information. The UNSW-NB15 CSV files used in the current evaluation do not contain those endpoint columns, so graph-based endpoint analysis is not evaluated in the reported experiment.

## 4. Technology Stack

| Component | Technology |
|---|---|
| Programming language | Python 3.13 |
| Data processing | Pandas, NumPy |
| Machine learning | Scikit-learn |
| Anomaly detection | Isolation Forest |
| Graph analysis | NetworkX |
| API | FastAPI |
| Dashboard | HTML, CSS, JavaScript |
| Testing | Pytest |
| Code quality | Ruff |
| Model persistence | Joblib |

The implementation is designed to run on a CPU without requiring a dedicated GPU.

## 5. Dataset

### UNSW-NB15

The UNSW-NB15 network intrusion detection dataset was used for model development and evaluation.

The supplied files contain:

- Training records: 175,341
- Testing records: 82,332
- Total records: 257,673
- Input columns: 45

The dataset contains normal network traffic and multiple attack categories, including:

- Generic
- Exploits
- Fuzzers
- DoS
- Reconnaissance
- Analysis
- Backdoor
- Shellcode
- Worms

The dataset contains numerical and categorical network-flow attributes.

### Dataset limitation

The supplied CSV files do not contain source and destination IP addresses. Consequently, endpoint graph construction and graph-based detection cannot be independently evaluated using these files.

## 6. Machine Learning Methodology

### 6.1 Feature preparation

The model uses numerical and categorical network-flow attributes.

Preprocessing includes:

- Median imputation for missing numerical values.
- Most-frequent imputation for categorical values.
- One-hot encoding for categorical features.

The preprocessing pipeline is fitted using training data and reused during evaluation.

### 6.2 Isolation Forest

Isolation Forest is an unsupervised anomaly detection algorithm.

It isolates observations through randomized feature selection and splitting. Observations that are easier to isolate receive more anomalous scores.

The final model configuration:

| Parameter | Value |
|---|---:|
| Algorithm | Isolation Forest |
| Number of estimators | 100 |
| Maximum samples | 2,048 |
| Random state | 42 |
| Parallel jobs | -1 |
| Threshold percentile | 90 |

### 6.3 Threshold selection

The training dataset was divided into development and validation subsets.

Normal development records were further divided into model-fitting and calibration subsets.

The anomaly threshold was selected using the 90th percentile of anomaly scores from normal calibration records.

The untouched test dataset was reserved for final evaluation and was not used to select the final configuration.

Final threshold:

`-0.05393582752845392`

## 7. Final Evaluation Results

The frozen model was evaluated on the untouched UNSW-NB15 test dataset.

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

## 8. Attack Category Analysis

Detection results by attack category:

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

The model performs particularly well on the Generic category but has substantially lower detection rates for several other attack categories.

This demonstrates that overall performance metrics can hide differences between attack types.

## 9. Explainability

GHOSTNET provides investigation information for suspicious network flows.

The explanation module identifies numerical features that deviate from dataset-level statistical baselines.

Evidence ranking uses robust deviation measures based on the median and median absolute deviation, with a standard-deviation fallback.

The investigation output includes:

- Source and destination information when available.
- Risk score and priority.
- Anomaly score.
- Graph score.
- Unusual feature evidence.
- Defensive investigation recommendations.
- Limitations of the analysis.

These explanations identify statistical deviations. They do not establish causal reasons for an attack.

## 10. Hybrid Risk Analysis

The adaptive detection pipeline supports anomaly scoring and endpoint-degree-based graph scoring when source and destination columns are available.

The current UNSW-NB15 frozen-model evaluation does not include endpoint graph information.

For that evaluation:

- Graph score is set to zero.
- The frozen model's anomaly score drives the risk ranking.
- Risk scores are ranking indicators, not calibrated probabilities.

The graph component requires evaluation on a separate dataset containing endpoint information before its independent contribution can be claimed.

## 11. API and Dashboard

GHOSTNET exposes a FastAPI backend.

Main endpoints:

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

## 12. Testing and Quality Assurance

The project includes automated tests for:

- CSV inspection.
- Missing and invalid input handling.
- Hybrid detector behaviour.
- Graph score validity.
- Explainability output.
- API health and dashboard routes.
- CSV upload validation.
- Adaptive analysis.

Latest recorded test result:

**18 tests passed.**

Ruff static checks also passed after the API lint fixes.

The frozen-model integration was additionally tested against the UNSW-NB15 test CSV.

## 13. Limitations

1. Isolation Forest does not identify every attack type equally well.
2. The model's performance may change on different network environments.
3. An anomaly is not proof of malicious activity.
4. The current UNSW-NB15 CSV files do not support endpoint graph evaluation.
5. Statistical feature deviations are not causal explanations.
6. Risk scores are not calibrated probabilities.
7. The frozen model requires its separately stored model artifact.
8. The current system analyses uploaded CSV files rather than performing live network packet capture.

## 14. Future Improvements

Potential future work includes:

- Evaluating graph analysis on a dataset containing source and destination IP addresses.
- Measuring the independent contribution of graph features.
- Comparing additional anomaly detection algorithms.
- Improving detection of underrepresented attack categories.
- Adding calibrated risk estimates where appropriate.
- Supporting larger datasets with optimized processing.
- Adding authorized live-network monitoring in a controlled environment.
- Improving investigation evidence and dashboard reporting.

## 15. Conclusion

GHOSTNET demonstrates a CPU-oriented approach to explainable network anomaly detection using Isolation Forest, endpoint graph analysis capabilities, hybrid risk ranking, and statistical investigation evidence.

The final UNSW-NB15 evaluation achieved an F1-score of 65.55% and ROC-AUC of 80.52%.

The evaluation also highlights important limitations, particularly uneven attack-category detection and the lack of endpoint information for graph validation.

Further experiments on endpoint-rich datasets are necessary to establish the contribution and effectiveness of the graph component.

---

**Project:** GHOSTNET
**Full name:** Graph-based Explainable Hybrid Outlier and Network Threat Detection
**Evaluation dataset:** UNSW-NB15
**Implementation:** Python, FastAPI, Scikit-learn, NetworkX
**Execution target:** CPU-based environment
