# CIC-IDS2017 Cross-Day Evaluation

## Purpose

This research pipeline compares three unsupervised detectors on cleaned CIC-IDS2017 flow captures:

1. **Flow-only:** Isolation Forest over numeric flow statistics.
2. **Graph-only:** Isolation Forest over ten causal temporal graph features.
3. **Hybrid:** Equal-weight mean of flow and graph scores after independent benign calibration.

The pipeline is separate from the FastAPI application and the frozen UNSW-NB15 model. It does not retrain or replace the production API model.

## Dataset and split protocol

The cleaned CIC-IDS2017 data contains eight captures:

| Capture | Rows | Attack-labelled flows |
|---|---:|---:|
| Monday | 529,918 | 0 |
| Tuesday | 445,909 | 13,835 |
| Wednesday | 692,703 | 252,672 |
| Thursday Infiltration | 288,602 | 36 |
| Thursday WebAttacks | 170,366 | 2,180 |
| Friday PortScan | 286,467 | 158,930 |
| Friday DDoS | 225,745 | 128,027 |
| Friday Morning | 191,033 | 1,966 |

CIC timestamps use the day-first `DD/MM/YYYY` convention. Monday is benign-only, is sorted chronologically, and is split into the first 70% for model fitting (370,942 rows) and the final 30% for calibration (158,976 rows).

Tuesday, Wednesday, Thursday, and Friday are held out. Thursday's Infiltration and WebAttacks captures remain separate. Friday's captures are processed in timestamp order: PortScan, DDoS, then Morning.

The seven test captures contain 2,300,825 flows, including 557,646 attack-labelled flows.

Each test capture is loaded and processed separately. Graph history resets at each capture boundary.

## Temporal graph features

The temporal graph extractor uses a five-minute rolling history. Each flow is scored using only strictly earlier flows in the same capture. Flows sharing a timestamp are scored as one simultaneous group before any of them update history.

The ten graph features represent:

- Prior outgoing and incoming endpoint activity.
- Prior unique destination and source peers.
- Prior directed edge frequency.
- Whether the reverse edge has been observed.
- New destination and source peer behaviour.

Invalid endpoints or timestamps produce zero-valued graph features and do not update graph history.

## Leakage controls

The following fields are excluded from model inputs:

- Flow ID
- Source IP and Destination IP
- Timestamp
- Label
- Source Port and Destination Port
- Protocol

Numeric feature selection, duplicate and constant-column removal, median imputation, model fitting, and score calibration are fitted using Monday training data only.

The Monday calibration distribution converts raw Isolation Forest scores to empirical percentiles. Flow-only and graph-only thresholds target the 99th percentile. The hybrid score is the equal-weight mean of the two calibrated percentiles, with its own 99th-percentile Monday calibration threshold.

A 99th-percentile calibration threshold targets a nominal 1% calibration exceedance rate. It does not guarantee a 1% false-positive rate on later captures.

## Model configuration

| Parameter | Value |
|---|---:|
| Algorithm | Isolation Forest |
| Estimators | 100 |
| Maximum samples | 2,048 |
| Random state | 42 |
| Parallel jobs in corrected run | 2 |
| Calibration percentile | 99th |
| Hybrid flow weight | 0.5 |
| Hybrid graph weight | 0.5 |

## Aggregate results

Metrics below are micro-averaged across all seven held-out captures. Confusion-matrix counts are summed before calculating precision, recall, F1, and false-positive rate.

| Detector | Precision | Recall | F1-score | False-positive rate |
|---|---:|---:|---:|---:|
| Flow-only | 80.27% | 30.34% | 44.04% | 2.39% |
| Graph-only | 79.77% | 87.10% | 83.28% | 7.06% |
| Hybrid | 82.50% | 45.15% | 58.36% | 3.06% |

Graph-only achieved the highest aggregate recall and F1-score, while also producing the highest aggregate false-positive rate. Hybrid achieved the highest aggregate precision but did not consistently improve on either individual detector.

These metrics are influenced by the size and class composition of each capture. They do not imply equal performance across days or attack categories.

## Selected capture-level results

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

## Attack-level observations

- **PortScan:** Graph-only detected 137,623 of 158,930 flows (86.59% recall). Flow-only detected 38, and hybrid detected 1,214.
- **DDoS:** Graph-only detected 125,589 of 128,027 flows (98.10% recall), with a 31.04% false-positive rate on that capture.
- **Wednesday DoS:** Graph-only recall was 92.25% for DoS Hulk and 81.99% for DoS GoldenEye, but it detected none of the 5,796 DoS slowloris flows.
- **Tuesday brute force:** All three detectors had effectively zero recall on FTP-Patator and SSH-Patator.
- **Thursday WebAttacks:** None of the graph-only or hybrid detections identified the 2,180 attack-labelled flows.
- **Friday Bot:** Recall was low for all three detectors.
- **Thursday Infiltration:** The capture contains only 36 attack-labelled flows. Recall estimates are highly sensitive to a small number of detections.

## Interpretation

The results indicate that temporal graph behaviour can provide useful signals for some attack patterns, particularly the tested PortScan and DDoS traffic. They do not establish that graph features are universally effective.

Graph-only's higher recall comes with a higher false-positive rate on some captures. The equal-weight hybrid does not consistently improve over either individual detector. Averaging calibrated scores can suppress strong signals from one component when the other component assigns a lower score.

This experiment measures one Monday-to-Tuesday?Friday cross-day distribution shift. It is not evidence of broad real-world generalization, zero-day detection, or production readiness. An anomaly detection is an investigation signal, not proof of malicious activity.

## Outputs

The corrected evaluation writes:

- `capture_metrics.csv`: binary benign-versus-attack metrics for each capture and detector.
- `per_attack_recall.csv`: sample counts and recall for every attack label present in each capture.
- `evaluation_summary.json`: configuration, feature schema, results, and limitations.

Corrected results are stored in `reports/cic_evaluation_corrected/`. The earlier `reports/cic_evaluation/` directory is retained as the output of the run made before the timestamp parsing correction and should not be used as the final evaluation.

## Run

From the repository root in PowerShell:

```powershell
.\.venv\Scripts\python.exe scripts\run_cic_evaluation.py `
    --data-dir data\processed\CIC-IDS2017 `
    --output-dir reports\cic_evaluation_corrected `
    --n-estimators 100 `
    --max-samples 2048 `
    --n-jobs 2
```

The corrected run uses two parallel jobs to limit resource pressure. Adjust this setting according to available memory.

## Limitations

1. Monday is benign-only and is used for fitting and calibration.
2. The experiment measures one cross-day distribution shift, not broad real-world generalization.
3. A calibration target on Monday does not guarantee the same false-positive rate on later days.
4. Attack prevalence and capture composition differ substantially across days.
5. Rare attack classes have small sample sizes; interpret their recall cautiously.
6. Graph history resets at each capture boundary, so the experiment does not model continuity across capture files.
7. Anomaly detections are investigation signals, not proof of malicious activity.
8. The hybrid is an equal-weight experimental score and is not assumed to outperform either component.
9. These research results do not validate or replace the separate FastAPI application detector.
