# GHOSTNET CIC-IDS2017 Feature Ablation

## Objective

Test whether protocol, service-port and TCP flag features improve flow-only
anomaly detection beyond the existing numeric-flow baseline.

## Variants

- baseline: existing numeric flow features
- protocol: TCP, UDP, ICMP, other and missing indicators
- ports: source/destination port classes and fixed common destination services
- protocol_ports: protocol and port features together
- extended: combined features plus TCP flag interactions

Raw IP addresses, Flow ID, timestamps, labels, raw ports and raw protocol
magnitudes are excluded from model inputs.

## Method

Monday benign traffic is chronologically split 70/30. Each variant has its
own training-only feature selection, median imputation, Isolation Forest and
99th-percentile benign calibration threshold. The seven held-out captures
are evaluated sequentially. Held-out labels are used only for final metrics.

The calibration target is measured on Monday calibration data. It does not
guarantee a 1% false-positive rate on later captures.

## Run

```powershell
.\.venv\Scripts\python.exe -m pytest tests\test_cic_feature_ablation.py -q
.\.venv\Scripts\python.exe scripts\run_cic_feature_ablation.py
```

Reports: capture_metrics.csv, per_attack_recall.csv,
evaluation_summary.json.
