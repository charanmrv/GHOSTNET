"""Run the reproducible, sequential CIC-IDS2017 evaluation."""

from __future__ import annotations

import argparse
import gc
import os
import sys
from pathlib import Path

import numpy as np

# Allow direct execution from the repository without requiring an editable install.
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from ghostnet.evaluation.cic_dataset import load_capture, split_monday
from ghostnet.evaluation.cic_models import (
    HYBRID_WEIGHT_CONFIGS,
    build_model_suite,
    hybrid_detector_name,
    prepare_capture_features,
)
from ghostnet.evaluation.metrics import binary_metrics, per_attack_recall, write_reports

CAPTURES = (
    ("Tuesday", "Tuesday-WorkingHours.pcap_ISCX-clean.csv"),
    ("Wednesday", "Wednesday-workingHours.pcap_ISCX-clean.csv"),
    (
        "Thursday_Infiltration",
        "Thursday-WorkingHours-Afternoon-Infilteration.pcap_ISCX-clean.csv",
    ),
    ("Thursday_WebAttacks", "Thursday-WebAttacks-clean.csv"),
    # Friday order follows the actual capture timestamps, not filename order.
    ("Friday_PortScan", "Friday-WorkingHours-Afternoon-PortScan.pcap_ISCX-clean.csv"),
    ("Friday_DDoS", "Friday-WorkingHours-Afternoon-DDos.pcap_ISCX-clean.csv"),
    ("Friday_Morning", "Friday-WorkingHours-Morning.pcap_ISCX-clean.csv"),
)


def run_evaluation(
    data_dir: Path,
    output_dir: Path,
    *,
    n_estimators: int = 100,
    max_samples: int = 2048,
    n_jobs: int = 4,
) -> None:
    """Fit on Monday and evaluate each held-out capture sequentially."""
    monday_path = data_dir / "Monday-WorkingHours.pcap_ISCX-clean.csv"
    print(f"Loading training capture: {monday_path.name}", flush=True)
    monday = load_capture(monday_path)
    split = split_monday(monday)
    suite, flow_columns = build_model_suite(
        split.training,
        split.calibration,
        n_estimators=n_estimators,
        max_samples=max_samples,
        n_jobs=n_jobs,
    )

    candidate_metadata = {}
    for flow_weight, graph_weight in HYBRID_WEIGHT_CONFIGS:
        name = hybrid_detector_name(flow_weight, graph_weight)
        candidate_metadata[name] = {
            "flow_weight": flow_weight,
            "graph_weight": graph_weight,
            "threshold_calibration": "99th percentile of Monday benign calibration scores",
        }

    metadata = {
        "training_capture": monday_path.name,
        "timestamp_interpretation": "day-first (DD/MM/YYYY)",
        "training_rows": len(split.training),
        "calibration_rows": len(split.calibration),
        "training_end": split.training_end,
        "calibration_start": split.calibration_start,
        "flow_features": list(flow_columns),
        "graph_features": 10,
        "n_estimators": n_estimators,
        "max_samples": max_samples,
        "calibration_target_false_positive_rate": 0.01,
        "hybrid_weights": {"flow": 0.5, "graph": 0.5},
        "hybrid_weight_experiment": {
            "candidates": candidate_metadata,
            "selection_policy": (
                "All candidates are reported. Held-out capture labels are not "
                "used to select weights."
            ),
            "models_fitted_once": True,
        },
        "excluded_inputs": [
            "Flow ID", "Source IP", "Destination IP", "Timestamp", "Label",
            "Source Port", "Destination Port", "Protocol",
        ],
    }

    del monday, split
    gc.collect()

    capture_rows: list[dict] = []
    attack_rows: list[dict] = []
    for capture_name, file_name in CAPTURES:
        path = data_dir / file_name
        print(f"Evaluating {capture_name}: {file_name}", flush=True)
        data = load_capture(path)
        flow_features, graph_features = prepare_capture_features(data, flow_columns)
        labels = data["Label"].astype(str).str.strip()
        y_true = labels.str.upper().ne("BENIGN").to_numpy(dtype=np.int8)
        scored = suite.score_all(flow_features, graph_features)

        for detector_name, (scores, predictions) in scored.items():
            metrics = binary_metrics(y_true, scores, predictions)
            capture_rows.append({
                "capture": capture_name,
                "detector": detector_name,
                **metrics,
            })
            for row in per_attack_recall(labels, predictions):
                attack_rows.append({
                    "capture": capture_name,
                    "detector": detector_name,
                    **row,
                })

        print(
            f"  rows={len(data):,}, attacks={int(y_true.sum()):,}, "
            f"labels={labels.nunique()}, detectors={len(scored)}",
            flush=True,
        )
        del data, flow_features, graph_features, labels, y_true, scored
        gc.collect()

    write_reports(output_dir, capture_rows, attack_rows, metadata)
    print(f"Reports written to: {output_dir}", flush=True)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--data-dir",
        type=Path,
        default=Path("data/processed/CIC-IDS2017"),
    )
    parser.add_argument(
        "--output-dir",
        type=Path,
        default=Path("reports/CIC-IDS2017"),
    )
    parser.add_argument("--n-estimators", type=int, default=100)
    parser.add_argument("--max-samples", type=int, default=2048)
    parser.add_argument(
        "--n-jobs",
        type=int,
        default=min(4, os.cpu_count() or 1),
    )
    args = parser.parse_args()
    run_evaluation(
        args.data_dir,
        args.output_dir,
        n_estimators=args.n_estimators,
        max_samples=args.max_samples,
        n_jobs=args.n_jobs,
    )


if __name__ == "__main__":
    main()
