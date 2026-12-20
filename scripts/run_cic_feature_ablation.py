"""Sequential CIC-IDS2017 flow feature ablation."""

from __future__ import annotations

import argparse
import gc
import json
import os
import sys
from pathlib import Path

import pandas as pd

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from ghostnet.evaluation.cic_dataset import load_capture, split_monday
from ghostnet.evaluation.cic_feature_ablation import (
    VARIANTS,
    build_variant_features,
    fit_variant,
)
from ghostnet.evaluation.metrics import binary_metrics, per_attack_recall

CAPTURES = (
    ("Tuesday", "Tuesday-WorkingHours.pcap_ISCX-clean.csv"),
    ("Wednesday", "Wednesday-workingHours.pcap_ISCX-clean.csv"),
    ("Thursday_Infiltration",
     "Thursday-WorkingHours-Afternoon-Infilteration.pcap_ISCX-clean.csv"),
    ("Thursday_WebAttacks", "Thursday-WebAttacks-clean.csv"),
    ("Friday_PortScan",
     "Friday-WorkingHours-Afternoon-PortScan.pcap_ISCX-clean.csv"),
    ("Friday_DDoS",
     "Friday-WorkingHours-Afternoon-DDos.pcap_ISCX-clean.csv"),
    ("Friday_Morning",
     "Friday-WorkingHours-Morning.pcap_ISCX-clean.csv"),
)


def run_evaluation(
    data_dir: Path,
    output_dir: Path,
    *,
    n_estimators: int = 100,
    max_samples: int = 2048,
    n_jobs: int = 4,
):
    monday_path = data_dir / "Monday-WorkingHours.pcap_ISCX-clean.csv"
    print(f"Loading {monday_path.name}", flush=True)

    monday = load_capture(monday_path)
    split = split_monday(monday)

    detectors = {}
    metadata_variants = {}

    for variant in VARIANTS:
        print(f"Fitting {variant}...", flush=True)
        detector, columns = fit_variant(
            variant,
            split.training,
            split.calibration,
            n_estimators=n_estimators,
            max_samples=max_samples,
            n_jobs=n_jobs,
        )
        detectors[variant] = detector
        metadata_variants[variant] = {
            "feature_count": len(columns),
            "features": list(columns),
            "threshold": detector.threshold,
            "calibration": "Monday benign 99th percentile",
        }

    metadata = {
        "training_capture": monday_path.name,
        "training_rows": len(split.training),
        "calibration_rows": len(split.calibration),
        "training_end": split.training_end,
        "calibration_start": split.calibration_start,
        "timestamp_interpretation": "day-first",
        "n_estimators": n_estimators,
        "max_samples": max_samples,
        "random_state": 42,
        "variants": metadata_variants,
        "leakage_controls": [
            "No Flow ID, IP address, timestamp or label as model features.",
            "No raw port or protocol magnitudes.",
            "Feature selection and imputation fitted on Monday training only.",
            "Held-out labels used only for final metrics.",
        ],
        "calibration_warning": (
            "The 1% target applies to Monday calibration, not future captures."
        ),
    }

    del monday, split
    gc.collect()

    capture_rows = []
    attack_rows = []

    for capture_name, filename in CAPTURES:
        print(f"Evaluating {capture_name}: {filename}", flush=True)
        data = load_capture(data_dir / filename)
        labels = data["Label"].astype(str).str.strip()
        y_true = labels.str.upper().ne("BENIGN").to_numpy(dtype="int8")

        for variant, detector in detectors.items():
            features = build_variant_features(data, variant)
            scores, predictions = detector.predict(features)

            capture_rows.append({
                "capture": capture_name,
                "variant": variant,
                "feature_count": len(detector.feature_names),
                **binary_metrics(y_true, scores, predictions),
            })

            for row in per_attack_recall(labels, predictions):
                attack_rows.append({
                    "capture": capture_name,
                    "variant": variant,
                    **row,
                })

            del features, scores, predictions

        print(
            f"  rows={len(data):,}, attacks={int(y_true.sum()):,}, "
            f"variants={len(detectors)}",
            flush=True,
        )
        del data, labels, y_true
        gc.collect()

    output_dir.mkdir(parents=True, exist_ok=True)
    pd.DataFrame(capture_rows).to_csv(
        output_dir / "capture_metrics.csv", index=False
    )
    pd.DataFrame(attack_rows).to_csv(
        output_dir / "per_attack_recall.csv", index=False
    )

    payload = {
        "experiment": "GHOSTNET CIC-IDS2017 flow feature ablation",
        "metadata": metadata,
        "capture_metrics": capture_rows,
        "per_attack_recall": attack_rows,
        "limitations": [
            "Monday is benign-only and used for fitting and calibration.",
            "This measures cross-day distribution shift, not broad real-world generalization.",
            "Anomaly detections are investigation signals, not proof of attacks.",
            "Rare attack classes require cautious interpretation.",
            "Held-out labels are not used for model selection.",
        ],
    }
    with (output_dir / "evaluation_summary.json").open(
        "w", encoding="utf-8"
    ) as file:
        json.dump(payload, file, indent=2, allow_nan=False)

    print(f"Reports written to: {output_dir}", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--data-dir", type=Path,
        default=Path("data/processed/CIC-IDS2017"),
    )
    parser.add_argument(
        "--output-dir", type=Path,
        default=Path("reports/CIC-IDS2017-feature-ablation-20261215"),
    )
    parser.add_argument("--n-estimators", type=int, default=100)
    parser.add_argument("--max-samples", type=int, default=2048)
    parser.add_argument(
        "--n-jobs", type=int, default=min(4, os.cpu_count() or 1)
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
