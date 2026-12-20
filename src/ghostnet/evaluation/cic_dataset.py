"""CIC-IDS2017 loading, validation, and leakage-safe feature preparation."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

import numpy as np
import pandas as pd

REQUIRED_COLUMNS = ("Source IP", "Destination IP", "Timestamp", "Label")
EXCLUDED_COLUMNS = {
    "flow id",
    "source ip",
    "destination ip",
    "timestamp",
    "label",
    "source port",
    "destination port",
    "protocol",
    "class",
    "attack",
    "attack_type",
}


@dataclass(frozen=True)
class MondaySplit:
    training: pd.DataFrame
    calibration: pd.DataFrame
    training_end: str
    calibration_start: str


def validate_capture(data: pd.DataFrame, source: str = "<dataframe>") -> None:
    """Validate the minimum columns required for CIC flow and graph evaluation."""
    missing = [column for column in REQUIRED_COLUMNS if column not in data.columns]
    if missing:
        raise ValueError(f"{source} is missing required CIC columns: {missing}")
    if data.empty:
        raise ValueError(f"{source} contains no flow records.")
    if data["Label"].isna().any():
        raise ValueError(f"{source} contains missing labels.")
    if data["Timestamp"].isna().all():
        raise ValueError(f"{source} contains no parseable timestamps.")


def load_capture(path: str | Path) -> pd.DataFrame:
    """Load one cleaned capture; callers should release it before loading another."""
    capture_path = Path(path)
    if not capture_path.is_file():
        raise FileNotFoundError(f"CIC capture not found: {capture_path}")

    data = pd.read_csv(capture_path, low_memory=False)
    data.columns = [str(column).strip() for column in data.columns]
    validate_capture(data, str(capture_path))

    data["Timestamp"] = pd.to_datetime(
        data["Timestamp"], errors="coerce", format="mixed", dayfirst=True
    )
    data = data.loc[data["Timestamp"].notna()].copy()
    if data.empty:
        raise ValueError(f"{capture_path} has no rows with valid timestamps.")

    # A stable sort preserves original order for simultaneous observations.
    data = data.sort_values("Timestamp", kind="mergesort").reset_index(drop=True)
    data["Label"] = data["Label"].astype(str).str.strip()
    return data


def split_monday(
    data: pd.DataFrame, training_fraction: float = 0.70
) -> MondaySplit:
    """Chronologically split benign Monday traffic into fit and calibration sets."""
    if not 0.5 <= training_fraction < 1.0:
        raise ValueError("training_fraction must be in [0.5, 1.0).")
    validate_capture(data, "Monday capture")

    labels = data["Label"].astype(str).str.strip().str.upper()
    if not labels.eq("BENIGN").all():
        unexpected = sorted(labels.loc[~labels.eq("BENIGN")].unique().tolist())
        raise ValueError(
            "Monday training capture must be benign-only; found labels: "
            f"{unexpected[:10]}"
        )

    ordered = data.sort_values("Timestamp", kind="mergesort").reset_index(drop=True)
    split_at = int(len(ordered) * training_fraction)
    if split_at < 2 or len(ordered) - split_at < 2:
        raise ValueError("Monday capture is too small for a chronological split.")

    training = ordered.iloc[:split_at].copy()
    calibration = ordered.iloc[split_at:].copy()
    return MondaySplit(
        training=training,
        calibration=calibration,
        training_end=str(training["Timestamp"].iloc[-1]),
        calibration_start=str(calibration["Timestamp"].iloc[0]),
    )


def numeric_flow_features(
    data: pd.DataFrame,
    columns: tuple[str, ...] | list[str] | None = None,
) -> pd.DataFrame:
    """Convert eligible numeric flow fields, excluding identifiers and labels."""
    selected = list(columns) if columns is not None else [
        column for column in data.columns
        if column.strip().lower() not in EXCLUDED_COLUMNS
    ]
    result: dict[str, pd.Series] = {}
    for column in selected:
        if column not in data.columns:
            continue
        values = pd.to_numeric(data[column], errors="coerce")
        if values.notna().any():
            result[column] = values.replace([np.inf, -np.inf], np.nan)
    if not result:
        raise ValueError("No usable numeric CIC flow features were found.")
    return pd.DataFrame(result, index=data.index, dtype=np.float64)


def select_training_features(
    training_features: pd.DataFrame,
) -> tuple[str, ...]:
    """Select non-empty, non-constant, non-duplicate features using training only."""
    selected: list[str] = []
    fingerprints: dict[tuple[int, int], list[str]] = {}

    for column in training_features.columns:
        values = training_features[column].to_numpy(dtype=np.float64, copy=False)
        finite = values[np.isfinite(values)]
        if finite.size == 0 or np.nanmin(finite) == np.nanmax(finite):
            continue

        # Hash a normalized representation, then verify equality to avoid
        # relying on hashes as proof of duplicate columns.
        normalized = pd.Series(values).fillna(np.nan).astype("float64")
        fingerprint = (
            int(pd.util.hash_pandas_object(normalized, index=False).sum()),
            len(normalized),
        )
        duplicates = fingerprints.get(fingerprint, [])
        is_duplicate = any(
            np.array_equal(
                training_features[previous].to_numpy(dtype=np.float64),
                values,
                equal_nan=True,
            )
            for previous in duplicates
        )
        if not is_duplicate:
            selected.append(column)
            fingerprints.setdefault(fingerprint, []).append(column)

    if not selected:
        raise ValueError("No variable numeric flow features remain after training-only selection.")
    return tuple(selected)
