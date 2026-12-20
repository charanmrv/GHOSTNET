"""Leakage-conscious CIC flow feature ablation."""

from __future__ import annotations

from dataclasses import dataclass

import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest
from sklearn.impute import SimpleImputer

from ghostnet.evaluation.cic_dataset import (
    numeric_flow_features,
    select_training_features,
)

COMMON_PORTS = (
    20, 21, 22, 23, 25, 53, 67, 68, 80, 110, 123,
    143, 443, 445, 993, 995, 1433, 3306, 3389, 4444, 8080,
)

VARIANTS = (
    "baseline",
    "protocol",
    "ports",
    "protocol_ports",
    "extended",
)


def _numeric(data: pd.DataFrame, name: str) -> pd.Series:
    if name not in data.columns:
        return pd.Series(np.nan, index=data.index, dtype=float)
    return pd.to_numeric(data[name], errors="coerce").astype(float)


def _protocol(data: pd.DataFrame) -> pd.DataFrame:
    values = _numeric(data, "Protocol")
    return pd.DataFrame({
        "protocol_tcp": values.eq(6).astype(float),
        "protocol_udp": values.eq(17).astype(float),
        "protocol_icmp": values.eq(1).astype(float),
        "protocol_other": (
            values.notna() & ~values.isin([1, 6, 17])
        ).astype(float),
        "protocol_missing": values.isna().astype(float),
    }, index=data.index)


def _port_class(values: pd.Series, prefix: str) -> pd.DataFrame:
    valid = values.between(1, 65535)
    return pd.DataFrame({
        f"{prefix}_invalid": (~valid).astype(float),
        f"{prefix}_well_known": (
            valid & values.between(1, 1023)
        ).astype(float),
        f"{prefix}_registered": (
            valid & values.between(1024, 49151)
        ).astype(float),
        f"{prefix}_dynamic": (
            valid & values.between(49152, 65535)
        ).astype(float),
    }, index=values.index)


def _ports(data: pd.DataFrame) -> pd.DataFrame:
    source = _numeric(data, "Source Port")
    destination = _numeric(data, "Destination Port")
    parts = [
        _port_class(source, "source_port"),
        _port_class(destination, "destination_port"),
    ]
    services = pd.DataFrame(index=data.index)
    for port in COMMON_PORTS:
        services[f"destination_service_{port}"] = (
            destination.eq(port).astype(float)
        )
    parts.append(services)
    return pd.concat(parts, axis=1)


def _tcp(data: pd.DataFrame) -> pd.DataFrame:
    names = (
        "SYN Flag Count", "ACK Flag Count", "RST Flag Count",
        "FIN Flag Count", "PSH Flag Count", "URG Flag Count",
    )
    flags = {
        name: _numeric(data, name).fillna(0).gt(0).astype(float)
        for name in names
    }
    syn, ack, rst, fin, psh, urg = (flags[name] for name in names)
    return pd.DataFrame({
        "tcp_syn_ack": syn * ack,
        "tcp_syn_rst": syn * rst,
        "tcp_syn_without_ack": syn * (1 - ack),
        "tcp_rst_without_ack": rst * (1 - ack),
        "tcp_fin_ack": fin * ack,
        "tcp_psh_ack": psh * ack,
        "tcp_urg_present": urg,
    }, index=data.index)


def build_variant_features(data: pd.DataFrame, variant: str) -> pd.DataFrame:
    """Create deterministic features without labels or endpoint identifiers."""
    if variant not in VARIANTS:
        raise ValueError(f"Unknown feature variant: {variant}")

    baseline = numeric_flow_features(data)
    if variant == "baseline":
        return baseline

    additions = []
    if variant in ("protocol", "protocol_ports", "extended"):
        additions.append(_protocol(data))
    if variant in ("ports", "protocol_ports", "extended"):
        additions.append(_ports(data))
    if variant == "extended":
        additions.append(_tcp(data))

    return pd.concat([baseline, *additions], axis=1)


@dataclass
class VariantDetector:
    name: str
    feature_names: tuple[str, ...]
    imputer: SimpleImputer
    model: IsolationForest
    threshold: float

    def predict(self, features: pd.DataFrame):
        aligned = features.reindex(columns=self.feature_names)
        aligned = aligned.replace([np.inf, -np.inf], np.nan)
        values = self.imputer.transform(aligned)
        scores = -self.model.decision_function(values)
        return scores, scores >= self.threshold


def fit_variant(
    name: str,
    training: pd.DataFrame,
    calibration: pd.DataFrame,
    *,
    n_estimators: int = 100,
    max_samples: int = 2048,
    random_state: int = 42,
    n_jobs: int = 4,
):
    """Fit on training only and calibrate on benign calibration data."""
    train_all = build_variant_features(training, name)
    columns = select_training_features(train_all)

    train = train_all.reindex(columns=columns)
    calibration_features = build_variant_features(
        calibration, name
    ).reindex(columns=columns)

    train = train.replace([np.inf, -np.inf], np.nan)
    calibration_features = calibration_features.replace(
        [np.inf, -np.inf], np.nan
    )

    imputer = SimpleImputer(strategy="median")
    train_values = imputer.fit_transform(train)
    calibration_values = imputer.transform(calibration_features)

    model = IsolationForest(
        n_estimators=n_estimators,
        max_samples=min(max_samples, len(train_values)),
        contamination="auto",
        random_state=random_state,
        n_jobs=n_jobs,
    )
    model.fit(train_values)

    calibration_scores = -model.decision_function(calibration_values)
    threshold = float(np.quantile(calibration_scores, 0.99))

    return VariantDetector(
        name, columns, imputer, model, threshold
    ), columns
