"""Leakage-conscious flow, temporal-graph, and hybrid CIC detectors."""

from __future__ import annotations

from dataclasses import dataclass

import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest
from sklearn.impute import SimpleImputer

from ghostnet.evaluation.cic_dataset import numeric_flow_features, select_training_features
from ghostnet.graph.temporal_features import extract_temporal_graph_features

HYBRID_WEIGHT_CONFIGS = (
    (0.90, 0.10),
    (0.75, 0.25),
    (0.50, 0.50),
    (0.25, 0.75),
    (0.10, 0.90),
)


def hybrid_detector_name(flow_weight: float, graph_weight: float) -> str:
    """Return a stable detector name for a flow/graph weight combination."""
    flow_percent = round(flow_weight * 100)
    graph_percent = round(graph_weight * 100)
    return f"hybrid_flow_{flow_percent:02d}_graph_{graph_percent:02d}"


@dataclass
class CalibratedDetector:
    """Isolation Forest plus an empirical benign calibration distribution."""

    name: str
    feature_names: tuple[str, ...]
    imputer: SimpleImputer
    model: IsolationForest
    calibration_scores: np.ndarray
    threshold: float

    def raw_scores(self, features: pd.DataFrame) -> np.ndarray:
        aligned = features.reindex(columns=self.feature_names)
        values = self.imputer.transform(aligned.replace([np.inf, -np.inf], np.nan))
        return -self.model.decision_function(values)

    def calibrated_scores(self, features: pd.DataFrame) -> np.ndarray:
        raw = self.raw_scores(features)
        return np.searchsorted(
            self.calibration_scores, raw, side="right"
        ).astype(np.float64) / max(len(self.calibration_scores), 1)

    def predict(self, features: pd.DataFrame) -> tuple[np.ndarray, np.ndarray]:
        scores = self.calibrated_scores(features)
        return scores, scores >= self.threshold


@dataclass
class CICModelSuite:
    """Flow, graph, and independently calibrated hybrid detectors."""

    flow: CalibratedDetector
    graph: CalibratedDetector
    hybrid_threshold: float
    hybrid_calibration_scores: np.ndarray
    hybrid_candidate_thresholds: dict[str, float]
    hybrid_candidate_weights: dict[str, tuple[float, float]]

    def score_all(
        self, flow_features: pd.DataFrame, graph_features: pd.DataFrame
    ) -> dict[str, tuple[np.ndarray, np.ndarray]]:
        """Score base detectors and all calibrated hybrid candidates."""
        flow_scores = self.flow.calibrated_scores(flow_features)
        graph_scores = self.graph.calibrated_scores(graph_features)

        hybrid_scores = (flow_scores + graph_scores) / 2.0
        results = {
            "flow_only": (flow_scores, flow_scores >= self.flow.threshold),
            "graph_only": (graph_scores, graph_scores >= self.graph.threshold),
            "hybrid": (
                hybrid_scores,
                hybrid_scores >= self.hybrid_threshold,
            ),
        }

        for name, (flow_weight, graph_weight) in self.hybrid_candidate_weights.items():
            scores = flow_weight * flow_scores + graph_weight * graph_scores
            threshold = self.hybrid_candidate_thresholds[name]
            results[name] = (scores, scores >= threshold)

        return results


def _fit_detector(
    name: str,
    training: pd.DataFrame,
    calibration: pd.DataFrame,
    *,
    n_estimators: int,
    max_samples: int,
    random_state: int,
    n_jobs: int,
) -> CalibratedDetector:
    names = tuple(training.columns)
    train_values = training.replace([np.inf, -np.inf], np.nan)
    calibration_values = calibration.reindex(columns=names).replace(
        [np.inf, -np.inf], np.nan
    )
    imputer = SimpleImputer(strategy="median")
    train_matrix = imputer.fit_transform(train_values)
    calibration_matrix = imputer.transform(calibration_values)

    model = IsolationForest(
        n_estimators=n_estimators,
        max_samples=min(max_samples, len(train_matrix)),
        contamination="auto",
        random_state=random_state,
        n_jobs=n_jobs,
    )
    model.fit(train_matrix)
    calibration_scores = -model.decision_function(calibration_matrix)
    calibration_scores = np.sort(calibration_scores.astype(np.float64))

    return CalibratedDetector(
        name=name,
        feature_names=names,
        imputer=imputer,
        model=model,
        calibration_scores=calibration_scores,
        threshold=0.99,
    )


def build_model_suite(
    monday_training: pd.DataFrame,
    monday_calibration: pd.DataFrame,
    *,
    n_estimators: int = 100,
    max_samples: int = 2048,
    random_state: int = 42,
    n_jobs: int = 4,
) -> tuple[CICModelSuite, tuple[str, ...]]:
    """Fit detectors once and calibrate all hybrids on benign Monday data."""
    train_flow_all = numeric_flow_features(monday_training)
    selected_flow = select_training_features(train_flow_all)
    calibration_flow = numeric_flow_features(
        monday_calibration, selected_flow
    ).reindex(columns=selected_flow)
    train_flow = train_flow_all.reindex(columns=selected_flow)

    # Each capture is evaluated with fresh graph history. Match that
    # initialization when constructing the benign calibration distribution.
    train_graph = extract_temporal_graph_features(
        monday_training.reset_index(drop=True)
    )
    calibration_graph = extract_temporal_graph_features(
        monday_calibration.reset_index(drop=True)
    )

    flow_model = _fit_detector(
        "flow_only", train_flow, calibration_flow,
        n_estimators=n_estimators, max_samples=max_samples,
        random_state=random_state, n_jobs=n_jobs,
    )
    graph_model = _fit_detector(
        "graph_only", train_graph, calibration_graph,
        n_estimators=n_estimators, max_samples=max_samples,
        random_state=random_state, n_jobs=n_jobs,
    )

    flow_cal = flow_model.calibrated_scores(calibration_flow)
    graph_cal = graph_model.calibrated_scores(calibration_graph)

    candidate_weights: dict[str, tuple[float, float]] = {}
    candidate_thresholds: dict[str, float] = {}
    for flow_weight, graph_weight in HYBRID_WEIGHT_CONFIGS:
        name = hybrid_detector_name(flow_weight, graph_weight)
        calibration_scores = (
            flow_weight * flow_cal + graph_weight * graph_cal
        )
        candidate_weights[name] = (flow_weight, graph_weight)
        candidate_thresholds[name] = float(
            np.quantile(calibration_scores, 0.99)
        )

    # Preserve the original equal-weight calibration fields for compatibility.
    hybrid_cal = np.sort((flow_cal + graph_cal) / 2.0)
    hybrid_threshold = float(np.quantile(hybrid_cal, 0.99))

    suite = CICModelSuite(
        flow=flow_model,
        graph=graph_model,
        hybrid_threshold=hybrid_threshold,
        hybrid_calibration_scores=hybrid_cal,
        hybrid_candidate_thresholds=candidate_thresholds,
        hybrid_candidate_weights=candidate_weights,
    )
    return suite, selected_flow


def prepare_capture_features(
    data: pd.DataFrame, flow_columns: tuple[str, ...]
) -> tuple[pd.DataFrame, pd.DataFrame]:
    """Create flow and causal graph features for one already-sorted capture."""
    flow = numeric_flow_features(data, flow_columns).reindex(columns=flow_columns)
    graph = extract_temporal_graph_features(data)
    return flow, graph
