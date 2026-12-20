
"""Explainable graph features for network-flow analysis."""

from __future__ import annotations

import ipaddress

import networkx as nx
import numpy as np
import pandas as pd


def _normalize_endpoint(value: object) -> str | None:
    """Normalize a valid IP address; reject missing or invalid endpoints."""
    if pd.isna(value):
        return None

    try:
        return str(ipaddress.ip_address(str(value).strip()))
    except ValueError:
        return None


def extract_graph_features(
    data: pd.DataFrame,
    source_col: str = "src_ip",
    destination_col: str = "dst_ip",
) -> pd.DataFrame:
    """Extract per-flow structural features from directed network traffic.

    Features describe observed communication patterns, not confirmed attacks.
    Rows without valid endpoint pairs receive zero-valued graph features.
    """
    feature_names = [
        "src_out_degree",
        "src_in_degree",
        "dst_out_degree",
        "dst_in_degree",
        "src_unique_peers",
        "dst_unique_peers",
        "src_peer_ratio",
        "dst_peer_ratio",
        "reciprocal_communication",
        "edge_frequency",
    ]

    if source_col not in data.columns or destination_col not in data.columns:
        return pd.DataFrame(
            0.0, index=data.index, columns=feature_names
        )

    sources = data[source_col].map(_normalize_endpoint)
    destinations = data[destination_col].map(_normalize_endpoint)

    graph = nx.DiGraph()
    edge_counts: dict[tuple[str, str], int] = {}

    for source, destination in zip(sources, destinations):
        if source is None or destination is None:
            continue

        graph.add_edge(source, destination)
        edge = (source, destination)
        edge_counts[edge] = edge_counts.get(edge, 0) + 1

    if graph.number_of_nodes() == 0:
        return pd.DataFrame(
            0.0, index=data.index, columns=feature_names
        )

    in_degree = dict(graph.in_degree())
    out_degree = dict(graph.out_degree())

    unique_peers = {
        node: len(set(graph.predecessors(node)) | set(graph.successors(node)))
        for node in graph.nodes
    }

    max_peers = max(unique_peers.values(), default=1)

    rows = []
    for source, destination in zip(sources, destinations):
        if source is None or destination is None:
            rows.append(dict.fromkeys(feature_names, 0.0))
            continue

        edge = (source, destination)
        reverse_edge = (destination, source)

        rows.append({
            "src_out_degree": float(out_degree.get(source, 0)),
            "src_in_degree": float(in_degree.get(source, 0)),
            "dst_out_degree": float(out_degree.get(destination, 0)),
            "dst_in_degree": float(in_degree.get(destination, 0)),
            "src_unique_peers": float(unique_peers.get(source, 0)),
            "dst_unique_peers": float(unique_peers.get(destination, 0)),
            "src_peer_ratio": unique_peers.get(source, 0) / max_peers,
            "dst_peer_ratio": unique_peers.get(destination, 0) / max_peers,
            "reciprocal_communication": float(reverse_edge in edge_counts),
            "edge_frequency": float(edge_counts[edge]),
        })

    result = pd.DataFrame(rows, index=data.index, columns=feature_names)
    return result.replace([np.inf, -np.inf], np.nan).fillna(0.0)
