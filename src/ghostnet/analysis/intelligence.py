"""Dataset-derived endpoint, cluster, and timeline intelligence."""

from __future__ import annotations

from collections import defaultdict
from ipaddress import ip_address

import pandas as pd

SOURCE_ALIASES = (
    "src_ip", "source_ip", "source ip", "src", "source",
    "source address", "source_address", "src addr", "src_addr",
)
DESTINATION_ALIASES = (
    "dst_ip", "destination_ip", "destination ip", "dst", "destination",
    "destination address", "destination_address", "dst addr", "dst_addr",
)
TIME_ALIASES = (
    "timestamp", "time", "datetime", "date", "flow start",
    "flow_start", "start time", "start_time",
)


def _column(frame: pd.DataFrame, aliases: tuple[str, ...]) -> str | None:
    lookup = {str(name).strip().casefold(): name for name in frame.columns}
    for alias in aliases:
        if alias.casefold() in lookup:
            return lookup[alias.casefold()]
    return None


def _valid_ip(value: object) -> str | None:
    if pd.isna(value):
        return None
    candidate = str(value).strip()
    try:
        return str(ip_address(candidate))
    except ValueError:
        return None


def build_threat_intelligence(frame: pd.DataFrame) -> dict:
    """Build transparent intelligence summaries from the analyzed rows."""
    if frame is None or frame.empty:
        frame = pd.DataFrame()

    source_col = _column(frame, SOURCE_ALIASES)
    destination_col = _column(frame, DESTINATION_ALIASES)
    time_col = _column(frame, TIME_ALIASES)

    risks = (
        pd.to_numeric(frame["risk_score"], errors="coerce").fillna(0).clip(0, 1)
        if "risk_score" in frame.columns
        else pd.Series(0.0, index=frame.index)
    )
    anomalies = (
        frame["is_anomaly"].fillna(False).astype(bool)
        if "is_anomaly" in frame.columns
        else pd.Series(False, index=frame.index)
    )

    endpoints: dict[str, dict] = {}
    edges: set[tuple[str, str]] = set()
    parent: dict[str, str] = {}

    def find(node: str) -> str:
        parent.setdefault(node, node)
        if parent[node] != node:
            parent[node] = find(parent[node])
        return parent[node]

    def union(left: str, right: str) -> None:
        a, b = find(left), find(right)
        if a != b:
            parent[b] = a

    valid_endpoint_flows = 0
    if source_col is not None and destination_col is not None:
        for index, row in frame.iterrows():
            source = _valid_ip(row[source_col])
            destination = _valid_ip(row[destination_col])
            if source is None or destination is None:
                continue

            valid_endpoint_flows += 1
            risk = float(risks.loc[index])
            anomaly = bool(anomalies.loc[index])

            for address in (source, destination):
                endpoints.setdefault(address, {
                    "address": address,
                    "inbound": 0,
                    "outbound": 0,
                    "flows": 0,
                    "anomalies": 0,
                    "high_risk": 0,
                    "max_risk": 0.0,
                    "peers": set(),
                })

            endpoints[source]["outbound"] += 1
            endpoints[destination]["inbound"] += 1
            endpoints[source]["flows"] += 1
            endpoints[destination]["flows"] += 1

            for address in {source, destination}:
                item = endpoints[address]
                item["anomalies"] += int(anomaly)
                item["high_risk"] += int(risk >= 0.75)
                item["max_risk"] = max(item["max_risk"], risk)

            endpoints[source]["peers"].add(destination)
            endpoints[destination]["peers"].add(source)
            edge = tuple(sorted((source, destination)))
            edges.add(edge)
            union(source, destination)

    endpoint_rows = []
    for item in endpoints.values():
        endpoint_rows.append({
            **{key: value for key, value in item.items() if key != "peers"},
            "unique_peers": len(item["peers"]),
        })
    endpoint_rows.sort(
        key=lambda item: (item["high_risk"], item["anomalies"], item["max_risk"], item["flows"]),
        reverse=True,
    )

    components: dict[str, set[str]] = defaultdict(set)
    for address in parent:
        components[find(address)].add(address)

    cluster_rows = []
    for members in components.values():
        member_edges = sum(
            1 for left, right in edges if left in members and right in members
        )
        cluster_rows.append({
            "members": len(members),
            "edges": member_edges,
            "endpoints": sorted(members)[:12],
        })
    cluster_rows.sort(key=lambda item: (item["members"], item["edges"]), reverse=True)

    timeline_rows = []
    if time_col is not None:
        parsed = pd.to_datetime(frame[time_col], errors="coerce", utc=True, format="mixed")
        valid = parsed.notna()
        if valid.any():
            timeline = pd.DataFrame({
                "hour": parsed.loc[valid].dt.floor("h"),
                "risk": risks.loc[valid],
                "anomaly": anomalies.loc[valid].astype(int),
            })
            grouped = timeline.groupby("hour").agg(
                flows=("hour", "size"),
                anomalies=("anomaly", "sum"),
                average_risk=("risk", "mean"),
                peak_risk=("risk", "max"),
            ).sort_index().tail(24)

            timeline_rows = [{
                "hour": hour.isoformat(),
                "flows": int(row["flows"]),
                "anomalies": int(row["anomalies"]),
                "average_risk": round(float(row["average_risk"]), 4),
                "peak_risk": round(float(row["peak_risk"]), 4),
            } for hour, row in grouped.iterrows()]

    return {
        "endpoints": endpoint_rows[:12],
        "clusters": cluster_rows[:10],
        "timeline": timeline_rows,
        "capabilities": {
            "has_endpoints": bool(source_col and destination_col),
            "has_timestamps": time_col is not None,
            "valid_endpoint_flows": valid_endpoint_flows,
            "endpoint_count": len(endpoint_rows),
            "cluster_count": len(cluster_rows),
            "timeline_buckets": len(timeline_rows),
            "endpoint_note": (
                "Endpoint results are calculated from valid IP addresses in the uploaded data."
                if source_col and destination_col
                else "This dataset has no recognized source and destination IP columns. Endpoint intelligence is unavailable."
            ),
            "timeline_note": (
                "Timeline is grouped by UTC hour using the uploaded timestamps."
                if time_col
                else "This dataset has no recognized timestamp column. Timeline analysis is unavailable."
            ),
        },
    }
