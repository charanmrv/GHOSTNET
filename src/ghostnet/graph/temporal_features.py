"""Causal rolling-window graph features for network-flow records."""

from __future__ import annotations

import ipaddress
from collections import Counter, deque
from collections.abc import Hashable

import numpy as np
import pandas as pd

FEATURE_NAMES = (
    "src_prior_out_flows",
    "src_prior_in_flows",
    "dst_prior_out_flows",
    "dst_prior_in_flows",
    "src_prior_unique_destinations",
    "dst_prior_unique_sources",
    "edge_prior_frequency",
    "reverse_edge_seen",
    "src_new_destination",
    "dst_new_source",
)


def _normalize_ip(value: object) -> str | None:
    """Return a canonical IP address, or None for invalid/missing values."""
    if pd.isna(value):
        return None
    try:
        return str(ipaddress.ip_address(str(value).strip()))
    except ValueError:
        return None


def _decrement(counter: Counter, key: Hashable) -> None:
    """Decrement a counter and remove keys that reach zero."""
    counter[key] -= 1
    if counter[key] <= 0:
        del counter[key]


def extract_temporal_graph_features(
    data: pd.DataFrame,
    source_col: str = "Source IP",
    destination_col: str = "Destination IP",
    timestamp_col: str = "Timestamp",
    window: str | pd.Timedelta = "5min",
) -> pd.DataFrame:
    """Extract graph features using only flows strictly earlier in time.

    Rows are processed in stable chronological order, but returned in their
    original order. All flows with an identical timestamp are scored against
    the same prior history; the group is added to history only after scoring.

    History expires at the rolling-window boundary. Invalid timestamps or
    endpoint addresses receive zero-valued features and do not update history.
    """
    missing = [
        column
        for column in (source_col, destination_col, timestamp_col)
        if column not in data.columns
    ]
    if missing:
        raise ValueError(f"Missing required graph columns: {missing}")

    try:
        window_delta = pd.Timedelta(window)
    except (TypeError, ValueError) as exc:
        raise ValueError("window must be a valid positive time duration.") from exc

    if window_delta <= pd.Timedelta(0):
        raise ValueError("window must be a valid positive time duration.")

    row_count = len(data)
    output = np.zeros((row_count, len(FEATURE_NAMES)), dtype=np.float64)
    if row_count == 0:
        return pd.DataFrame(output, index=data.index, columns=FEATURE_NAMES)

    timestamps = pd.to_datetime(
        data[timestamp_col], errors="coerce", utc=True, format="mixed", dayfirst=True
    )
    sources = [_normalize_ip(value) for value in data[source_col].tolist()]
    destinations = [_normalize_ip(value) for value in data[destination_col].tolist()]

    valid_positions = [
        position
        for position, timestamp in enumerate(timestamps)
        if not pd.isna(timestamp)
    ]
    valid_positions.sort(key=lambda position: (timestamps.iloc[position], position))

    # Each history event is (timestamp, source, destination).
    history: deque[tuple[pd.Timestamp, str, str]] = deque()
    out_flows: Counter[str] = Counter()
    in_flows: Counter[str] = Counter()
    edge_flows: Counter[tuple[str, str]] = Counter()
    out_peer_flows: Counter[tuple[str, str]] = Counter()
    in_peer_flows: Counter[tuple[str, str]] = Counter()
    unique_out_peers: Counter[str] = Counter()
    unique_in_peers: Counter[str] = Counter()

    cursor = 0
    while cursor < len(valid_positions):
        timestamp = timestamps.iloc[valid_positions[cursor]]
        group_end = cursor + 1

        while (
            group_end < len(valid_positions)
            and timestamps.iloc[valid_positions[group_end]] == timestamp
        ):
            group_end += 1

        # Remove events outside the rolling window before scoring this group.
        cutoff = timestamp - window_delta
        while history and history[0][0] < cutoff:
            _, old_source, old_destination = history.popleft()
            _decrement(out_flows, old_source)
            _decrement(in_flows, old_destination)
            _decrement(edge_flows, (old_source, old_destination))

            out_pair = (old_source, old_destination)
            in_pair = (old_source, old_destination)
            _decrement(out_peer_flows, out_pair)
            _decrement(in_peer_flows, in_pair)

            if out_peer_flows.get(out_pair, 0) == 0:
                _decrement(unique_out_peers, old_source)
            if in_peer_flows.get(in_pair, 0) == 0:
                _decrement(unique_in_peers, old_destination)

        # Score every simultaneous flow before adding any of them to history.
        group_events: list[tuple[str, str]] = []
        for position in valid_positions[cursor:group_end]:
            source = sources[position]
            destination = destinations[position]
            if source is None or destination is None:
                continue

            out_pair = (source, destination)
            in_pair = (source, destination)
            output[position] = (
                out_flows.get(source, 0),
                in_flows.get(source, 0),
                out_flows.get(destination, 0),
                in_flows.get(destination, 0),
                unique_out_peers.get(source, 0),
                unique_in_peers.get(destination, 0),
                edge_flows.get(out_pair, 0),
                float(edge_flows.get((destination, source), 0) > 0),
                float(out_peer_flows.get(out_pair, 0) == 0),
                float(in_peer_flows.get(in_pair, 0) == 0),
            )
            group_events.append((source, destination))

        # Update history only after every flow at this timestamp was scored.
        for source, destination in group_events:
            out_pair = (source, destination)
            in_pair = (source, destination)

            if out_peer_flows.get(out_pair, 0) == 0:
                unique_out_peers[source] += 1
            if in_peer_flows.get(in_pair, 0) == 0:
                unique_in_peers[destination] += 1

            history.append((timestamp, source, destination))
            out_flows[source] += 1
            in_flows[destination] += 1
            edge_flows[out_pair] += 1
            out_peer_flows[out_pair] += 1
            in_peer_flows[in_pair] += 1

        cursor = group_end

    result = pd.DataFrame(output, index=data.index, columns=FEATURE_NAMES)
    return result.replace([np.inf, -np.inf], np.nan).fillna(0.0)
