from pathlib import Path

import pytest

from ghostnet.ingestion.csv_inspector import inspect_csv


def test_inspects_valid_network_flow_csv(tmp_path: Path) -> None:
    dataset = tmp_path / "flows.csv"
    dataset.write_text(
        "flow_id,src_bytes,dst_bytes,protocol\n"
        "1,1200,800,TCP\n"
        "2,500,300,UDP\n",
        encoding="utf-8",
    )

    result = inspect_csv(dataset)

    assert result.row_count == 2
    assert result.columns == ("flow_id", "src_bytes", "dst_bytes", "protocol")
    assert result.empty_columns == ()


def test_detects_missing_values(tmp_path: Path) -> None:
    dataset = tmp_path / "flows.csv"
    dataset.write_text(
        "flow_id,src_bytes,dst_bytes\n"
        "1,1200,800\n"
        "2,500,\n",
        encoding="utf-8",
    )

    result = inspect_csv(dataset)

    assert result.row_count == 2
    assert result.empty_columns == ("dst_bytes",)


def test_rejects_missing_dataset() -> None:
    with pytest.raises(FileNotFoundError):
        inspect_csv("missing_dataset.csv")


def test_rejects_empty_csv(tmp_path: Path) -> None:
    dataset = tmp_path / "empty.csv"
    dataset.write_text("", encoding="utf-8")

    with pytest.raises(ValueError):
        inspect_csv(dataset)
