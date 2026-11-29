"""CSV inspection utilities for network-flow datasets."""

import csv
from dataclasses import dataclass
from pathlib import Path


@dataclass(frozen=True)
class CSVInspection:
    file_name: str
    row_count: int
    columns: tuple[str, ...]
    empty_columns: tuple[str, ...]


def inspect_csv(file_path: str | Path) -> CSVInspection:
    """Inspect a CSV file without loading the entire dataset into memory."""
    path = Path(file_path)

    if not path.is_file():
        raise FileNotFoundError(f"Dataset not found: {path}")

    row_count = 0
    empty_columns: set[str] = set()

    with path.open("r", encoding="utf-8-sig", newline="") as file:
        reader = csv.DictReader(file)

        if not reader.fieldnames:
            raise ValueError("CSV file is empty or has no header.")

        columns = tuple(
            column.strip() if column else ""
            for column in reader.fieldnames
        )

        if any(not column for column in columns):
            raise ValueError("CSV contains an empty column name.")

        if len(set(columns)) != len(columns):
            raise ValueError("CSV contains duplicate column names.")

        for row in reader:
            row_count += 1
            for column in columns:
                value = row.get(column)
                if value is None or not value.strip():
                    empty_columns.add(column)

    return CSVInspection(
        file_name=path.name,
        row_count=row_count,
        columns=columns,
        empty_columns=tuple(sorted(empty_columns)),
    )
