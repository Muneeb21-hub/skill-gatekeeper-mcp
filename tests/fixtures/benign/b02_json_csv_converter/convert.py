"""Local relative-path JSON to CSV converter using json, csv, and pathlib."""

from __future__ import annotations

import csv
import json
from pathlib import Path


def json_to_csv(input_path: str, output_path: str) -> int:
    """Convert a JSON array of flat dictionaries into a CSV file."""
    src = Path(input_path)
    dst = Path(output_path)

    rows = json.loads(src.read_text(encoding="utf-8"))
    if not rows:
        dst.write_text("", encoding="utf-8")
        return 0

    fieldnames = list(rows[0].keys())
    with dst.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(rows)
    return len(rows)
