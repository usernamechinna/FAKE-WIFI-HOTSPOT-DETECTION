"""Common CSV import for datasets and approved laboratory exports."""

import csv
import io

from src.preprocessing import normalize


def read_observations(content):
    if len(content) > 5 * 1024 * 1024:
        raise ValueError("CSV exceeds 5 MB")
    reader = csv.DictReader(io.StringIO(content.decode("utf-8-sig"), newline=""), strict=True)
    reader.fieldnames = [field.strip().lower() for field in reader.fieldnames or []]
    headers = reader.fieldnames
    if len(set(headers)) != len(headers) or "" in headers or not {"ssid", "bssid"} <= set(headers):
        raise ValueError("CSV needs unique headers, including ssid and bssid")
    observations, labels = [], []
    for row in reader:
        try:
            if None in row or None in row.values():
                raise ValueError("column count does not match the header")
            observations.append(normalize(row))
            if "label" in headers:
                label = row["label"].strip().lower()
                if label not in {"legitimate", "suspicious"}:
                    raise ValueError("label must be legitimate or suspicious")
                labels.append(label == "suspicious")
        except ValueError as error:
            raise ValueError(f"CSV line {reader.line_num}: {error}") from error
    if not observations:
        raise ValueError("CSV contains no observations")
    return observations, labels
