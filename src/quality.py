"""Local descriptive analysis for unlabeled snapshots."""
from collections import Counter

from src.scanner.lab_data_import import read_observations
from src.storage import ROOT


def reject_demo(rows):
    demo, _ = read_observations((ROOT / "datasets" / "demo.csv").read_bytes())
    demo_addresses = {row.bssid for row in demo}
    if any(row.bssid in demo_addresses for row in rows):
        raise ValueError("Bundled demo identifiers detected. Use Synthetic demo for these observations.")


def profile(rows):
    return {
        "Observations": len(rows),
        "Distinct BSSIDs": len({row["bssid"] for row in rows}),
        "Model input patterns": len({(row["channel"], row["security"]) for row in rows}),
        "Security counts": dict(Counter(row["security"] for row in rows)),
        "Available fields (rows)": {
            field: sum(row.get(field) not in ("", None) for row in rows)
            for field in ("signal_percent", "rssi", "channel", "band", "frequency_mhz", "vendor")
        },
    }
