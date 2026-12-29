"""Local workflows shared by the desktop pages. No web or hardware dependencies."""
from dataclasses import asdict
from pathlib import Path

from src.cybersecurity.detection import classify
from src.ml.models import check_holdout, evaluate, sample_ids, train
from src.preprocessing import normalize, utc_now
from src.quality import reject_demo
from src.scanner.lab_data_import import read_observations
from src.scanner.network_observations import scan_windows
from src.storage import ROOT

DEMO = "Synthetic demo"
WINDOWS = "Windows adapter"
IMPORTS = ("Approved dataset", "Approved lab export")


def read_file(path):
    with Path(path).open("rb") as stream:
        rows, labels = read_observations(stream.read(5 * 1024 * 1024 + 1))
    reject_demo(rows)
    return rows, labels


class ModelSession:
    """Fit models locally and keep results bound to the current training set."""

    def __init__(self):
        self.models = {}
        self.training_ids = set()
        self.training_count = 0
        self.metrics = []
        self.test_summary = ""

    def fit(self, path):
        rows, labels = read_file(path)
        if not labels or any(labels):
            raise ValueError("Every training row must be labeled legitimate.")
        ids = sample_ids(rows)
        models = train(rows)
        self.models = models
        self.training_ids = ids
        self.training_count = len(rows)
        self.metrics = []
        self.test_summary = ""

    def validate(self, path):
        self.metrics = []
        self.test_summary = ""
        if not self.models:
            raise ValueError("Train both models first.")
        rows, labels = read_file(path)
        check_holdout({"training_ids": self.training_ids}, rows)
        self.metrics = evaluate(self.models, rows, labels)
        self.test_summary = f"{len(rows)} test rows, {sum(labels)} labeled suspicious"


class Session(ModelSession):
    def __init__(self, storage):
        super().__init__()
        self.storage = storage
        history = storage.history()
        self.snapshot = ("Saved", *history[0]) if history else None

    def analyze(self, source, path=None):
        if source == DEMO:
            rows, _ = read_observations((ROOT / "datasets/demo.csv").read_bytes())
            records = [asdict(row) for row in rows if row.security in {"WPA2", "WPA3"}]
            results = classify(rows, records, {})
            mode = "Synthetic | simulated trust, no saved history"
        else:
            if source == WINDOWS:
                rows = scan_windows()
            elif source in IMPORTS:
                rows, _ = read_file(path)
            else:
                raise ValueError("Choose a supported source.")
            records, invalid = self.storage.trusted()
            if invalid:
                raise ValueError("Review failed record integrity checks in Trusted Networks first.")
            results = classify(rows, records, self.models)
            mode = "Windows snapshot" if source == WINDOWS else "CSV snapshot"
            mode += " | " + ("rules and models" if self.models else "rules only")
        timestamp = utc_now()
        if source != DEMO:
            self.storage.log(timestamp, source, results)
        self.snapshot = (mode, timestamp, source, results)

    def save_record(self, values):
        row = normalize(values)
        if not row.ssid or row.security == "UNKNOWN":
            raise ValueError("Enter a network name and a known security mode.")
        reject_demo([row])
        _, invalid = self.storage.trusted()
        if invalid:
            raise ValueError("Resolve the integrity failures before changing records.")
        self.storage.trust(row)
