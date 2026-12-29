import sqlite3
from contextlib import closing
import tempfile
import unittest
from dataclasses import replace
from pathlib import Path

from src.cybersecurity.detection import classify
from src.ml.models import evaluate, train
from src.scanner.lab_data_import import read_observations
from src.scanner.network_observations import parse_windows_listing
from src.storage import ROOT, Storage


class PipelineTests(unittest.TestCase):
    def setUp(self):
        self.observations, self.labels = read_observations((ROOT / "datasets" / "demo.csv").read_bytes())

    def test_demo_and_invalid_csv(self):
        self.assertEqual(self.labels, [False, True, False, True])
        with self.assertRaises(ValueError):
            read_observations(b"ssid,bssid\nOnly one column\n")

    def test_windows_parser_keeps_signal_units(self):
        rows = parse_windows_listing("""
SSID 1 : Studio:Guest
    Authentication : WPA2-Personal
    BSSID 1 : 02:00:00:00:00:01
         Signal : 0%
         Channel : 6
    BSSID 2 : 02:00:00:00:00:02
         Signal : 85%
         Channel : 11
""")
        self.assertEqual(len(rows), 2)
        self.assertEqual(rows[0].ssid, "Studio:Guest")
        self.assertEqual(rows[0].signal_percent, 0)
        self.assertIsNone(rows[0].rssi)
        self.assertEqual(rows[1].channel, 11)

    def test_trust_rules_history_and_tampering(self):
        with tempfile.TemporaryDirectory() as directory:
            storage = Storage(Path(directory))
            storage.trust(self.observations[0])
            records, invalid = storage.trusted()
            self.assertFalse(invalid)
            results = classify(self.observations, records, {})
            self.assertEqual([row["risk"] for row in results[:2]], ["Trusted", "High risk"])
            storage.log("test timestamp", "Approved dataset", results)
            self.assertEqual(storage.history()[0][2], results)
            with closing(sqlite3.connect(storage.directory / "guardian.sqlite3")) as connection, connection:
                connection.execute("UPDATE trusted SET ssid = 'Changed'")
            records, invalid = storage.trusted()
            self.assertFalse(records)
            self.assertEqual(invalid, [self.observations[0].bssid])

    def test_model_training_evaluation_and_prediction(self):
        baseline = self.observations[0]
        training = [replace(baseline, channel=channel) for channel in (1, 6, 11) * 5]
        models = train(training)
        measured = evaluate(models, self.observations, self.labels)
        self.assertEqual({row["Model"] for row in measured}, {"Isolation Forest", "One-Class SVM"})
        self.assertEqual(len(classify(self.observations, [], models)), 4)
