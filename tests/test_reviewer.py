"""Isolated synthetic fixtures for the standard-library reviewer."""
import tkinter as tk
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase

from reviewer import draw
from src.ml.models import check_holdout, sample_ids
from src.quality import reject_demo
from src.scanner.lab_data_import import read_observations
from src.scanner.network_observations import parse_windows_listing
from src.storage import ROOT


class ReviewerTests(TestCase):
    def test_frequency_units_and_missing_values(self):
        rows = parse_windows_listing(
            "SSID 1 : Fixture\nBSSID 1 : 02:00:00:00:01:01\nFrequency : 5.18 GHz\n"
            "BSSID 2 : 02:00:00:00:01:02\nSignal : 0%"
        )
        self.assertEqual(rows[0].frequency_mhz, 5180)
        self.assertIsNone(rows[1].frequency_mhz)
        self.assertEqual(rows[1].signal_percent, 0)

    def test_overlap_and_demo_provenance(self):
        rows, _ = read_observations((ROOT / "datasets/demo.csv").read_bytes())
        with self.assertRaises(ValueError):
            reject_demo(rows[:1])
        content = b"ssid,bssid\nFixture,02:00:00:00:02:01\n"
        first, _ = read_observations(content)
        second, _ = read_observations(content)
        with self.assertRaises(ValueError):
            check_holdout({"training_ids": sample_ids(first)}, second)

    def test_canvas_demo_and_file_workflow(self):
        try:
            root = tk.Tk()
        except tk.TclError as error:
            self.skipTest(str(error))
        self.addCleanup(root.destroy)
        root.withdraw()
        canvas = draw(root)
        root.update_idletasks()
        self.assertEqual(len(canvas.find_withtag("bar")), 8)
        self.assertIn("SYNTHETIC DEMO", canvas.itemcget(1, "text"))
        canvas.destroy()
        with TemporaryDirectory() as directory:
            training = Path(directory) / "train.csv"
            testing = Path(directory) / "test.csv"
            header = "ssid,bssid,security,channel,label\n"
            training.write_text(header + "".join(
                f"Fixture,02:00:00:00:01:{i:02x},WPA2,{i},legitimate\n" for i in range(1, 13)
            ))
            testing.write_text(header + "Fixture,02:00:00:00:02:01,WPA2,6,legitimate\n"
                               "Fixture,02:00:00:00:02:02,OPEN,36,suspicious\n")
            chart = draw(root, training, testing)
            root.update_idletasks()
            self.assertEqual(len(chart.find_withtag("bar")), 8)
            self.assertIn("User-supplied", chart.itemcget(1, "text"))
