"""Exercise real Tk widgets and isolated local storage without contacting any service."""
import gc
import time
import tkinter as tk
from pathlib import Path
from tempfile import TemporaryDirectory
from tkinter import ttk
from unittest import SkipTest, TestCase
from unittest.mock import patch

from desktop import Guardian
from src.desktop_session import DEMO, IMPORTS, WINDOWS
from src.storage import ROOT, Storage


def widgets(parent, kind):
    for child in parent.winfo_children():
        if isinstance(child, kind):
            yield child
        yield from widgets(child, kind)


class DesktopTests(TestCase):
    def setUp(self):
        # Release cycles from earlier Tk tests on the main thread before starting a worker.
        gc.collect()
        self.directory = TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.base = Path(self.directory.name)
        try:
            self.root = tk.Tk()
        except tk.TclError as error:
            raise SkipTest(str(error)) from error
        self.root.withdraw()
        self.errors = []
        self.root.report_callback_exception = lambda kind, error, trace: self.errors.append(error)
        self.storage = Storage(self.base)
        self.app = Guardian(self.root, self.storage)
        self.addCleanup(self.app.close)

    def wait(self):
        deadline = time.monotonic() + 30
        while self.app.busy and time.monotonic() < deadline:
            self.root.update()
            time.sleep(.01)
        self.root.update()
        self.assertFalse(self.errors)
        self.assertFalse(self.app.busy)
        self.assertEqual(self.app.status["text"], "Ready")

    def click(self, title):
        target = next(item for item in widgets(self.app.body, ttk.Button) if item["text"] == title)
        target.invoke()
        self.wait()

    def test_navigation_demo_and_empty_listing(self):
        self.wait()
        self.click(DEMO)
        self.assertEqual(len(self.app.session.snapshot[-1]), 4)
        self.click("Snapshot graph")
        window = next(widgets(self.root, tk.Toplevel))
        self.assertTrue(next(widgets(window, tk.Canvas)).find_all())
        window.destroy()
        self.assertEqual(self.storage.history(), [])
        for page, nav in self.app.nav.items():
            nav.invoke()
            self.wait()
            self.assertEqual(self.app.current_page, page)
        self.app.show("ML Analytics")
        self.app.demo_graph()
        self.wait()
        self.assertEqual(len(next(widgets(self.root, tk.Canvas)).find_withtag("bar")), 8)
        with patch("src.desktop_session.scan_windows", return_value=[]):
            self.app.collect(WINDOWS)
            self.wait()
        self.assertEqual(self.storage.history()[0][2], [])
        self.app.show("Threat Detection")
        self.wait()

    def test_failed_scan_keeps_previous_snapshot(self):
        self.app.collect(DEMO)
        self.wait()
        before = self.app.session.snapshot
        self.app.show("Live Scan")
        with patch("src.desktop_session.scan_windows", side_effect=ValueError("Missing adapter")):
            self.app.collect(WINDOWS)
            deadline = time.monotonic() + 10
            while self.app.busy and time.monotonic() < deadline:
                self.root.update()
                time.sleep(.01)
        self.assertIn("Missing adapter", self.app.status["text"])
        self.assertIs(self.app.session.snapshot, before)
        self.assertEqual(self.storage.history(), [])
        self.app.show("Dashboard")
        self.wait()

    def test_record_graph_and_saved_batch(self):
        self.app.show("Trusted Networks")
        entries = list(widgets(self.app.body, ttk.Entry))
        entries[0].insert(0, "Fixture")
        entries[1].insert(0, "02:aa:bb:cc:dd:01")
        next(widgets(self.app.body, ttk.Combobox)).set("WPA2")
        with patch("desktop.messagebox.askyesno", return_value=True):
            self.click("Verify and save")
        self.assertEqual(len(self.storage.trusted()[0]), 1)
        self.app.show("Knowledge Graph")
        self.wait()
        self.assertTrue(next(widgets(self.app.body, tk.Canvas)).find_all())
        source = self.base / "fixture.csv"
        source.write_text("ssid,bssid,security,signal_percent\nFixture,02:aa:bb:cc:dd:01,WPA2,0\n"
                          "Fixture,02:aa:bb:cc:dd:02,OPEN,99\n")
        for origin in IMPORTS:
            with patch("desktop.filedialog.askopenfilename", return_value=str(source)):
                self.app.collect(origin)
                self.wait()
        self.assertEqual([r["risk"] for r in self.app.session.snapshot[-1]], ["Trusted", "High risk"])
        self.app.show("Threat Detection")
        self.wait()
        grids = list(widgets(self.app.body, ttk.Treeview))
        self.assertEqual(len(grids), 2)
        self.assertEqual(len(grids[1].get_children()), 1)
        next(widgets(self.app.body, ttk.Checkbutton)).invoke()
        self.wait()
        self.assertEqual(len(list(widgets(self.app.body, ttk.Treeview))[1].get_children()), 2)
        grids[0].selection_set(grids[0].get_children()[1])
        self.wait()
        self.assertEqual(len(self.storage.history()), 2)
        self.assertEqual(type(self.app.session)(self.storage).snapshot[0], "Saved")

    def test_training_and_validation(self):
        header = "ssid,bssid,security,channel,label\n"
        train = self.base / "training.csv"
        test = self.base / "testing.csv"
        train.write_text(header + "".join(
            f"Fixture,02:aa:bb:cc:dd:{i:02x},WPA2,{i},legitimate\n" for i in range(1, 13)))
        test.write_text(header + "Fixture,02:aa:bb:cc:ef:01,WPA2,1,legitimate\n"
                        "Fixture,02:aa:bb:cc:ef:02,OPEN,36,suspicious\n")
        self.app.show("ML Analytics")
        with patch("desktop.filedialog.askopenfilename", side_effect=[str(train), str(test)]):
            self.click("Train both from CSV")
            self.click("Evaluate held-out CSV")
        self.assertEqual(len(self.app.session.metrics), 2)
        self.app.metric_graph()
        self.wait()
        self.assertEqual(len(next(widgets(self.root, tk.Canvas)).find_withtag("bar")), 8)
        self.app.session.analyze(IMPORTS[0], test)
        self.assertIn("models", self.app.session.snapshot[0])
        self.app.session.analyze(DEMO)
        self.assertEqual(len(self.storage.history()), 1)
        with self.assertRaises(ValueError):
            self.app.session.validate(train)
        self.assertFalse(self.app.session.metrics)
        with self.assertRaises(ValueError):
            self.app.session.analyze(IMPORTS[0], ROOT / "datasets/demo.csv")
