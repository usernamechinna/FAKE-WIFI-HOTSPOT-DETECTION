from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase
from unittest.mock import patch

from streamlit.testing.v1 import AppTest

from src.scanner.lab_data_import import read_observations
from src.storage import ROOT, Storage


class DashboardTests(TestCase):
    def test_demo_and_navigation(self):
        with TemporaryDirectory() as directory, patch("src.storage.Storage", lambda: Storage(Path(directory))):
            app = AppTest.from_file(str(ROOT / "app.py"), default_timeout=30).run()
            self.assertFalse(app.exception)
            app.sidebar.radio[0].set_value("Live Scan").run()
            app.radio[0].set_value("Synthetic demo").run()
            app.button[0].click().run()
            self.assertFalse(app.exception)
            self.assertEqual(list(app.dataframe[0].value["risk"]), [
                "Trusted", "High risk", "Trusted", "Unverified",
            ])
            for page in ("Dashboard", "Threat Detection", "Trusted Networks",
                         "Knowledge Graph", "ML Analytics", "Hardware Settings"):
                app.sidebar.radio[0].set_value(page).run()
                self.assertFalse(app.exception, page)
            app.sidebar.radio[0].set_value("Dashboard").run()
            self.assertTrue(app.warning)
            self.assertEqual([item.value for item in app.metric], ["4", "2", "1", "1"])
            self.assertEqual(Storage(Path(directory)).history(), [])

    def test_live_scan_updates_history(self):
        observations, _ = read_observations((ROOT / "datasets" / "demo.csv").read_bytes())
        with TemporaryDirectory() as directory:
            storage = Storage(Path(directory))
            with patch("src.storage.Storage", return_value=storage), patch(
                "src.scanner.network_observations.scan_windows", return_value=observations
            ):
                app = AppTest.from_file(str(ROOT / "app.py"), default_timeout=30).run()
                app.sidebar.radio[0].set_value("Live Scan").run()
                app.button[0].click().run()
                self.assertFalse(app.exception)
                self.assertEqual(len(app.dataframe[0].value), 4)
                history = storage.history()
                self.assertEqual(len(history), 1)
                self.assertEqual(history[0][1], "Windows adapter")
