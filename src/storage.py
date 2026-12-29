"""SQLite persistence for trusted records and timestamped detection history."""

import json
import secrets
import sqlite3
from contextlib import closing
from pathlib import Path

from src.cybersecurity.integrity import tag, valid_tag

ROOT = Path(__file__).resolve().parents[1]
DATA = ROOT / "data"
MODELS = ROOT / "models"


class Storage:
    def __init__(self, directory=DATA):
        self.directory = directory
        directory.mkdir(mode=0o700, parents=True, exist_ok=True)
        with closing(self.connect()) as connection, connection:
            connection.execute("""CREATE TABLE IF NOT EXISTS trusted (
                bssid TEXT PRIMARY KEY, ssid TEXT NOT NULL, security TEXT NOT NULL, signature TEXT NOT NULL
            )""")
            connection.execute("""CREATE TABLE IF NOT EXISTS history (
                id INTEGER PRIMARY KEY, evaluated_at TEXT NOT NULL, source TEXT NOT NULL, results TEXT NOT NULL
            )""")

    def connect(self):
        return sqlite3.connect(self.directory / "guardian.sqlite3")

    def key(self, create=False):
        path = self.directory / "trusted.key"
        if create:
            with closing(self.connect()) as connection, connection:
                connection.execute("BEGIN IMMEDIATE")
                if not path.exists():
                    if connection.execute("SELECT 1 FROM trusted LIMIT 1").fetchone():
                        raise ValueError("Trusted records exist but their signing key is missing")
                    temporary = path.with_suffix(".tmp")
                    temporary.write_bytes(secrets.token_bytes(32))
                    temporary.replace(path)
        try:
            key = path.read_bytes()
        except FileNotFoundError as error:
            raise ValueError("Trusted-record signing key is missing") from error
        if len(key) != 32:
            raise ValueError("Trusted-record signing key has an invalid length")
        return key

    def trust(self, observation):
        record = {field: getattr(observation, field) for field in ("bssid", "ssid", "security")}
        signature = tag(self.key(create=True), record)
        with closing(self.connect()) as connection, connection:
            connection.execute("""INSERT INTO trusted VALUES (?, ?, ?, ?)
                ON CONFLICT(bssid) DO UPDATE SET ssid=excluded.ssid,
                security=excluded.security, signature=excluded.signature""",
                (record["bssid"], record["ssid"], record["security"], signature))

    def trusted(self):
        with closing(self.connect()) as connection:
            rows = connection.execute("SELECT bssid, ssid, security, signature FROM trusted").fetchall()
        if not rows:
            return [], []
        key = self.key()
        verified, invalid = [], []
        for bssid, ssid, security, signature in rows:
            record = {"bssid": bssid, "ssid": ssid, "security": security}
            if isinstance(signature, str) and valid_tag(key, record, signature):
                verified.append(record)
            else:
                invalid.append(bssid)
        return verified, invalid

    def log(self, evaluated_at, source, results):
        with closing(self.connect()) as connection, connection:
            connection.execute("INSERT INTO history(evaluated_at, source, results) VALUES (?, ?, ?)",
                               (evaluated_at, source, json.dumps(results)))

    def history(self):
        with closing(self.connect()) as connection:
            rows = connection.execute("""SELECT evaluated_at, source, results FROM history
                ORDER BY id DESC LIMIT 50""").fetchall()
        return [(time, source, json.loads(results)) for time, source, results in rows]
