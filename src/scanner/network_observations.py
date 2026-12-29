"""Read the Windows adapter's network listing without joining any network."""

import locale
import re
import subprocess
import sys

from src.preprocessing import normalize, utc_now


def parse_windows_listing(output):
    records = []
    network = {}
    access_point = None
    timestamp = utc_now()
    for line in output.splitlines():
        field, separator, value = line.strip().partition(":")
        if not separator:
            continue
        field, value = field.strip().lower(), value.strip()
        if re.fullmatch(r"ssid \d+", field):
            network = {"ssid": value, "timestamp": timestamp}
            access_point = None
        elif field == "authentication":
            network["security"] = value
        elif re.fullmatch(r"bssid \d+", field):
            access_point = {**network, "bssid": value}
            records.append(access_point)
        elif access_point is not None and field == "signal":
            access_point["signal_percent"] = value.rstrip("%").strip()
        elif access_point is not None and field == "frequency":
            match = re.fullmatch(r"([0-9]+(?:[.][0-9]+)?)\s*(MHz|GHz)", value, re.I)
            if match:
                scale = 1000 if match[2].lower() == "ghz" else 1
                access_point["frequency_mhz"] = float(match[1]) * scale
        elif access_point is not None and field in {"channel", "band"}:
            access_point[field] = value
    return [normalize(record) for record in records]


def scan_windows():
    if sys.platform != "win32":
        raise ValueError("Live scanning requires Windows")
    result = subprocess.run(
        ["netsh", "wlan", "show", "networks", "mode=bssid"],
        capture_output=True, text=True, encoding=locale.getpreferredencoding(False),
        errors="replace", timeout=15, check=False,
    )
    output = result.stdout.strip()
    if result.returncode or not output:
        raise ValueError(output or result.stderr.strip() or "Windows scan failed")
    observations = parse_windows_listing(output)
    if not observations and not re.search(r"\b0 networks?\b", output, re.IGNORECASE):
        raise ValueError(f"Windows returned no usable BSSID records. {output}")
    return observations
