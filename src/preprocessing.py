"""Normalize CSV exports and operating-system Wi-Fi observations."""

import math
import re
from dataclasses import dataclass
from datetime import datetime, timezone


@dataclass(frozen=True)
class Observation:
    ssid: str
    bssid: str
    security: str
    rssi: float | None
    signal_percent: float | None
    channel: int | None
    band: str
    timestamp: str
    vendor: str
    frequency_mhz: float | None = None
    timestamp_supplied: bool = True


def utc_now():
    return datetime.now(timezone.utc).isoformat()


def security_mode(value):
    text = value.upper().strip()
    for mode in ("WPA3", "WPA2", "WPA", "WEP", "OPEN"):
        if mode in text:
            return mode
    return "UNKNOWN"


def number(record, field, minimum, maximum):
    raw_value = record.get(field)
    raw = "" if raw_value is None else str(raw_value).strip()
    if not raw:
        return None
    value = float(raw)
    if not math.isfinite(value) or not minimum <= value <= maximum:
        raise ValueError(f"{field} must be between {minimum} and {maximum}")
    return value


def normalize(record):
    bssid = str(record.get("bssid", "")).strip().lower().replace("-", ":")
    if not re.fullmatch(r"(?:[0-9a-f]{2}:){5}[0-9a-f]{2}", bssid):
        raise ValueError("BSSID must contain six hexadecimal octets")
    channel = number(record, "channel", 1, 233)
    if channel is not None and not channel.is_integer():
        raise ValueError("channel must be a whole number")
    timestamp = str(record.get("timestamp") or utc_now()).strip()
    observed_at = datetime.fromisoformat(timestamp)
    if observed_at.tzinfo is None:
        raise ValueError("timestamp must include a time zone")
    return Observation(
        ssid=str(record.get("ssid") or "").strip(),
        bssid=bssid,
        security=security_mode(str(record.get("security") or "")),
        rssi=number(record, "rssi", -127, 0),
        signal_percent=number(record, "signal_percent", 0, 100),
        channel=int(channel) if channel is not None else None,
        band=str(record.get("band") or "").strip(),
        timestamp=observed_at.astimezone(timezone.utc).isoformat(),
        frequency_mhz=number(record, "frequency_mhz", 1, 100000),
        timestamp_supplied=bool(str(record.get("timestamp") or "").strip()),
        vendor=str(record.get("vendor") or "").strip(),
    )
