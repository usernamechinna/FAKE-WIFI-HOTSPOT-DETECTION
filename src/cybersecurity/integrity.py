"""Trusted-record authentication using the standard library."""

import hashlib
import hmac
import json


def tag(key, record):
    payload = json.dumps(record, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
    return hmac.new(key, payload.encode("utf-8"), hashlib.sha256).hexdigest()


def valid_tag(key, record, signature):
    return hmac.compare_digest(tag(key, record).encode("ascii"), signature.encode("utf-8"))
