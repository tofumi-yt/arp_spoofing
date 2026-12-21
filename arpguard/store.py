"""Loading and saving of the binding table (IP -> MAC) and the trusted list.

The saved baseline is protected with HMAC-SHA256 so that an attacker who can
edit the file cannot silently insert a fake binding. The key is read from the
environment variable ARPGUARD_KEY; it is never stored in the code.
"""
from __future__ import annotations

import hashlib
import hmac
import ipaddress
import json
import os
import re
import tempfile

MAC_RE = re.compile(r"^([0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}$")
KEY_ENV = "ARPGUARD_KEY"


class StoreError(Exception):
    """Problem with a store file (bad format, missing key)."""


class IntegrityError(StoreError):
    """The HMAC of the file does not match: the file was changed."""


def get_key() -> bytes:
    key = os.environ.get(KEY_ENV, "")
    if len(key) < 8:
        raise StoreError(f"Set a secret of at least 8 characters in the {KEY_ENV} environment variable")
    return key.encode("utf-8")


def validate_bindings(data) -> dict:
    if not isinstance(data, dict):
        raise StoreError("bindings must be a JSON object {ip: mac}")
    clean = {}
    for ip, mac in data.items():
        try:
            ipaddress.IPv4Address(ip)
        except ValueError:
            raise StoreError(f"invalid IPv4 address: {ip!r}")
        if not isinstance(mac, str) or not MAC_RE.match(mac):
            raise StoreError(f"invalid MAC address for {ip}: {mac!r}")
        clean[ip] = mac.lower()
    return clean


def _canonical(bindings: dict) -> bytes:
    return json.dumps(bindings, sort_keys=True, separators=(",", ":")).encode("utf-8")


def save_baseline(path: str, bindings: dict, key: bytes) -> None:
    bindings = validate_bindings(bindings)
    tag = hmac.new(key, _canonical(bindings), hashlib.sha256).hexdigest()
    payload = json.dumps({"bindings": bindings, "hmac": tag}, indent=2)
    directory = os.path.dirname(os.path.abspath(path))
    fd, tmp = tempfile.mkstemp(dir=directory, prefix=".baseline-")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(payload)
        os.chmod(tmp, 0o600)
        os.replace(tmp, path)          # atomic: no half-written file
    except Exception:
        if os.path.exists(tmp):
            os.remove(tmp)
        raise


def load_baseline(path: str, key: bytes) -> dict:
    try:
        with open(path, "r", encoding="utf-8") as f:
            doc = json.load(f)
    except json.JSONDecodeError as exc:
        raise StoreError(f"baseline file is not valid JSON: {exc}")
    if not isinstance(doc, dict) or "bindings" not in doc or "hmac" not in doc:
        raise StoreError("baseline file has the wrong format")
    bindings = validate_bindings(doc["bindings"])
    expected = hmac.new(key, _canonical(bindings), hashlib.sha256).hexdigest()
    if not hmac.compare_digest(expected, str(doc["hmac"])):
        raise IntegrityError("baseline HMAC check failed - the file was modified or the key is wrong")
    return bindings


def load_trusted(path: str):
    """Trusted file: {"bindings": {ip: mac}, "proxy_macs": [mac, ...]}"""
    try:
        with open(path, "r", encoding="utf-8") as f:
            doc = json.load(f)
    except json.JSONDecodeError as exc:
        raise StoreError(f"trusted file is not valid JSON: {exc}")
    if not isinstance(doc, dict):
        raise StoreError("trusted file must be a JSON object")
    bindings = validate_bindings(doc.get("bindings", {}))
    proxies = doc.get("proxy_macs", [])
    if not isinstance(proxies, list) or not all(isinstance(m, str) and MAC_RE.match(m) for m in proxies):
        raise StoreError("proxy_macs must be a list of MAC addresses")
    return bindings, [m.lower() for m in proxies]
