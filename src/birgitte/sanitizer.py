"""Sanitize records before anything leaves the box.

IPs are HMAC-hashed with a key that stays local (0600 file, or ephemeral
in-memory for dev). Query strings, cookies, bodies, and the raw log line are
stripped; long fields are truncated.
"""

import base64
import hashlib
import hmac
import secrets
from pathlib import Path


class Sanitizer:
    def __init__(self, key: bytes):
        if len(key) < 16:
            raise ValueError("HMAC key must be at least 16 bytes")
        self._key = key

    def hash_ip(self, ip: str) -> str:
        return "h:" + hmac.new(self._key, ip.encode("utf-8"), hashlib.sha256).hexdigest()[:16]

    def sanitize_record(self, rec: dict) -> dict:
        path = (rec.get("path") or "").split("?", 1)[0][:512]
        referer = (rec.get("referer") or "").split("?", 1)[0][:256] or None
        ua = rec.get("ua")
        return {
            "ts": rec.get("ts"),
            "ip": self.hash_ip(rec.get("ip", "")),
            "method": rec.get("method"),
            "path": path,
            "status": rec.get("status"),
            "bytes": rec.get("bytes"),
            "ua": ua[:256] if ua else None,
            "referer": referer,
            # note: no "raw" — the original line can carry cookies/queries
        }


def load_hmac_key(path) -> bytes:
    raw = Path(path).read_text(encoding="utf-8").strip()
    try:
        key = base64.b64decode(raw, validate=True)
    except ValueError:
        key = raw.encode("utf-8")
    if len(key) < 16:
        raise ValueError(f"{path}: HMAC key too short ({len(key)} bytes, need >= 16)")
    return key


def load_sanitizer(cfg: dict) -> Sanitizer:
    key_file = cfg.get("sanitizer", {}).get("hmac_key_file")
    if key_file and Path(key_file).exists():
        return Sanitizer(load_hmac_key(key_file))
    # dev fallback: ephemeral in-memory key; hashes never leave this process
    return Sanitizer(secrets.token_bytes(32))


def sanitize_batch(records: list, sanitizer: Sanitizer, max_n: int = 50) -> list:
    """Sanitize a batch, keeping the most recent max_n records."""
    return [sanitizer.sanitize_record(r) for r in records[-max_n:]]
