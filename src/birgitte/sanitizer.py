"""Sanitize records before anything leaves the box.

IPs are HMAC-hashed with a key that stays local (0600 file, or ephemeral
in-memory for dev). Query strings, cookies, bodies, and the raw log line are
stripped; long fields are truncated. Cookies, bodies and the raw line are never
forwarded (the output is a field whitelist). `hash_ips` and `drop_query_strings`
can be turned off for local-only debugging; config validation refuses that
unless gateway.mode is local, so nothing identifying leaves the box.
"""

import base64
import hashlib
import hmac
import secrets
from pathlib import Path


class Sanitizer:
    def __init__(self, key: bytes, hash_ips: bool = True, drop_query_strings: bool = True):
        if len(key) < 16:
            raise ValueError("HMAC key must be at least 16 bytes")
        self._key = key
        self.hash_ips = hash_ips
        self.drop_query_strings = drop_query_strings

    def hash_ip(self, ip: str) -> str:
        """The token that stands for `ip` in prompts (the IP itself if hash_ips is off)."""
        if not self.hash_ips:
            return ip
        return "h:" + hmac.new(self._key, ip.encode("utf-8"), hashlib.sha256).hexdigest()[:16]

    def _url(self, value) -> str:
        value = value or ""
        return value.split("?", 1)[0] if self.drop_query_strings else value

    def sanitize_record(self, rec: dict) -> dict:
        path = self._url(rec.get("path"))[:512]
        referer = self._url(rec.get("referer"))[:256] or None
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
    scfg = cfg.get("sanitizer", {})
    opts = {
        "hash_ips": scfg.get("hash_ips", True),
        "drop_query_strings": scfg.get("drop_query_strings", True),
    }
    key_file = scfg.get("hmac_key_file")
    if key_file and Path(key_file).exists():
        return Sanitizer(load_hmac_key(key_file), **opts)
    # dev fallback: ephemeral in-memory key; hashes never leave this process
    return Sanitizer(secrets.token_bytes(32), **opts)


def sanitize_batch(records: list, sanitizer: Sanitizer, max_n: int = 50) -> list:
    """Sanitize a batch, keeping the most recent max_n records."""
    return [sanitizer.sanitize_record(r) for r in records[-max_n:]]
