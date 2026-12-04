"""Parse nginx access-log lines (combined and JSON formats) into records."""

import json
import re
from datetime import datetime, timezone

COMBINED_RE = re.compile(
    r"^(?P<ip>\S+) (?P<ident>\S+) (?P<user>\S+) "
    r"\[(?P<time>[^\]]+)\] "
    r'"(?P<request>[^"]*)" '
    r"(?P<status>\d{3}) (?P<bytes>\d+|-)"
    r'(?: "(?P<referer>[^"]*)" "(?P<ua>[^"]*)")?'
    r'(?: "(?P<xff>[^"]*)")?'  # Trellis main format appends "$http_x_forwarded_for"
    r"\s*$"
)


def _iso_utc(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).isoformat()


def _normalize_ts(value) -> str | None:
    """Accept combined-style, ISO, or epoch timestamps; return ISO-8601 UTC when possible."""
    if value is None:
        return None
    if isinstance(value, (int, float)):
        return _iso_utc(datetime.fromtimestamp(value, tz=timezone.utc))
    s = str(value)
    if "/" in s and ":" in s:  # combined-style time_local, e.g. 04/Dec/2026:10:15:30 +0000
        try:
            return _iso_utc(datetime.strptime(s, "%d/%b/%Y:%H:%M:%S %z"))
        except ValueError:
            return s
    return s


def _split_request(request: str) -> tuple[str, str, str]:
    parts = request.split(" ")
    if len(parts) >= 3:
        return parts[0], " ".join(parts[1:-1]), parts[-1]
    if len(parts) == 2:
        return parts[0], parts[1], ""
    return "", request, ""


def _clean(value) -> str | None:
    """nginx logs '-' for absent fields; normalize that to None."""
    return value if value not in (None, "", "-") else None


def _record(ts, ip, request, status, nbytes, referer, ua, source, raw, xff=None) -> dict:
    method, path, proto = _split_request(request or "")
    return {
        "ts": ts,
        "ip": ip,
        "method": method,
        "path": path,
        "proto": proto,
        "status": int(status),
        "bytes": int(nbytes) if str(nbytes).isdigit() else 0,
        "referer": _clean(referer),
        "ua": _clean(ua),
        "xff": _clean(xff),
        "source": source,
        "raw": raw,
    }


def _parse_json_line(obj: dict, source: str, raw: str) -> dict:
    def pick(*names):
        for name in names:
            if obj.get(name) not in (None, ""):
                return obj[name]
        return None

    return _record(
        ts=_normalize_ts(pick("time", "@timestamp", "timestamp", "time_local")),
        ip=pick("remote_addr", "ip", "client_ip") or "",
        request=pick("request", "request_line") or "",
        status=pick("status", "status_code") or 0,
        nbytes=pick("body_bytes_sent", "bytes_sent", "bytes") or 0,
        referer=pick("http_referer", "referer"),
        ua=pick("http_user_agent", "user_agent", "ua"),
        source=source,
        raw=raw,
        xff=pick("http_x_forwarded_for", "x_forwarded_for", "xff"),
    )


def parse_line(line: str, source: str = "<stdin>") -> dict | None:
    """Return a normalized record dict, or None if the line is empty/unparseable."""
    raw = line.rstrip("\n")
    if not raw.strip():
        return None
    if raw.lstrip().startswith("{"):
        try:
            obj = json.loads(raw)
        except json.JSONDecodeError:
            return None
        if not isinstance(obj, dict):
            return None
        return _parse_json_line(obj, source, raw)
    m = COMBINED_RE.match(raw)
    if not m:
        return None
    g = m.groupdict()
    return _record(
        ts=_normalize_ts(g["time"]),
        ip=g["ip"],
        request=g["request"],
        status=g["status"],
        nbytes=g["bytes"],
        referer=g["referer"],
        ua=g["ua"],
        source=source,
        raw=raw,
        xff=g.get("xff"),
    )
