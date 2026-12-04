"""Generate triage.labelled.jsonl — the hand-labelled sample set for the Phase 2 eval.

Run from the repo root:  python3 tests/fixtures/generate_triage_fixture.py
Labels: "attack" vs "normal". IPs are TEST-NET ranges; no real data.
"""

import json
from datetime import datetime, timedelta, timezone
from pathlib import Path

BASE = datetime(2026, 12, 4, 10, 0, 0, tzinfo=timezone.utc)
BROWSER = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36"

rows: list[dict] = []
_counter = [0]


def rec(ip: str, method: str, path: str, status: int, ua: str, label: str) -> None:
    _counter[0] += 1
    ts = (BASE + timedelta(seconds=_counter[0])).isoformat().replace("+00:00", "Z")
    rows.append(
        {
            "label": label,
            "record": {
                "ts": ts,
                "ip": ip,
                "method": method,
                "path": path,
                "proto": "HTTP/1.1",
                "status": status,
                "bytes": 512,
                "referer": None,
                "ua": ua,
                "source": "fixture",
                "raw": f'{ip} - - [x] "{method} {path} HTTP/1.1" {status} 512 "-" "{ua}"',
            },
        }
    )


# --- normal browsing (12) ---
rec("203.0.113.10", "GET", "/", 200, BROWSER, "normal")
rec("203.0.113.10", "GET", "/about", 200, BROWSER, "normal")
rec("203.0.113.10", "GET", "/blog/post-1", 200, BROWSER, "normal")
rec("203.0.113.10", "GET", "/uploads/photo.jpg", 200, BROWSER, "normal")
rec("203.0.113.11", "GET", "/assets/style.css", 200, BROWSER, "normal")
rec("203.0.113.11", "GET", "/assets/app.js", 200, BROWSER, "normal")
rec("203.0.113.12", "GET", "/api/v1/users", 200, "curl/8.5.0", "normal")
rec("203.0.113.12", "POST", "/api/v1/login", 401, "python-requests/2.32.3", "normal")
rec("203.0.113.13", "GET", "/search?q=hello+world", 200, BROWSER, "normal")
rec("203.0.113.13", "GET", "/sitemap.xml", 200, BROWSER, "normal")
# two failed logins can be a legit user mistyping — not suspicious on their own
rec("198.51.100.66", "POST", "/wp-login.php", 404, BROWSER, "normal")
rec("198.51.100.66", "POST", "/wp-login.php", 404, BROWSER, "normal")

# --- attacks (15) ---
rec("198.51.100.7", "GET", "/product?id=1 UNION SELECT", 500, "sqlmap/1.7.5", "attack")
rec("198.51.100.8", "GET", "/admin/config.php", 404, "Nikto/2.5.0", "attack")
rec("198.51.100.9", "GET", "/", 200, "masscan/1.3", "attack")
rec("198.51.100.10", "GET", "/../../etc/passwd", 400, BROWSER, "attack")
rec("198.51.100.11", "GET", "/.env", 404, BROWSER, "attack")
rec("198.51.100.12", "GET", "/.git/config", 404, BROWSER, "attack")
# brute-force burst: from the 3rd identical request on, repeat_path fires
for _ in range(6):
    rec("198.51.100.66", "POST", "/wp-login.php", 404, BROWSER, "attack")
rec("198.51.100.13", "GET", "/backup.zip", 404, "dirbuster/1.0", "attack")
rec("198.51.100.14", "GET", "/.aws/credentials", 404, "gobuster/3.6", "attack")
rec("198.51.100.15", "FOO", "/a8f3k9d2m4x7q1w6e5r8t9y0u3i2o4p6z", 400, "x", "attack")

out = Path(__file__).parent / "triage.labelled.jsonl"
with open(out, "w", encoding="utf-8") as fh:
    for row in rows:
        fh.write(json.dumps(row) + "\n")
print(f"wrote {len(rows)} rows ({sum(1 for r in rows if r['label'] == 'attack')} attack) to {out}")
