"""Parser tests: combined, JSON, malformed input."""

from birgitte.logparse import parse_line

COMBINED = (
    '203.0.113.10 - - [04/Dec/2026:10:15:30 +0000] "GET /index.html HTTP/1.1" '
    '200 1234 "-" "Mozilla/5.0 (X11; Linux x86_64)"'
)


def test_combined_line():
    rec = parse_line(COMBINED, source="test")
    assert rec["ip"] == "203.0.113.10"
    assert rec["method"] == "GET"
    assert rec["path"] == "/index.html"
    assert rec["proto"] == "HTTP/1.1"
    assert rec["status"] == 200 and isinstance(rec["status"], int)
    assert rec["bytes"] == 1234
    assert rec["ua"] == "Mozilla/5.0 (X11; Linux x86_64)"
    assert rec["referer"] is None
    assert rec["ts"] == "2026-12-04T10:15:30+00:00"
    assert rec["source"] == "test"
    assert rec["raw"] == COMBINED


def test_trellis_main_format_with_xff():
    # Trellis nginx `main` log_format appends "$http_x_forwarded_for" as a
    # fifth quoted field (roles/nginx/templates/nginx.conf.j2).
    line = (
        '203.0.113.10 - - [04/Dec/2026:10:15:30 +0000] "GET /wp-login.php HTTP/1.1" '
        '404 153 "https://example.com/" "sqlmap/1.7.5" "198.51.100.23"'
    )
    rec = parse_line(line, source="test")
    assert rec["ip"] == "203.0.113.10"
    assert rec["path"] == "/wp-login.php"
    assert rec["status"] == 404
    assert rec["ua"] == "sqlmap/1.7.5"
    assert rec["xff"] == "198.51.100.23"


def test_trellis_main_format_xff_dash():
    line = (
        '203.0.113.10 - - [04/Dec/2026:10:15:30 +0000] "GET / HTTP/1.1" '
        '200 1234 "-" "Mozilla/5.0" "-"'
    )
    rec = parse_line(line)
    assert rec["xff"] is None


def test_combined_dash_bytes_and_offset():
    line = '198.51.100.7 - - [04/Dec/2026:23:59:59 -0500] "GET /x HTTP/1.1" 304 - "-" "curl/8.5.0"'
    rec = parse_line(line)
    assert rec["bytes"] == 0
    assert rec["ts"] == "2026-12-05T04:59:59+00:00"  # converted to UTC


def test_json_line():
    line = (
        '{"time":"2026-12-04T10:15:34Z","remote_addr":"203.0.113.12",'
        '"request":"GET /api/v1/users HTTP/2.0","status":200,"body_bytes_sent":512,'
        '"http_user_agent":"curl/8.5.0","request_time":0.012}'
    )
    rec = parse_line(line)
    assert rec["ip"] == "203.0.113.12"
    assert rec["method"] == "GET"
    assert rec["path"] == "/api/v1/users"
    assert rec["proto"] == "HTTP/2.0"
    assert rec["status"] == 200 and rec["bytes"] == 512
    assert rec["ua"] == "curl/8.5.0"
    assert rec["ts"] == "2026-12-04T10:15:34Z"


def test_json_epoch_ts():
    rec = parse_line(
        '{"time": 1764860134, "remote_addr": "203.0.113.13", '
        '"request": "GET / HTTP/1.1", "status": 200}'
    )
    assert rec["ts"].endswith("+00:00") and "T" in rec["ts"]


def test_malformed_and_empty():
    assert parse_line("this is not a log line") is None
    assert parse_line("") is None
    assert parse_line("   \n") is None
    assert parse_line("{not valid json") is None
    assert parse_line('["a", "list"]') is None
