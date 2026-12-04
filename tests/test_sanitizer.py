"""Sanitizer tests: hashing, stripping, truncation, key loading."""

import base64

import pytest

from birgitte.sanitizer import Sanitizer, load_hmac_key, sanitize_batch

KEY = b"0123456789abcdef0123456789abcdef"


def test_hash_ip_deterministic_and_prefixed():
    s = Sanitizer(KEY)
    h1 = s.hash_ip("203.0.113.10")
    assert h1 == s.hash_ip("203.0.113.10")
    assert h1.startswith("h:") and len(h1) == 18
    assert h1 != s.hash_ip("203.0.113.11")


def test_short_key_rejected():
    with pytest.raises(ValueError):
        Sanitizer(b"short")


def test_sanitize_record_strips_sensitive_fields():
    s = Sanitizer(KEY)
    rec = {
        "ts": "2026-12-04T10:00:00+00:00",
        "ip": "203.0.113.10",
        "method": "GET",
        "path": "/search?q=secret&password=hunter2",
        "status": 200,
        "bytes": 10,
        "ua": "x" * 500,
        "referer": "https://example.com/login?token=abc",
        "source": "f",
        "raw": '203.0.113.10 - - [x] "GET /search?q=secret HTTP/1.1" 200 ...',
    }
    out = s.sanitize_record(rec)
    assert out["path"] == "/search"
    assert out["referer"] == "https://example.com/login"
    assert len(out["ua"]) == 256
    assert "raw" not in out
    assert "203.0.113.10" not in str(out)  # only the hash appears
    assert out["ip"].startswith("h:")


def test_sanitize_batch_keeps_latest():
    s = Sanitizer(KEY)
    recs = [{"ip": f"10.0.0.{i}", "path": f"/{i}"} for i in range(10)]
    out = sanitize_batch(recs, s, max_n=3)
    assert len(out) == 3


def test_load_hmac_key_base64(tmp_path):
    f = tmp_path / "hmac.key"
    f.write_text(base64.b64encode(KEY).decode() + "\n", encoding="utf-8")
    assert load_hmac_key(f) == KEY


def test_load_hmac_key_too_short(tmp_path):
    f = tmp_path / "hmac.key"
    f.write_text(base64.b64encode(b"tiny").decode(), encoding="utf-8")
    with pytest.raises(ValueError):
        load_hmac_key(f)


REC = {
    "ts": "2026-12-04T10:00:00+00:00",
    "ip": "203.0.113.10",
    "method": "GET",
    "path": "/a?token=secret",
    "referer": "https://example.com/p?x=1",
    "status": 200,
    "bytes": 1,
    "ua": "t",
    "raw": "cookie=abc",
}


def test_hash_ips_false_keeps_ip_and_hash_ip_is_identity():
    s = Sanitizer(KEY, hash_ips=False)
    assert s.sanitize_record(REC)["ip"] == "203.0.113.10"
    assert s.hash_ip("203.0.113.10") == "203.0.113.10"


def test_drop_query_strings_false_keeps_queries_but_never_raw():
    out = Sanitizer(KEY, drop_query_strings=False).sanitize_record(REC)
    assert out["path"] == "/a?token=secret" and out["referer"].endswith("?x=1")
    assert "raw" not in out


def test_defaults_hash_and_strip():
    out = Sanitizer(KEY).sanitize_record(REC)
    assert (
        out["ip"].startswith("h:")
        and out["path"] == "/a"
        and out["referer"] == "https://example.com/p"
    )


def test_load_sanitizer_honours_config_flags():
    from birgitte.sanitizer import load_sanitizer

    s = load_sanitizer({"sanitizer": {"hash_ips": False, "drop_query_strings": False}})
    assert s.hash_ips is False and s.drop_query_strings is False
    d = load_sanitizer({"sanitizer": {}})
    assert d.hash_ips is True and d.drop_query_strings is True
