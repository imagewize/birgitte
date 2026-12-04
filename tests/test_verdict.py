"""Verdict tests: prompt privacy, parsing/validation, client errors, Judge routing."""

import http.client
import json

import pytest

from birgitte.sanitizer import Sanitizer
from birgitte.triage import Batch
from birgitte.verdict import (
    GatewayError,
    Judge,
    VerdictClient,
    VerdictError,
    build_verdict_prompt,
    mock_transport,
    parse_verdict,
)

KEY = b"0123456789abcdef0123456789abcdef"


def test_parse_verdict_plain_and_fenced():
    v = parse_verdict('{"verdict": "block", "severity": "high", "confidence": 0.9, "reason": "x"}')
    assert v["verdict"] == "block" and v["severity"] == "high" and v["confidence"] == 0.9
    v2 = parse_verdict('```json\n{"verdict": "allow"}\n```')
    assert v2["verdict"] == "allow" and v2["severity"] == "medium"  # defaults


def test_parse_verdict_rejects_garbage():
    for bad in ("", "not json", '{"verdict": "maybe"}', "[1, 2]"):
        with pytest.raises(VerdictError):
            parse_verdict(bad)


def test_prompt_contains_no_raw_ips_or_queries():
    s = Sanitizer(KEY)
    rec = {
        "ts": "t",
        "ip": "203.0.113.10",
        "method": "GET",
        "path": "/a?q=secret",
        "status": 200,
        "ua": "sqlmap/1.7.5",
        "raw": "raw line with 203.0.113.10",
    }
    msgs = build_verdict_prompt([s.sanitize_record(rec)])
    blob = json.dumps(msgs)
    assert "203.0.113.10" not in blob and "q=secret" not in blob and "raw line" not in blob
    assert "sqlmap" in blob  # UA is kept (truncated), it is the signal


def test_client_success_and_gateway_error():
    c = VerdictClient("http://127.0.0.1:11434/v1", "ministral-3:3b", transport=mock_transport)
    out = c.complete([{"role": "user", "content": "sqlmap"}])
    assert parse_verdict(out)["verdict"] == "block"

    def boom(url, payload, timeout):
        raise OSError("connection refused")

    c2 = VerdictClient("http://127.0.0.1:9/v1", "m", transport=boom)
    with pytest.raises(GatewayError):
        c2.complete([{"role": "user", "content": "x"}])


def _gw(mode):
    return {
        "mode": mode,
        "local_url": "http://127.0.0.1:11434/v1",
        "api_url": "http://127.0.0.1:4000",
        "model": "ministral-3:3b",
        "api_model": "deepseek-chat",
        "timeout_s": 2,
        "max_prompt_records": 50,
    }


def _batch():
    rec = {
        "ts": "t",
        "ip": "198.51.100.7",
        "method": "GET",
        "path": "/x?id=1 UNION SELECT",
        "status": 500,
        "ua": "sqlmap/1.7.5",
    }
    return Batch(opened_at=0.0, records=[rec])


def test_judge_local_mode():
    j = Judge(_gw("local"), Sanitizer(KEY), transport=mock_transport)
    v = j.judge_batch(_batch())
    assert v["verdict"] == "block" and "escalated_to_api" not in v


def test_judge_local_mode_fail_open_raises():
    def boom(url, payload, timeout):
        raise OSError("down")

    j = Judge(_gw("local"), Sanitizer(KEY), transport=boom)
    with pytest.raises(GatewayError):
        j.judge_batch(_batch())


def test_judge_hybrid_escalates_low_confidence_challenge():
    rec = {
        "ts": "t",
        "ip": "198.51.100.66",
        "method": "POST",
        "path": "/wp-login.php",
        "status": 404,
        "ua": "Mozilla/5.0",
    }
    calls = []

    def transport(url, payload, timeout):
        calls.append(url)
        return mock_transport(url, payload, timeout)

    j = Judge(_gw("hybrid"), Sanitizer(KEY), transport=transport)
    v = j.judge_batch(Batch(opened_at=0.0, records=[rec]))
    # mock says challenge @ 0.5 -> hybrid escalates to the api leg
    assert v["escalated_to_api"] is True
    assert len(calls) == 2 and calls[0] != calls[1]


def test_judge_hybrid_falls_back_to_api_on_local_error():
    state = {"n": 0}

    def transport(url, payload, timeout):
        state["n"] += 1
        if "11434" in url:
            raise OSError("ollama down")
        return mock_transport(url, payload, timeout)

    j = Judge(_gw("hybrid"), Sanitizer(KEY), transport=transport)
    v = j.judge_batch(_batch())
    assert v["escalated_to_api"] is True and "local_error" in v


def test_judge_api_mode():
    j = Judge(_gw("api"), Sanitizer(KEY), transport=mock_transport)
    v = j.judge_batch(_batch())
    assert v["verdict"] == "block"


def test_parse_verdict_offenders_validated():
    v = parse_verdict('{"verdict":"block","offenders":["h:a","h:a",3,null,"h:b"]}')
    assert v["offenders"] == ["h:a", "h:b"]
    assert parse_verdict('{"verdict":"allow"}')["offenders"] == []
    assert parse_verdict('{"verdict":"block","offenders":"h:a"}')["offenders"] == []


def test_mock_verdict_names_only_attacking_hashes():
    san = Sanitizer(KEY)
    recs = [
        {"ip": "198.51.100.7", "path": "/x", "ua": "sqlmap/1.7.5", "method": "GET", "status": 500},
        {"ip": "203.0.113.9", "path": "/blog", "ua": "Mozilla/5.0", "method": "GET", "status": 200},
    ]
    j = Judge(_gw("local"), san, transport=mock_transport)
    v = j.judge_batch(Batch(opened_at=0.0, records=recs))
    assert v["offenders"] == [san.hash_ip("198.51.100.7")]


@pytest.mark.parametrize(
    "exc",
    [
        http.client.IncompleteRead(b""),
        http.client.BadStatusLine("garbage"),
        UnicodeDecodeError("utf-8", b"\xff", 0, 1, "bad byte"),
    ],
)
def test_client_wraps_non_oserror_transport_failures(exc):
    def broken(url, payload, timeout):
        raise exc

    c = VerdictClient("http://127.0.0.1:11434/v1", "m", transport=broken)
    with pytest.raises(GatewayError):
        c.complete([])
