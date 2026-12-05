"""Phase 5 webhook notifier: payload shapes, gating, rate limit, fail-open, real HTTP."""

import json
import threading
import urllib.error
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

import pytest
import yaml

from birgitte.config import ConfigError, load_config
from birgitte.notify import WebhookNotifier, webhook_url_ok

EXAMPLE = Path(__file__).parent.parent / "config.example.yaml"
URL = "https://hooks.example.com/services/T000/B000/SECRETSECRET"
BLOCK = {
    "type": "verdict",
    "verdict": "block",
    "severity": "critical",
    "reason": "known scanner",
}
LOW = {"type": "verdict", "verdict": "allow"}


class Clock:
    now = 1_000_000.0

    def __call__(self):
        return self.now


class Poster:
    def __init__(self, status=200, exc=None):
        self.calls = []
        self.status = status
        self.exc = exc

    def __call__(self, url, payload, timeout):
        self.calls.append((url, payload, timeout))
        if self.exc:
            raise self.exc
        return self.status


def make(kind="slack", poster=None, **hook):
    cfg = {
        "webhook_url": URL,
        "rate_limit_per_minute": 10,
        "webhook": {"enabled": True, "kind": kind, "chat_id": "42", **hook},
    }
    return WebhookNotifier(cfg, poster=poster or Poster(), clock=Clock())


def test_disabled_without_url_or_flag():
    assert not WebhookNotifier({"webhook": {"enabled": True}}).enabled
    assert not WebhookNotifier({"webhook_url": URL, "webhook": {"enabled": False}}).enabled
    assert (
        WebhookNotifier({"webhook_url": URL, "webhook": {"enabled": False}}).notify(BLOCK) is None
    )


def test_slack_payload():
    poster = Poster()
    assert make("slack", poster).notify(BLOCK) == {"ok": True}
    ((url, payload, timeout),) = poster.calls
    assert url == URL and timeout == 10.0
    assert payload == {"text": "[birgitte] CRITICAL: verdict block (critical): known scanner"}


def test_telegram_payload_carries_chat_id():
    poster = Poster()
    make("telegram", poster).notify(BLOCK)
    payload = poster.calls[0][1]
    assert payload["chat_id"] == "42"
    assert payload["text"].startswith("[birgitte] CRITICAL:")


def test_generic_payload_has_event():
    poster = Poster()
    make("generic", poster).notify(BLOCK)
    payload = poster.calls[0][1]
    assert payload["source"] == "birgitte" and payload["severity"] == "critical"
    assert payload["event"] == BLOCK and "summary" in payload


def test_severity_gate():
    poster = Poster()
    n = make(poster=poster)
    assert n.notify(LOW) is None
    assert poster.calls == []
    assert make(poster=poster, min_severity="low").notify(LOW) == {"ok": True}


def test_rate_limited_then_recovers():
    poster = Poster()
    n = WebhookNotifier(
        {"webhook_url": URL, "rate_limit_per_minute": 2, "webhook": {"enabled": True}},
        poster=poster,
        clock=(clock := Clock()),
    )
    assert n.notify(BLOCK) == {"ok": True}
    assert n.notify(BLOCK) == {"ok": True}
    assert n.notify(BLOCK) == {"ok": True, "skipped": "rate_limited"}
    assert len(poster.calls) == 2
    clock.now += 61
    assert n.notify(BLOCK) == {"ok": True}


@pytest.mark.parametrize(
    "poster,needle",
    [
        (Poster(exc=urllib.error.HTTPError(URL, 404, "Not Found", {}, None)), "HTTP 404"),
        (Poster(exc=urllib.error.URLError("connection refused")), "connection refused"),
        (Poster(exc=TimeoutError("timed out")), "timed out"),
        (Poster(status=500), "HTTP 500"),
    ],
)
def test_failures_fail_open_and_never_leak_the_url(poster, needle):
    result = make(poster=poster).notify(BLOCK)
    assert result["ok"] is False and needle in result["error"]
    assert "SECRETSECRET" not in result["error"] and "hooks.example.com" not in result["error"]


@pytest.mark.parametrize(
    "url,ok",
    [
        ("https://hooks.slack.com/services/x", True),
        ("http://127.0.0.1:9/x", True),
        ("http://localhost/x", True),
        ("http://hooks.example.com/x", False),
        ("ftp://hooks.example.com/x", False),
        ("https://", False),
        ("not a url", False),
    ],
)
def test_url_policy(url, ok):
    assert webhook_url_ok(url) is ok


class _Handler(BaseHTTPRequestHandler):
    received = []
    status = 200

    def do_POST(self):
        body = self.rfile.read(int(self.headers["Content-Length"]))
        type(self).received.append((self.path, self.headers["Content-Type"], json.loads(body)))
        self.send_response(type(self).status)
        self.end_headers()

    def log_message(self, *args):
        pass


@pytest.fixture
def server():
    _Handler.received, _Handler.status = [], 200
    srv = HTTPServer(("127.0.0.1", 0), _Handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{srv.server_port}"
    srv.shutdown()


def _real(url):
    return WebhookNotifier(
        {"webhook_url": url + "/hook", "webhook": {"enabled": True, "kind": "slack"}}
    )


def test_real_http_post(server):
    assert _real(server).notify(BLOCK) == {"ok": True}
    ((path, ctype, payload),) = _Handler.received
    assert path == "/hook" and ctype == "application/json"
    assert payload["text"].startswith("[birgitte] CRITICAL:")


def test_real_http_error_status_reported(server):
    _Handler.status = 500
    result = _real(server).notify(BLOCK)
    assert result == {"ok": False, "error": "webhook: HTTP 500"}


def test_real_http_redirect_is_not_followed(server):
    _Handler.status = 302
    result = _real(server).notify(BLOCK)
    assert result["ok"] is False and "302" in result["error"]


def test_real_connection_refused_fails_open():
    result = _real("http://127.0.0.1:1").notify(BLOCK)
    assert result["ok"] is False and result["error"].startswith("webhook:")


def _cfg(tmp_path, **patch):
    cfg = yaml.safe_load(EXAMPLE.read_text())
    for k, v in patch.items():
        if k == "webhook_url":
            cfg["alerts"][k] = v
        else:
            cfg["alerts"]["webhook"][k] = v
    p = tmp_path / "c.yaml"
    p.write_text(yaml.safe_dump(cfg))
    return p


def test_example_config_has_webhook_off():
    assert load_config(EXAMPLE)["alerts"]["webhook"]["enabled"] is False


@pytest.mark.parametrize(
    "patch,needle",
    [
        ({"enabled": "yes"}, "enabled must be true or false"),
        ({"kind": "irc"}, "kind must be one of"),
        ({"min_severity": "urgent"}, "webhook.min_severity must be one of"),
        ({"timeout_s": 0}, "timeout_s must be a positive number"),
        (
            {"enabled": True, "webhook_url": "http://hooks.example.com/x"},
            "requires alerts.webhook_url",
        ),
        ({"enabled": True, "webhook_url": ""}, "requires alerts.webhook_url"),
        ({"enabled": True, "webhook_url": URL, "kind": "telegram", "chat_id": ""}, "chat_id"),
    ],
)
def test_webhook_config_rejected(tmp_path, patch, needle):
    with pytest.raises(ConfigError, match=needle):
        load_config(_cfg(tmp_path, **patch))


def test_valid_enabled_webhook_loads(tmp_path):
    load_config(_cfg(tmp_path, enabled=True, webhook_url=URL, kind="slack"))
