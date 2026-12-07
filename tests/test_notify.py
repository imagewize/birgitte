"""Phase 5 email notifier: severity grading, rate limiting, sendmail pipe, digest."""

import subprocess
from pathlib import Path
from types import SimpleNamespace

import pytest
import yaml

from birgitte.notify import (
    DigestBuffer,
    EmailNotifier,
    RateLimiter,
    severity_of,
    summarize,
)

EXAMPLE = Path(__file__).parent.parent / "config.example.yaml"


class FakeClock:
    def __init__(self, start=1_000_000.0):
        self.now = start

    def __call__(self):
        return self.now

    def advance(self, seconds):
        self.now += seconds


class FakeRunner:
    """Captures the sendmail argv + message; can be told to fail."""

    def __init__(self, returncode=0, stderr=""):
        self.calls: list[tuple[list[str], str]] = []
        self.returncode = returncode
        self.stderr = stderr

    def __call__(self, argv, message):
        self.calls.append((argv, message))
        return subprocess.CompletedProcess(argv, self.returncode, "", self.stderr)


def make_notifier(clock=None, runner=None, **overrides):
    alerts = {
        "rate_limit_per_minute": 10,
        "digest": "off",
        "email": {
            "enabled": True,
            "to": "ops@example.com",
            "from": "birgitte@example.com",
            "sendmail_path": "/usr/sbin/sendmail",
            "min_severity": "high",
            "subject_prefix": "[birgitte]",
        },
    }
    for dotted, value in overrides.items():
        parts = dotted.split(".")
        if len(parts) == 2:
            alerts[parts[0]][parts[1]] = value
        else:
            alerts[dotted] = value
    return EmailNotifier(alerts, runner=runner or FakeRunner(), clock=clock or FakeClock())


BLOCK_VERDICT = {
    "type": "verdict",
    "verdict": "block",
    "severity": "critical",
    "confidence": 0.97,
    "reason": "known scanner",
    "offenders": ["h:x"],
}
ENFORCEMENT = {
    "type": "enforcement",
    "action": "block",
    "ip": "198.51.100.23",
    "mode": "dry-run",
    "ok": True,
    "severity": "critical",
    "reason": "known scanner",
}
ALERT = {"type": "alert", "level": "error", "error": "verdict failed, fail-open: down"}


# --- severity grading ---------------------------------------------------------


@pytest.mark.parametrize(
    "event,expected",
    [
        (ALERT, "high"),
        ({"type": "alert", "level": "warning", "error": "cap"}, "medium"),
        (BLOCK_VERDICT, "critical"),
        ({"type": "verdict", "verdict": "block", "severity": "low"}, "low"),
        ({"type": "verdict", "verdict": "block"}, "high"),  # no severity -> high
        ({"type": "verdict", "verdict": "challenge", "severity": "medium"}, "medium"),
        ({"type": "verdict", "verdict": "allow"}, "low"),
        (ENFORCEMENT, "critical"),
        ({**ENFORCEMENT, "severity": None}, "high"),
        ({**ENFORCEMENT, "ok": False, "error": "nft crash"}, "high"),
        ({**ENFORCEMENT, "action": "unblock"}, "low"),
        ({"type": "usage"}, "low"),
    ],
)
def test_severity_of(event, expected):
    assert severity_of(event) == expected


def test_summarize_one_liners():
    assert "block" in summarize(BLOCK_VERDICT) and "known scanner" in summarize(BLOCK_VERDICT)
    assert "198.51.100.23" in summarize(ENFORCEMENT)
    assert "fail-open" in summarize(ALERT)


# --- rate limiter -------------------------------------------------------------


def test_rate_limiter_window():
    clock = FakeClock()
    rl = RateLimiter(3, clock=clock)
    assert [rl.allow() for _ in range(3)] == [True, True, True]
    assert rl.allow() is False
    clock.advance(30)  # still inside the 60s window: nothing freed
    assert rl.allow() is False
    clock.advance(31)  # all three sends are now older than 60s
    assert [rl.allow() for _ in range(3)] == [True, True, True]
    assert rl.allow() is False


# --- sending ------------------------------------------------------------------


def test_sendmail_path_with_arguments_is_split():
    runner = FakeRunner()
    n = make_notifier(runner=runner, **{"email.sendmail_path": "/opt/mailpit/mailpit sendmail"})
    assert n.send("s", "b") == {"ok": True}
    ((argv, _),) = runner.calls
    assert argv == ["/opt/mailpit/mailpit", "sendmail", "-t"]


def test_sendmail_path_with_quoted_spaces():
    runner = FakeRunner()
    n = make_notifier(runner=runner, **{"email.sendmail_path": '"/opt/my dir/sendmail"'})
    n.send("s", "b")
    ((argv, _),) = runner.calls
    assert argv == ["/opt/my dir/sendmail", "-t", "-oi"]


def test_unbalanced_quote_in_sendmail_path_fails_open():
    n = make_notifier(**{"email.sendmail_path": '"/opt/broken'})
    result = n.send("s", "b")
    assert result["ok"] is False


def test_send_pipes_full_message_to_sendmail():
    runner = FakeRunner()
    n = make_notifier(runner=runner)
    result = n.send("CRITICAL: test", "body text\n")
    assert result == {"ok": True}
    ((argv, message),) = runner.calls
    assert argv == ["/usr/sbin/sendmail", "-t", "-oi"]
    assert "Subject: [birgitte] CRITICAL: test" in message
    assert "From: birgitte@example.com" in message
    assert "To: ops@example.com" in message
    assert "Content-Type: text/plain" in message
    assert message.endswith("body text\n")


def test_send_failure_returns_error_and_never_raises():
    n = make_notifier(runner=FakeRunner(returncode=1, stderr="no such user"))
    result = n.send("s", "b")
    assert result["ok"] is False and "no such user" in result["error"]


def test_send_runner_oserror_is_caught():
    def boom(argv, message):
        raise OSError("sendmail binary missing")

    n = make_notifier(runner=boom)
    result = n.send("s", "b")
    assert result["ok"] is False and "sendmail binary missing" in result["error"]


def test_disabled_notifier_skips_everything():
    runner = FakeRunner()
    n = make_notifier(runner=runner, **{"email.enabled": False})
    assert n.notify(BLOCK_VERDICT) is None
    assert n.send("s", "b")["skipped"] == "email disabled"
    assert runner.calls == []


# --- notify: severity gate + rate limit + digest -------------------------------


def test_notify_emails_only_at_or_above_min_severity():
    runner = FakeRunner()
    n = make_notifier(runner=runner)
    assert n.notify({"type": "verdict", "verdict": "allow"}) is None  # low
    assert n.notify({"type": "verdict", "verdict": "challenge"}) is None  # medium
    assert runner.calls == []
    result = n.notify(BLOCK_VERDICT)  # critical
    assert result == {"ok": True}
    assert len(runner.calls) == 1
    message = runner.calls[0][1]
    assert "CRITICAL" in message
    # readable summary first, full event JSON kept at the bottom
    assert "birgitte CRITICAL" in message
    assert "Verdict: BLOCK - known scanner" in message
    assert "Raw event:" in message
    assert '"verdict": "block"' in message


def test_notify_respects_min_severity_medium():
    runner = FakeRunner()
    n = make_notifier(runner=runner, **{"email.min_severity": "medium"})
    assert n.notify({"type": "verdict", "verdict": "challenge"}) == {"ok": True}
    assert n.notify({"type": "verdict", "verdict": "allow"}) is None


def test_notify_rate_limits_alert_storms():
    clock = FakeClock()
    runner = FakeRunner()
    n = make_notifier(clock=clock, runner=runner, **{"rate_limit_per_minute": 2})
    assert n.notify(ALERT) == {"ok": True}
    assert n.notify(ENFORCEMENT) == {"ok": True}
    third = n.notify(BLOCK_VERDICT)
    assert third == {"ok": True, "skipped": "rate_limited"}
    assert len(runner.calls) == 2
    clock.advance(61)
    assert n.notify(ALERT) == {"ok": True}
    assert len(runner.calls) == 3


def test_every_event_feeds_the_digest_even_below_the_gate():
    n = make_notifier()
    n.notify({"type": "verdict", "verdict": "allow"})
    n.notify(BLOCK_VERDICT)
    assert n.digest.total == 2
    assert n.digest.by_severity == {"low": 1, "critical": 1}
    assert n.digest.by_type == {"verdict": 2}
    assert [e for e in n.digest.notable] == [BLOCK_VERDICT]  # only high/critical kept


# --- digest -------------------------------------------------------------------


STATS = {
    "requests_emitted": 12345,
    "parse_errors": 2,
    "ring_kept": 10000,
    "ring_dropped": 2345,
    "triage": {"scored": 12345, "suspicious": 87, "batches": 3},
    "llm_today": {
        "calls": 3,
        "prompt_tokens": 1000,
        "completion_tokens": 26,
        "est_cost_usd": 0.0001,
    },
    "llm_month": {
        "calls": 12,
        "prompt_tokens": 4000,
        "completion_tokens": 100,
        "est_cost_usd": 0.0006,
    },
}


def test_digest_off_never_sends():
    n = make_notifier()
    assert n.maybe_digest(STATS) is None


def test_digest_disabled_with_email_off():
    clock = FakeClock()
    n = make_notifier(clock=clock, digest="daily", **{"email.enabled": False})
    clock.advance(90000)
    assert n.maybe_digest(STATS) is None


def test_daily_digest_fires_once_per_interval_and_resets():
    clock = FakeClock()
    runner = FakeRunner()
    n = make_notifier(clock=clock, runner=runner, digest="daily")
    n.notify(BLOCK_VERDICT)  # also emailed as an alert (critical >= high)
    n.notify(ALERT)
    assert len(runner.calls) == 2
    assert n.maybe_digest(STATS) is None  # not due yet
    clock.advance(86401)
    result = n.maybe_digest(STATS)
    assert result == {"ok": True}
    argv, message = runner.calls[-1]  # the digest is the last send
    assert argv[0] == "/usr/sbin/sendmail"
    assert "digest (daily)" in message
    assert "requests parsed: 12345 (2 unparseable)" in message
    assert "suspicious 87" in message
    assert "verdict model month: 12 calls" in message
    assert "Incidents: 2 events (critical=1, high=1)" in message
    assert "verdict block (critical): known scanner" in message
    # buffer reset, next digest a full interval later
    assert n.digest.total == 0
    clock.advance(86399)
    assert n.maybe_digest(STATS) is None
    clock.advance(2)
    assert n.maybe_digest(STATS) == {"ok": True}
    assert len(runner.calls) == 4  # 2 alert emails + 2 digests


def test_weekly_digest_interval():
    clock = FakeClock()
    n = make_notifier(clock=clock, digest="weekly")
    clock.advance(86400)
    assert n.maybe_digest(STATS) is None
    clock.advance(7 * 86400 - 86400 + 1)
    assert n.maybe_digest(STATS) == {"ok": True}


def test_digest_caps_notable_events():
    buf = DigestBuffer(clock=FakeClock())
    for i in range(100):
        buf.add(ALERT, "high")
    assert len(buf.notable) == 50
    assert buf.total == 100


# --- example config produces a working notifier --------------------------------


def test_example_config_alerts_build_a_notifier():
    cfg = yaml.safe_load(EXAMPLE.read_text())
    runner = FakeRunner()
    n = EmailNotifier(cfg["alerts"], runner=runner)
    assert n.enabled and n.to == "root@localhost"
    assert n.digest_mode == "daily"
    assert n.min_severity == "high"
    assert n.notify(BLOCK_VERDICT) == {"ok": True}
    assert "To: root@localhost" in runner.calls[0][1]


def test_tail_pipeline_emails_failopen_alert_on_seeded_attack(tmp_path):
    """End-to-end leg: real tailer + triage + handle_batch + notifier. Gateway
    down -> fail-open alert -> exactly one email through the (fake) sendmail."""
    from birgitte.cli import handle_batch
    from birgitte.enforcement import Enforcer
    from birgitte.ringbuffer import RingBuffer
    from birgitte.tailer import LogTailer
    from birgitte.triage import TriageEngine
    from birgitte.verdict import GatewayError

    log = tmp_path / "access.log"
    log.write_text("", encoding="utf-8")
    clock = FakeClock()
    engine = TriageEngine(window_seconds=1000, batch_max_lines=50, now=clock)
    ring = RingBuffer(maxlen=100)
    runner = FakeRunner()
    notifier = make_notifier(clock=clock, runner=runner)
    events = []

    class DownJudge:
        sanitizer = SimpleNamespace(hash_ip=lambda ip: "h:" + ip)

        def judge_batch(self, batch):
            raise GatewayError("connection refused")

    enforcer = Enforcer(
        {"mode": "dry-run", "audit_log": str(tmp_path / "audit.log")},
        runner=lambda *a, **k: subprocess.CompletedProcess(a, 0, "", ""),
    )

    def emit(obj):
        events.append(obj)
        if obj.get("type") in ("alert", "verdict", "enforcement"):
            notifier.notify(obj)

    def emit_batch(batch):
        handle_batch(batch, DownJudge(), enforcer, emit)

    tailer = LogTailer(
        [log],
        ring,
        on_record=lambda rec: emit_batch(engine.process(rec)),
        on_tick=lambda: emit_batch(engine.maybe_flush()),
        start_at_end=False,
    )
    ts = "[04/Dec/2026:10:15:30 +0000]"
    normal = f'203.0.113.10 - - {ts} "GET /a HTTP/1.1" 200 10 "-" "Mozilla/5.0"\n'
    with open(log, "a", encoding="utf-8") as fh:
        fh.write(normal)
    tailer.poll_once()
    assert runner.calls == []  # normal traffic: no batch, no email
    with open(log, "a", encoding="utf-8") as fh:
        fh.write(
            '198.51.100.23 - - [04/Dec/2026:10:15:32 +0000] "GET /.env HTTP/1.0" '
            '404 153 "-" "sqlmap/1.7.5"\n'
        )
    tailer.poll_once()
    assert runner.calls == []  # batch still open, window not elapsed
    clock.advance(1001)
    tailer.poll_once()  # tick closes the batch -> verdict fails -> fail-open alert
    assert [e["type"] for e in events] == ["alert"]
    assert len(runner.calls) == 1
    argv, message = runner.calls[0]
    assert argv == ["/usr/sbin/sendmail", "-t", "-oi"]
    assert "To: ops@example.com" in message
    assert "HIGH" in message and "fail-open" in message


# --- readable email body --------------------------------------------------------


def test_format_body_dry_run_enforcement_is_readable():
    from birgitte.notify import format_body

    event = {
        **ENFORCEMENT,
        "dry_run": True,
        "ip_score": 1.5,
        "ip_reasons": ["tool_ua", "critical_path:env-file"],
        "ttl_seconds": 3600,
        "would_run": ["nft", "add", "element"],
    }
    body = format_body(event, "high", "2026-12-06 01:11 UTC")
    assert body.startswith("birgitte HIGH - 2026-12-06 01:11 UTC")
    assert "DRY RUN - would block 198.51.100.23 (nothing was blocked)" in body
    assert "tool_ua, critical_path:env-file" in body
    assert "60 min" in body
    assert "nft add element" in body
    assert '"action": "block"' in body  # raw event retained
    body.encode("ascii")


def test_format_body_live_and_failed_enforcement():
    from birgitte.notify import format_body

    live = format_body({**ENFORCEMENT, "mode": "live"}, "high", "t")
    assert "Blocked 198.51.100.23" in live
    assert "DRY RUN" not in live
    failed = format_body({**ENFORCEMENT, "ok": False, "error": "nft: no table"}, "high", "t")
    assert "FAILED to block 198.51.100.23: nft: no table" in failed


def test_format_body_unknown_type_falls_back_to_json():
    from birgitte.notify import format_body

    body = format_body({"type": "weird", "x": 1}, "high", "t")
    assert '"type": "weird"' in body


# --- per-IP cooldown ------------------------------------------------------------


def _block(ip="198.51.100.9", ok=True):
    return {"type": "enforcement", "action": "block", "ip": ip, "ok": ok, "severity": "high"}


def test_ip_cooldown_sends_one_alert_per_ip_then_again_after_it_expires():
    clock, runner = FakeClock(), FakeRunner()
    n = make_notifier(clock=clock, runner=runner, ip_cooldown_seconds=3600)
    assert n.notify(_block())["ok"]
    clock.advance(1800)
    assert n.notify(_block())["skipped"] == "ip_cooldown"
    assert n.notify(_block("203.0.113.5"))["ok"]  # other IPs are unaffected
    clock.advance(1801)
    assert n.notify(_block())["ok"]
    assert len(runner.calls) == 3


def test_ip_cooldown_default_is_a_day_and_zero_disables_it():
    assert make_notifier().cooldown.seconds == 86400
    runner = FakeRunner()
    n = make_notifier(runner=runner, ip_cooldown_seconds=0)
    n.notify(_block())
    n.notify(_block())
    assert len(runner.calls) == 2


def test_ip_cooldown_never_holds_failures_or_ipless_events():
    runner = FakeRunner()
    n = make_notifier(runner=runner)
    n.notify(_block())
    assert n.notify(_block(ok=False))["ok"]
    assert n.notify({"type": "alert", "level": "error", "error": "x"})["ok"]


def test_ip_cooldown_does_not_start_when_the_send_fails():
    runner = FakeRunner(returncode=1, stderr="smtp down")
    n = make_notifier(runner=runner)
    assert not n.notify(_block())["ok"]
    runner.returncode = 0
    assert n.notify(_block())["ok"]
