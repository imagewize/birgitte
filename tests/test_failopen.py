"""handle_batch is the fail-open boundary of the tail loop: it never raises."""

from types import SimpleNamespace

from birgitte.cli import handle_batch
from birgitte.triage import Batch
from birgitte.verdict import GatewayError, VerdictError

BATCH = Batch(opened_at=0.0, records=[{"ip": "198.51.100.23", "triage_score": 2.0}])
VERDICT = {"verdict": "block", "severity": "high", "confidence": 0.9, "offenders": ["h:x"]}


class Judge:
    sanitizer = SimpleNamespace(hash_ip=lambda ip: "h:x")

    def __init__(self, result):
        self.result = result

    def judge_batch(self, batch):
        if isinstance(self.result, Exception):
            raise self.result
        return self.result


class Enforcer:
    def __init__(self, result):
        self.result = result

    def apply_batch(self, batch, verdict, hash_ip=None):
        if isinstance(self.result, Exception):
            raise self.result
        return self.result


def run(judge, enforcer):
    out: list[dict] = []
    handle_batch(BATCH, judge, enforcer, out.append)
    return out


def test_none_batch_is_noop():
    out: list[dict] = []
    handle_batch(None, Judge(VERDICT), Enforcer([]), out.append)
    assert out == []


def test_known_gateway_errors_alert_and_continue():
    for exc in (GatewayError("down"), VerdictError("bad")):
        out = run(Judge(exc), Enforcer([]))
        assert [o["type"] for o in out] == ["alert"] and "fail-open" in out[0]["error"]


def test_unexpected_judge_exception_does_not_escape():
    out = run(Judge(RuntimeError("boom")), Enforcer([]))
    assert out[0]["type"] == "alert" and "RuntimeError" in out[0]["error"]


def test_unexpected_enforcer_exception_keeps_verdict_and_alerts():
    out = run(Judge(VERDICT), Enforcer(KeyError("x")))
    assert [o["type"] for o in out] == ["verdict", "alert"]


def test_failed_action_alerts_then_logs_enforcement():
    out = run(Judge(VERDICT), Enforcer([{"ok": False, "error": "EPERM", "action": "block"}]))
    assert [o["type"] for o in out] == ["verdict", "alert", "enforcement"]
    assert "EPERM" in out[1]["error"]


def test_verdict_is_marked_when_enforcement_follows():
    out = run(Judge(VERDICT), Enforcer([{"ok": True, "action": "block", "ip": "x"}]))
    assert [o["type"] for o in out] == ["verdict", "enforcement"]
    assert out[0]["followed_by_enforcement"] is True


def test_verdict_not_marked_without_enforcement_actions():
    out = run(Judge(VERDICT), Enforcer([]))
    assert out[0]["followed_by_enforcement"] is False
