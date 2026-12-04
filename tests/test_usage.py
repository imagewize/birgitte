"""Usage tracking: events, persistence, rollover, missing usage, spend cap."""

import json
from pathlib import Path

import pytest

from birgitte.cli import handle_batch
from birgitte.config import ConfigError, load_config
from birgitte.sanitizer import Sanitizer
from birgitte.triage import Batch
from birgitte.usage import UsageTracker, parse_usage
from birgitte.verdict import GatewayError, Judge, SpendCapError, mock_transport

EXAMPLE = Path(__file__).parent.parent / "config.example.yaml"
KEY = b"0123456789abcdef0123456789abcdef"
DAY = 86400.0
T0 = 1_796_000_000.0  # 2026-11-30 ~
BAD = {"ts": "t", "ip": "198.51.100.7", "method": "GET", "path": "/.env", "status": 404, "ua": "x"}


class Clock:
    def __init__(self, t):
        self.t = t

    def __call__(self):
        return self.t


def _gw(mode="api", **extra):
    return {
        "mode": mode,
        "local_url": "http://127.0.0.1:11434/v1",
        "api_url": "http://127.0.0.1:4000",
        "model": "m",
        "api_model": "m",
        "api_price_per_million_tokens": 1.0,
        **extra,
    }


def _batch():
    return Batch(opened_at=0.0, records=[dict(BAD)])


def _transport(prompt=1000, completion=500, with_usage=True):
    def t(url, payload, timeout):
        resp = mock_transport(url, payload, timeout)
        resp.pop("usage")
        if with_usage:
            resp["usage"] = {"prompt_tokens": prompt, "completion_tokens": completion}
        return resp

    return t


def _judge(tmp_path, clock=None, mode="api", tracker_kw=None, transport=None, **gw):
    tracker = UsageTracker(
        tmp_path / "usage.json", 1.0, clock=clock or Clock(T0), **(tracker_kw or {})
    )
    j = Judge(_gw(mode, **gw), Sanitizer(KEY), transport=transport or _transport(), usage=tracker)
    return j, tracker


def test_parse_usage():
    assert parse_usage({"usage": {"prompt_tokens": 16, "completion_tokens": 5}}) == {
        "prompt_tokens": 16,
        "completion_tokens": 5,
    }
    assert (
        parse_usage({"usage": {"prompt_tokens": 16, "total_tokens": 21}})["completion_tokens"] == 5
    )
    assert parse_usage({}) is None and parse_usage({"usage": "x"}) is None


def test_verdict_includes_usage_and_cost(tmp_path):
    j, tracker = _judge(tmp_path)
    v = j.judge_batch(_batch())
    assert v["usage"]["prompt_tokens"] == 1000 and v["usage"]["completion_tokens"] == 500
    assert v["usage"]["est_cost_usd"] == pytest.approx(0.0015)
    assert tracker.month_cost() == pytest.approx(0.0015)


def test_local_calls_count_tokens_but_cost_nothing(tmp_path):
    j, tracker = _judge(tmp_path, mode="local")
    v = j.judge_batch(_batch())
    assert v["usage"]["est_cost_usd"] == 0 and v["usage"]["prompt_tokens"] == 1000
    assert tracker.summary()["month"]["calls"] == 1


def test_totals_survive_restart_and_match_verdicts(tmp_path):
    j, _ = _judge(tmp_path)
    logged = [j.judge_batch(_batch())["usage"] for _ in range(3)]
    again = UsageTracker(tmp_path / "usage.json", 1.0, clock=Clock(T0))
    m = again.summary()["month"]
    assert m["calls"] == 3
    assert m["prompt_tokens"] == sum(u["prompt_tokens"] for u in logged)
    assert m["est_cost_usd"] == pytest.approx(sum(u["est_cost_usd"] for u in logged))


def test_rollover_day_and_month(tmp_path):
    clock = Clock(T0)  # 2026-11-30
    j, tracker = _judge(tmp_path, clock)
    j.judge_batch(_batch())
    clock.t += DAY  # 2026-12-01
    j.judge_batch(_batch())
    s = tracker.summary()
    assert (
        s["today"]["calls"] == 1 and s["month"]["calls"] == 1 and s["month"]["month"] == "2026-12"
    )
    assert tracker.data["months"]["2026-11"]["calls"] == 1


def test_missing_usage_counts_call_tokens_unknown(tmp_path):
    j, tracker = _judge(tmp_path, transport=_transport(with_usage=False))
    v = j.judge_batch(_batch())
    assert v["usage"]["unknown_usage_calls"] == 1 and v["usage"]["est_cost_usd"] == 0
    m = tracker.summary()["month"]
    assert m["calls"] == 1 and m["unknown_usage_calls"] == 1 and m["prompt_tokens"] == 0


def test_cap_warn_logs_once_and_keeps_calling(tmp_path):
    j, tracker = _judge(
        tmp_path, transport=_transport(1_000_000, 0), tracker_kw={"cap_usd_monthly": 1.5}
    )
    j.judge_batch(_batch())
    assert tracker.take_cap_warning() is None  # $1.00 < $1.50
    j.judge_batch(_batch())  # $2.00
    ev = tracker.take_cap_warning()
    assert ev["type"] == "alert" and ev["level"] == "warning"
    assert tracker.take_cap_warning() is None  # once per month
    assert j.judge_batch(_batch())["verdict"] == "block"  # warn does not stop calls


def test_cap_fail_open_stops_model_and_alerts(tmp_path):
    calls = []

    def t(url, payload, timeout):
        calls.append(url)
        return _transport(1_000_000, 0)(url, payload, timeout)

    j, tracker = _judge(
        tmp_path,
        transport=t,
        tracker_kw={"cap_usd_monthly": 1.0, "cap_action": "fail-open"},
    )
    j.judge_batch(_batch())
    with pytest.raises(SpendCapError):
        j.judge_batch(_batch())
    assert len(calls) == 1  # model not called once capped

    out = []

    class NoEnforcer:
        def apply_batch(self, *a, **k):
            return []

    handle_batch(_batch(), j, NoEnforcer(), out.append)
    kinds = [(o["type"], o.get("level")) for o in out]
    assert ("alert", "error") in kinds and ("alert", "warning") in kinds
    assert len(calls) == 1
    assert issubclass(SpendCapError, GatewayError)


def test_cap_next_month_resumes(tmp_path):
    clock = Clock(T0)
    j, _ = _judge(
        tmp_path,
        clock,
        transport=_transport(1_000_000, 0),
        tracker_kw={"cap_usd_monthly": 1.0, "cap_action": "fail-open"},
    )
    j.judge_batch(_batch())
    with pytest.raises(SpendCapError):
        j.judge_batch(_batch())
    clock.t += DAY
    assert j.judge_batch(_batch())["verdict"] == "block"


def test_hybrid_capped_keeps_local_verdict(tmp_path):
    rec = {"ts": "t", "ip": "198.51.100.66", "method": "POST", "path": "/wp-login.php",
           "status": 404, "ua": "Mozilla/5.0"}  # fmt: skip
    j, tracker = _judge(
        tmp_path, mode="hybrid", tracker_kw={"cap_usd_monthly": 0.0001, "cap_action": "fail-open"}
    )
    tracker.data["months"]["2026-11"] = {
        "calls": 1, "prompt_tokens": 0, "completion_tokens": 0,
        "unknown_usage_calls": 0, "est_cost_usd": 5.0,
    }  # fmt: skip
    v = j.judge_batch(Batch(opened_at=0.0, records=[rec]))
    assert v["verdict"] == "challenge" and "escalated_to_api" not in v


def test_unwritable_state_dir_keeps_counting(tmp_path):
    blocker = tmp_path / "file"
    blocker.write_text("x")
    tracker = UsageTracker(blocker / "sub" / "usage.json", 1.0, clock=Clock(T0))
    tracker.record({"prompt_tokens": 1, "completion_tokens": 1}, True)
    assert tracker.summary()["month"]["calls"] == 1


def test_config_validation(tmp_path):
    import yaml

    cfg = yaml.safe_load(EXAMPLE.read_text())
    cfg["gateway"]["spend_cap_action"] = "explode"
    p = tmp_path / "c.yaml"
    p.write_text(yaml.safe_dump(cfg))
    with pytest.raises(ConfigError):
        load_config(p)


def test_usage_cli(tmp_path, capsys):
    import yaml

    from birgitte.cli import main

    cfg = yaml.safe_load(EXAMPLE.read_text())
    cfg["gateway"]["usage_file"] = str(tmp_path / "usage.json")
    p = tmp_path / "c.yaml"
    p.write_text(yaml.safe_dump(cfg))
    UsageTracker(tmp_path / "usage.json", 1.0).record(
        {"prompt_tokens": 10, "completion_tokens": 5}, True
    )
    assert main(["usage", "--config", str(p), "--json"]) == 0
    out = json.loads(capsys.readouterr().out)
    assert out["month"]["calls"] == 1 and out["month"]["prompt_tokens"] == 10
