"""Triage engine tests: scoring, windows, batching, PR evaluation."""

import json
from pathlib import Path

from birgitte.cli import main
from birgitte.triage import TriageEngine, evaluate_rows

FIXTURE = Path(__file__).parent / "fixtures" / "triage.labelled.jsonl"
T0 = 1_800_000_000.0  # fixed epoch for deterministic tests


def _rec(ip="203.0.113.1", method="GET", path="/", status=200, ua="Mozilla/5.0"):
    return {
        "ts": "2026-12-04T10:00:00+00:00",
        "ip": ip,
        "method": method,
        "path": path,
        "proto": "HTTP/1.1",
        "status": status,
        "bytes": 10,
        "referer": None,
        "ua": ua,
        "source": "t",
        "raw": "x",
    }


def test_normal_record_not_suspicious():
    e = TriageEngine(now=lambda: T0)
    score, reasons = e.score(_rec(path="/blog/post-1"), now=T0)
    assert score < e.th["suspicion_threshold"]


def test_sqlmap_ua_is_suspicious():
    e = TriageEngine(now=lambda: T0)
    score, reasons = e.score(_rec(path="/product?id=1", ua="sqlmap/1.7.5"), now=T0)
    assert score >= e.th["suspicion_threshold"]
    assert "scanner_ua" in reasons


def test_env_probe_is_suspicious():
    e = TriageEngine(now=lambda: T0)
    score, reasons = e.score(_rec(path="/.env", status=404), now=T0)
    assert score >= e.th["suspicion_threshold"]
    assert any(r.startswith("critical_path") for r in reasons)


def test_repeat_path_bruteforce():
    e = TriageEngine(now=lambda: T0)
    scores = []
    for i in range(4):
        s, _ = e.score(
            _rec(ip="198.51.100.66", method="POST", path="/wp-login.php", status=404), now=T0 + i
        )
        scores.append(s)
    assert scores[0] < e.th["suspicion_threshold"]
    assert scores[2] >= e.th["suspicion_threshold"]  # 3rd identical request fires repeat_path


def test_ignore_mild_paths_drops_wp_login_signal():
    def run(**kw):
        e = TriageEngine(now=lambda: T0, **kw)
        out = []
        for i in range(4):
            out.append(
                e.score(_rec(ip="198.51.100.66", method="POST", path="/wp-login.php"), now=T0 + i)
            )
        return out

    default = run()
    assert any("path:wp-login" in r for _, rs in default for r in rs)
    assert default[2][0] >= 1.0  # wp-login + php-probe (0.5) + repeat_path (0.8)

    ignored = run(ignore_mild_paths=["wp-login"])
    assert not any("wp-login" in r for _, rs in ignored for r in rs)
    assert all(sc < 1.0 for sc, _ in ignored)  # repeat_path alone (0.8) stays below threshold


def test_ignored_mild_path_never_hides_critical_paths():
    e = TriageEngine(now=lambda: T0, ignore_mild_paths=["wp-login", "xmlrpc"])
    s, reasons = e.score(_rec(path="/.env"), now=T0)
    assert s >= 1.0 and any(r.startswith("critical_path") for r in reasons)


def test_ignore_mild_paths_rejects_unknown_names():
    import pytest

    with pytest.raises(ValueError, match="unknown mild path"):
        TriageEngine(ignore_mild_paths=[".env"])


def test_batching_window_and_max():
    e = TriageEngine(window_seconds=60, batch_max_lines=3, now=lambda: T0)
    attack = _rec(path="/.env", status=404)
    assert e.process(attack, now=T0) is None
    assert e.process(attack, now=T0 + 1) is None
    b = e.process(attack, now=T0 + 2)  # batch_max_lines=3 reached
    assert b is not None and b.to_json()["count"] == 3
    # window-based close
    assert e.process(attack, now=T0 + 10) is None
    b2 = e.process(_rec(), now=T0 + 10 + 61)  # window elapsed -> flush
    assert b2 is not None and b2.to_json()["count"] == 1
    assert e.flush() is None
    assert e.stats["batches"] == 2


def test_maybe_flush_on_timer():
    e = TriageEngine(window_seconds=60, now=lambda: T0)
    e.process(_rec(path="/.env", status=404), now=T0)
    assert e.maybe_flush(now=T0 + 30) is None  # window not elapsed
    b = e.maybe_flush(now=T0 + 61)  # window elapsed, no new traffic needed
    assert b is not None and b.to_json()["count"] == 1
    assert e.maybe_flush(now=T0 + 62) is None  # already flushed


def test_evaluate_labelled_fixture():
    rows = [
        json.loads(line)
        for line in FIXTURE.read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]
    engine = TriageEngine()
    m = evaluate_rows(engine, rows)
    assert m["tp"] == 15 and m["fn"] == 0 and m["fp"] == 0 and m["tn"] == 12
    assert m["precision"] == 1.0 and m["recall"] == 1.0 and m["f1"] == 1.0


def test_cli_score(capsys):
    assert main(["score", "--fixture", str(FIXTURE)]) == 0
    out = capsys.readouterr().out
    assert "precision=1.000 recall=1.000 f1=1.000" in out


def test_expired_ip_and_path_state_is_swept():
    e = TriageEngine(window_seconds=60, now=lambda: T0)
    for i in range(500):
        e.score(_rec(ip=f"198.51.{i // 250}.{i % 250}", path=f"/x{i}"), now=T0 + i * 0.01)
    assert len(e._ip_windows) == 500 and len(e._ip_path) == 500
    e.score(_rec(ip="198.51.100.1", path="/later"), now=T0 + 600)
    assert len(e._ip_windows) == 1 and len(e._ip_path) == 1
