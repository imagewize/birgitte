"""Phase 4 tests: deterministic enforcement — dry-run, nftables backend,
allowlist, audit log, fail-open — plus the fake-log -> triage -> mocked LLM
-> enforcement dry-run integration leg."""

import json
import subprocess
from pathlib import Path

import pytest

from birgitte.enforcement import Enforcer
from birgitte.logparse import parse_line
from birgitte.triage import Batch, TriageEngine
from birgitte.verdict import Judge, mock_transport

FIXTURES = Path(__file__).parent / "fixtures"
ATTACK_IP = "198.51.100.23"  # TEST-NET-2, sqlmap line in access.sample.log


class FakeProc:
    def __init__(self, returncode=0, stdout="", stderr=""):
        self.returncode = returncode
        self.stdout = stdout
        self.stderr = stderr


class FakeRunner:
    """Records nft invocations; queue return codes or exceptions per call."""

    def __init__(self, results=None):
        self.calls: list[tuple] = []
        self._results = list(results or [])

    def __call__(self, args, stdin=None, timeout=10.0):
        self.calls.append((list(args), stdin))
        if self._results:
            r = self._results.pop(0)
            if isinstance(r, Exception):
                raise r
            return r
        return FakeProc(0)


def make_enforcer(tmp_path, runner=None, **overrides):
    cfg = {
        "mode": "dry-run",
        "target": "nftables",
        "block_ttl_seconds": 3600,
        "allowlist_ips": [],
        "audit_log": str(tmp_path / "audit.log"),
        **overrides,
    }
    return Enforcer(cfg, runner=runner)


def read_audit(tmp_path) -> list[dict]:
    p = tmp_path / "audit.log"
    if not p.exists():
        return []
    return [json.loads(line) for line in p.read_text().splitlines() if line.strip()]


def test_dry_run_block_logs_without_touching_nft(tmp_path):
    runner = FakeRunner()
    enf = make_enforcer(tmp_path, runner=runner)
    verdict = {"verdict": "block", "severity": "critical"}
    action = enf.block(ATTACK_IP, reason="sqlmap", verdict=verdict)
    assert action["ok"] is True
    assert action["dry_run"] is True
    assert action["mode"] == "dry-run"
    assert runner.calls == []  # no subprocess in dry-run
    assert "add" in action["would_run"][1] and ATTACK_IP in action["would_run"][-1]
    assert "timeout 3600s" in action["would_run"][-1]
    audit = read_audit(tmp_path)
    assert len(audit) == 1 and audit[0]["ip"] == ATTACK_IP and audit[0]["action"] == "block"


def test_allowlist_never_blocked(tmp_path):
    runner = FakeRunner()
    enf = make_enforcer(
        tmp_path,
        runner=runner,
        mode="live",
        allowlist_ips=["203.0.113.0/24", "198.51.100.23"],
    )
    a1 = enf.block("203.0.113.10")
    a2 = enf.block(ATTACK_IP)
    assert a1["skipped"] == "allowlisted" and a2["skipped"] == "allowlisted"
    assert runner.calls == []  # allowlisted IPs never reach nft, even live
    a3 = enf.block("198.51.100.99")
    assert a3["ok"] is True and a3.get("skipped") is None


def test_live_block_bootstraps_table_then_adds_element(tmp_path):
    runner = FakeRunner(results=[FakeProc(0), FakeProc(0)])  # bootstrap ok, add ok
    enf = make_enforcer(tmp_path, runner=runner, mode="live")
    action = enf.block(ATTACK_IP, reason="attack")
    assert action["ok"] is True
    cmds = [c[0] for c in runner.calls]
    assert cmds[0] == ["-f", "-"]
    bootstrap = runner.calls[0][1]
    assert "add table inet birgitte" in bootstrap
    assert "hook input priority -10" in bootstrap
    assert "blocked4" in bootstrap and "blocked6" in bootstrap
    assert "flush chain inet birgitte input" in bootstrap
    assert cmds[1][0:3] == ["add", "element", "inet"]
    assert cmds[1][3] == "birgitte" and cmds[1][4] == "blocked4"
    assert ATTACK_IP in cmds[1][5] and "timeout 3600s" in cmds[1][5]


def _rules(runner):
    return [ln for ln in runner.calls[0][1].splitlines() if ln.startswith("add rule")]


def test_default_rules_drop_only_web_ports_never_ssh(tmp_path):
    runner = FakeRunner()
    make_enforcer(tmp_path, runner=runner, mode="live").block(ATTACK_IP)
    rules = _rules(runner)
    assert len(rules) == 4  # {ip, ip6} x {tcp, udp}
    for r in rules:
        assert "dport { 80, 443 } drop" in r
        assert "22" not in r.replace("@blocked", "")
    assert not any(r.endswith("saddr @blocked4 drop") for r in rules)


def test_block_ports_configurable(tmp_path):
    runner = FakeRunner()
    make_enforcer(tmp_path, runner=runner, mode="live", block_ports=[8080]).block(ATTACK_IP)
    assert all("dport { 8080 } drop" in r for r in _rules(runner))


def test_empty_block_ports_restores_drop_all(tmp_path):
    runner = FakeRunner()
    make_enforcer(tmp_path, runner=runner, mode="live", block_ports=[]).block(ATTACK_IP)
    assert _rules(runner) == [
        "add rule inet birgitte input ip saddr @blocked4 drop",
        "add rule inet birgitte input ip6 saddr @blocked6 drop",
    ]


def test_ruleset_applied_once_per_process(tmp_path):
    runner = FakeRunner()
    enf = make_enforcer(tmp_path, runner=runner, mode="live")
    enf.block(ATTACK_IP)
    enf.block("198.51.100.24")
    assert [c[0] for c in runner.calls].count(["-f", "-"]) == 1


def test_live_block_ipv6_uses_blocked6(tmp_path):
    runner = FakeRunner(results=[FakeProc(0), FakeProc(0)])  # table exists, add ok
    enf = make_enforcer(tmp_path, runner=runner, mode="live")
    action = enf.block("2001:db8::1", reason="v6 probe")
    assert action["ok"] is True
    assert runner.calls[-1][0][4] == "blocked6"
    assert "2001:db8::1" in runner.calls[-1][0][5]


def test_unblock_deletes_element(tmp_path):
    runner = FakeRunner(results=[FakeProc(0), FakeProc(0)])
    enf = make_enforcer(tmp_path, runner=runner, mode="live")
    action = enf.unblock(ATTACK_IP)
    assert action["ok"] is True
    cmd = runner.calls[-1][0]
    assert cmd[0:3] == ["delete", "element", "inet"]
    assert ATTACK_IP in cmd[-1]


def test_unblock_missing_element_is_ok(tmp_path):
    runner = FakeRunner(results=[FakeProc(0), FakeProc(1, stderr="No such file or directory")])
    enf = make_enforcer(tmp_path, runner=runner, mode="live")
    assert enf.unblock(ATTACK_IP)["ok"] is True


def test_fail_open_on_nft_crash(tmp_path):
    runner = FakeRunner(results=[OSError("boom")])
    enf = make_enforcer(tmp_path, runner=runner, mode="live")
    action = enf.block(ATTACK_IP, reason="attack")  # must not raise
    assert action["ok"] is False
    assert "boom" in action["error"]
    assert read_audit(tmp_path)[0]["ok"] is False


def test_fail_open_on_timeout(tmp_path):
    runner = FakeRunner(results=[subprocess.TimeoutExpired(cmd="nft", timeout=10)])
    enf = make_enforcer(tmp_path, runner=runner, mode="live")
    assert enf.block(ATTACK_IP)["ok"] is False


def test_nft_error_reported_not_raised(tmp_path):
    runner = FakeRunner(results=[FakeProc(0), FakeProc(1, stderr="permission denied")])
    enf = make_enforcer(tmp_path, runner=runner, mode="live")
    action = enf.block(ATTACK_IP)
    assert action["ok"] is False and "permission denied" in action["error"]


def test_invalid_ip_rejected(tmp_path):
    enf = make_enforcer(tmp_path, runner=FakeRunner())
    action = enf.block("not-an-ip")
    assert action["ok"] is False and "invalid ip" in action["error"]


def _h(ip: str) -> str:
    return "h:" + ip  # stand-in for Sanitizer.hash_ip


def _rec(ip, score=1.0, reasons=("scanner_ua",), path="/x"):
    return {"ip": ip, "path": path, "triage_score": score, "triage_reasons": list(reasons)}


GOOD_IP = "203.0.113.55"  # legitimate visitor that scored just over the threshold


def test_apply_batch_only_on_block_verdict(tmp_path):
    enf = make_enforcer(tmp_path, runner=FakeRunner())
    batch = Batch(opened_at=0.0, records=[_rec(ATTACK_IP, 2.0)])
    assert enf.apply_batch(batch, {"verdict": "allow"}) == []
    assert enf.apply_batch(batch, {"verdict": "challenge"}) == []


def test_apply_batch_blocks_only_named_offenders_and_dedups(tmp_path):
    enf = make_enforcer(tmp_path, runner=FakeRunner())
    batch = Batch(
        opened_at=0.0,
        records=[_rec(ATTACK_IP, 2.0), _rec(ATTACK_IP, 2.0, path="/y"), _rec(GOOD_IP, 1.0)],
    )
    verdict = {
        "verdict": "block",
        "reason": "scanner",
        "severity": "high",
        "confidence": 0.95,
        "offenders": [_h(ATTACK_IP)],
    }
    actions = enf.apply_batch(batch, verdict, hash_ip=_h)
    assert [a["ip"] for a in actions] == [ATTACK_IP]  # deduped, bystander spared
    a = actions[0]
    assert a["attribution"] == "llm" and a["batch_ips"] == 2 and a["batch_ips_spared"] == 1
    assert a["ip_reasons"] == ["scanner_ua"] and a["reason"] == "scanner"


def test_apply_batch_ignores_hallucinated_offender_hashes(tmp_path):
    enf = make_enforcer(tmp_path, runner=FakeRunner())
    batch = Batch(opened_at=0.0, records=[_rec(ATTACK_IP, 2.0), _rec(GOOD_IP, 1.0)])
    verdict = {"verdict": "block", "confidence": 0.95, "offenders": ["h:not-in-batch"]}
    actions = enf.apply_batch(batch, verdict, hash_ip=_h)
    assert len(actions) == 1 and actions[0]["skipped"] == "no_attributable_offender"
    assert actions[0]["ip"] is None


def test_apply_batch_without_offenders_blocks_only_strong_scores(tmp_path):
    enf = make_enforcer(tmp_path, runner=FakeRunner())
    batch = Batch(opened_at=0.0, records=[_rec(ATTACK_IP, 2.4), _rec(GOOD_IP, 1.05)])
    actions = enf.apply_batch(batch, {"verdict": "block", "confidence": 0.9}, hash_ip=_h)
    assert [a["ip"] for a in actions] == [ATTACK_IP]
    assert actions[0]["attribution"] == "triage_score"


def test_apply_batch_fallback_threshold_configurable(tmp_path):
    enf = make_enforcer(tmp_path, runner=FakeRunner(), fallback_min_ip_score=1.0)
    batch = Batch(opened_at=0.0, records=[_rec(GOOD_IP, 1.05)])
    assert len(enf.apply_batch(batch, {"verdict": "block"})) == 1


def test_apply_batch_low_confidence_blocks_nobody_and_is_audited(tmp_path):
    runner = FakeRunner()
    enf = make_enforcer(tmp_path, runner=runner, mode="live")
    batch = Batch(opened_at=0.0, records=[_rec(ATTACK_IP, 3.0)])
    verdict = {"verdict": "block", "confidence": 0.1, "offenders": [_h(ATTACK_IP)]}
    actions = enf.apply_batch(batch, verdict, hash_ip=_h)
    assert len(actions) == 1 and actions[0]["skipped"] == "low_confidence"
    assert runner.calls == []
    assert read_audit(tmp_path)[-1]["skipped"] == "low_confidence"


def test_apply_batch_skips_allowlisted_in_batch(tmp_path):
    enf = make_enforcer(tmp_path, runner=FakeRunner(), allowlist_ips=[ATTACK_IP])
    batch = Batch(opened_at=0.0, records=[_rec(ATTACK_IP, 2.0), _rec(GOOD_IP, 2.0)])
    verdict = {"verdict": "block", "offenders": [_h(ATTACK_IP), _h(GOOD_IP)]}
    by_ip = {a["ip"]: a for a in enf.apply_batch(batch, verdict, hash_ip=_h)}
    assert by_ip[ATTACK_IP].get("skipped") == "allowlisted"
    assert "skipped" not in by_ip[GOOD_IP]


def test_list_blocks_dry_run_vs_live(tmp_path):
    enf = make_enforcer(tmp_path, runner=FakeRunner())
    out = enf.list_blocks()
    assert out["mode"] == "dry-run" and "no firewall state" in out["note"]
    runner = FakeRunner(results=[FakeProc(0, stdout="table inet birgitte { set blocked4 ... }")])
    enf_live = make_enforcer(tmp_path, runner=runner, mode="live")
    out_live = enf_live.list_blocks()
    assert out_live["ok"] is True and "blocked4" in out_live["ruleset"]


def test_audit_log_is_json_lines_with_what_when_why(tmp_path):
    enf = make_enforcer(tmp_path, runner=FakeRunner())
    enf.block(ATTACK_IP, reason="sqlmap", verdict={"verdict": "block", "severity": "critical"})
    enf.unblock(ATTACK_IP, reason="false positive, reversed")
    audit = read_audit(tmp_path)
    assert [a["action"] for a in audit] == ["block", "unblock"]
    for a in audit:
        assert a["ts"] and a["ip"] and a["mode"] and a["action"]
    assert audit[0]["severity"] == "critical" and audit[0]["ttl_seconds"] == 3600


def test_bad_target_rejected(tmp_path):
    with pytest.raises(ValueError):
        make_enforcer(tmp_path, target="crowdsec")


def test_cli_enforce_subcommand_dry_run(tmp_path, capsys):
    import yaml

    from birgitte.cli import main

    cfg = {
        "watcher": {"log_paths": ["/nonexistent.log"]},
        "triage": {},
        "gateway": {"mode": "local", "local_url": "http://127.0.0.1:1/v1", "model": "m"},
        "sanitizer": {},
        "enforcement": {
            "mode": "dry-run",
            "target": "nftables",
            "block_ttl_seconds": 600,
            "allowlist_ips": ["203.0.113.0/24"],
            "audit_log": str(tmp_path / "audit.log"),
        },
        "alerts": {},
        "agent": {},
    }
    cfg_path = tmp_path / "config.yaml"
    cfg_path.write_text(yaml.safe_dump(cfg))
    rc = main(
        [
            "enforce",
            "--config",
            str(cfg_path),
            "--action",
            "block",
            "--ip",
            ATTACK_IP,
            "--reason",
            "cli dry-run test",
        ]
    )
    assert rc == 0
    out = json.loads(capsys.readouterr().out)
    assert out["type"] == "enforcement" and out["dry_run"] is True and out["ok"] is True
    assert out["ttl_seconds"] == 600
    rc2 = main(["enforce", "--config", str(cfg_path), "--action", "block", "--ip", "203.0.113.10"])
    out2 = json.loads(capsys.readouterr().out)
    assert rc2 == 0 and out2.get("skipped") == "allowlisted"
    audit = read_audit(tmp_path)
    assert [a["action"] for a in audit] == ["block", "block"]


# --- integration: fake log -> triage -> mocked LLM -> enforcement dry-run ---


def test_pipeline_attack_replay_enforcement_dry_run(tmp_path):
    lines = (FIXTURES / "access.sample.log").read_text().splitlines()
    records = [r for r in (parse_line(line, "sample") for line in lines) if r]
    engine = TriageEngine(window_seconds=60, batch_max_lines=50)
    batch = None
    t0 = 1_700_000_000.0
    for i, rec in enumerate(records):
        batch = engine.process(rec, now=t0 + i) or batch
    batch = engine.maybe_flush(now=t0 + 200) or batch
    assert batch is not None and any(r["ip"] == ATTACK_IP for r in batch.records)

    from birgitte.sanitizer import Sanitizer

    judge = Judge(
        {"mode": "local", "local_url": "http://127.0.0.1:1/v1", "model": "mock"},
        Sanitizer(b"0123456789abcdef"),
        transport=mock_transport,
    )
    verdict = judge.judge_batch(batch)
    assert verdict["verdict"] == "block"

    runner = FakeRunner()
    enf = make_enforcer(tmp_path, runner=runner, allowlist_ips=["203.0.113.0/24"])
    actions = enf.apply_batch(batch, verdict, hash_ip=judge.sanitizer.hash_ip)
    assert runner.calls == []  # dry-run: nothing executed
    blocked = [a for a in actions if a["action"] == "block" and "skipped" not in a]
    assert any(a["ip"] == ATTACK_IP for a in blocked)
    assert all(a["attribution"] == "llm" for a in blocked)
    assert all(a["ip"] != "203.0.113.10" for a in blocked)  # allowlist CIDR respected
    assert all(a["dry_run"] for a in actions)
    assert read_audit(tmp_path), "every action audit-logged"


@pytest.mark.parametrize(
    "ip",
    [
        "127.0.0.1",
        "10.1.2.3",
        "172.20.0.5",
        "192.168.1.1",
        "169.254.1.1",
        "::1",
        "fd00::1",
        "::ffff:10.0.0.1",
    ],
)
def test_protected_ranges_never_blocked(tmp_path, ip):
    runner = FakeRunner()
    enf = make_enforcer(tmp_path, runner=runner, mode="live")
    action = enf.block(ip)
    assert action["skipped"] == "protected_range" and action["ok"] is True
    assert runner.calls == []


def test_protected_ranges_can_be_disabled(tmp_path):
    enf = make_enforcer(tmp_path, protect_private_ranges=False)
    assert "skipped" not in enf.block("10.1.2.3")


def test_public_ip_still_blocked_after_protection(tmp_path):
    assert "skipped" not in make_enforcer(tmp_path).block("8.8.8.8")


def test_unblock_permission_error_is_not_ok(tmp_path):
    runner = FakeRunner(results=[FakeProc(0), FakeProc(1, stderr="Operation not permitted")])
    enf = make_enforcer(tmp_path, runner=runner, mode="live")
    action = enf.unblock(ATTACK_IP)
    assert action["ok"] is False and "not permitted" in action["error"]


def test_merge_reasons_keeps_latest_counter_and_dedups_flags():
    from birgitte.enforcement import merge_reasons

    got = merge_reasons(
        [
            "ip_rate=158",
            "error_mix=155/158",
            "critical_path:env-file",
            "ip_rate=159",
            "error_mix=156/159",
            "critical_path:env-file",
            "path:php-probe",
            "ip_rate=160",
        ]
    )
    assert got == ["ip_rate=160", "error_mix=156/159", "critical_path:env-file", "path:php-probe"]


def test_apply_batch_audit_reasons_do_not_grow_per_request(tmp_path):
    enf = make_enforcer(tmp_path, runner=FakeRunner())
    records = [
        {**_rec(ATTACK_IP, 2.0), "triage_reasons": [f"ip_rate={n}", f"error_mix={n - 1}/{n}"]}
        for n in range(150, 250)
    ]
    verdict = {
        "verdict": "block",
        "reason": "sweep",
        "confidence": 0.95,
        "offenders": [_h(ATTACK_IP)],
    }
    batch = Batch(opened_at=0.0, records=records)
    (action,) = enf.apply_batch(batch, verdict, hash_ip=_h)
    assert action["ip_reasons"] == ["ip_rate=249", "error_mix=248/249"]


def test_is_blocked_after_dry_run_block_until_ttl(tmp_path):
    enf = make_enforcer(tmp_path, runner=FakeRunner())
    assert not enf.is_blocked(ATTACK_IP)
    enf.block(ATTACK_IP, reason="scanner")
    assert enf.is_blocked(ATTACK_IP)
    assert not enf.is_blocked(GOOD_IP)
    import time

    assert not enf.is_blocked(ATTACK_IP, now=time.monotonic() + enf.ttl + 1)
    assert ATTACK_IP not in enf._blocked  # expired entries are dropped


def test_unblock_clears_blocked_state(tmp_path):
    enf = make_enforcer(tmp_path, runner=FakeRunner())
    enf.block(ATTACK_IP, reason="scanner")
    enf.unblock(ATTACK_IP)
    assert not enf.is_blocked(ATTACK_IP)


def test_allowlisted_ip_is_never_tracked_as_blocked(tmp_path):
    enf = make_enforcer(tmp_path, runner=FakeRunner(), allowlist_ips=[ATTACK_IP])
    enf.block(ATTACK_IP, reason="scanner")
    assert not enf.is_blocked(ATTACK_IP)
