"""Command-line entry point."""

import argparse
import json
import logging
import sys
import time
from pathlib import Path

from birgitte import __version__
from birgitte.config import ConfigError, load_config
from birgitte.enforcement import Enforcer
from birgitte.notify import EmailNotifier, WebhookNotifier
from birgitte.ringbuffer import RingBuffer
from birgitte.sanitizer import load_sanitizer, sanitize_batch
from birgitte.tailer import LogTailer, replay_file
from birgitte.triage import Batch, TriageEngine, evaluate_rows
from birgitte.usage import DEFAULT_USAGE_FILE, UsageTracker, load_usage
from birgitte.verdict import (
    GatewayError,
    Judge,
    VerdictError,
    build_verdict_prompt,
    mock_transport,
)


def _cmd_check(args) -> int:
    cfg = load_config(args.config)
    gw = cfg["gateway"]
    print(
        f"birgitte {__version__}: config {args.config} OK "
        f"(sections: {', '.join(sorted(cfg))}; gateway.mode={gw.get('mode')}, "
        f"gateway.model={gw.get('model')}, enforcement.mode={cfg['enforcement'].get('mode')})"
    )
    return 0


def _cmd_replay(args) -> int:
    ring = RingBuffer(maxlen=args.buffer)
    stats = replay_file(args.log, ring)
    print(
        f"replayed {args.log}: {stats.lines} lines, {stats.parsed} parsed, "
        f"{stats.errors} unparseable, {stats.rate:,.0f} lines/s "
        f"({stats.seconds:.3f}s); ring kept={stats.kept} dropped={stats.dropped} "
        f"(maxlen={args.buffer})"
    )
    return 0


def _cmd_score(args) -> int:
    rows = []
    with open(args.fixture, "r", encoding="utf-8") as fh:
        for line in fh:
            if line.strip():
                rows.append(json.loads(line))
    rows.sort(key=lambda r: r["record"]["ts"])
    cfg = load_config(args.config) if args.config else {}
    t = cfg.get("triage", {})
    engine = TriageEngine(
        thresholds=t.get("thresholds"),
        window_seconds=t.get("window_seconds", 60),
        batch_max_lines=t.get("batch_max_lines", 50),
        ignore_mild_paths=t.get("ignore_mild_paths"),
    )
    m = evaluate_rows(engine, rows)
    attacks = sum(1 for r in rows if r["label"] == "attack")
    print(
        f"labelled fixture {args.fixture}: {len(rows)} records "
        f"({attacks} attack, {len(rows) - attacks} normal)"
    )
    print(
        f"TP={m['tp']} FP={m['fp']} FN={m['fn']} TN={m['tn']}  "
        f"precision={m['precision']:.3f} recall={m['recall']:.3f} f1={m['f1']:.3f}"
    )
    if m["false_positives"]:
        print(f"false positives: {m['false_positives']}")
    if m["false_negatives"]:
        print(f"false negatives: {m['false_negatives']}")
    return 0


def _cmd_judge(args) -> int:
    cfg = load_config(args.config)
    gw = cfg["gateway"]
    san = load_sanitizer(cfg)
    records = []
    with open(args.fixture, "r", encoding="utf-8") as fh:
        for line in fh:
            if line.strip():
                records.append(json.loads(line))
    batch = Batch(opened_at=time.time(), records=records)
    judge = Judge(gw, san, transport=mock_transport if args.mock else None)
    try:
        verdict = judge.judge_batch(batch)
    except (GatewayError, VerdictError) as exc:
        print(f"judge error (fail-open): {exc}", file=sys.stderr)
        return 1
    messages = build_verdict_prompt(sanitize_batch(records, san, gw.get("max_prompt_records", 50)))
    tokens = sum(len(json.dumps(m, ensure_ascii=False)) for m in messages) // 4
    out = {
        "type": "verdict",
        "mode": gw.get("mode"),
        "records_judged": len(records),
        "prompt_tokens_est": tokens,
        "verdict": verdict,
    }
    if gw.get("mode") != "local":
        price = gw.get("api_price_per_million_tokens", 0.0)
        per_record = tokens / max(len(records), 1)
        out["est_cost_per_100k_requests_usd"] = round(per_record * 100_000 / 1_000_000 * price, 4)
    print(json.dumps(out, indent=2, ensure_ascii=False))
    return 0


def _cmd_usage(args) -> int:
    cfg = load_config(args.config)
    gw = cfg["gateway"]
    path = gw.get("usage_file", DEFAULT_USAGE_FILE)
    tracker = UsageTracker.from_config(gw)  # read-only here: never saves
    tracker.data = load_usage(path)
    out = tracker.summary()
    out["usage_file"] = path
    if args.json:
        print(json.dumps(out, indent=2))
        return 0
    for label, b in (("today", out["today"]), ("month", out["month"])):
        tokens = b["prompt_tokens"] + b["completion_tokens"]
        unknown = f", {b['unknown_usage_calls']} without usage" if b["unknown_usage_calls"] else ""
        print(
            f"{label:<6}{b.get('date') or b.get('month')}: {b['calls']} calls, "
            f"{tokens} tokens ({b['prompt_tokens']} in / {b['completion_tokens']} out)"
            f"{unknown}, est. ${b['est_cost_usd']:.4f}"
        )
    cap = out["spend_cap_usd_monthly"]
    if cap:
        print(f"cap   ${cap} per month ({out['spend_cap_action']}); estimates only")
    return 0


def _cmd_enforce(args) -> int:
    cfg = load_config(args.config)
    enforcer = Enforcer(cfg["enforcement"])
    if args.action == "list":
        print(json.dumps(enforcer.list_blocks(), indent=2, ensure_ascii=False))
        return 0
    if not args.ip:
        print("enforce: --ip is required for block/unblock", file=sys.stderr)
        return 2
    if args.action == "block":
        out = enforcer.block(args.ip, reason=args.reason or "manual block")
    else:
        out = enforcer.unblock(args.ip, reason=args.reason or "manual unblock")
    print(json.dumps({"type": "enforcement", **out}, indent=2, ensure_ascii=False))
    return 0 if out.get("ok") else 1


log = logging.getLogger("birgitte")


def _emit_json(obj: dict) -> None:
    print(json.dumps(obj, separators=(",", ":"), ensure_ascii=False), flush=True)


def _alert(emit, error: str, **extra) -> None:
    emit({"type": "alert", "level": "error", "error": error, **extra})


def _emit_cap_warning(judge, emit) -> None:
    tracker = getattr(judge, "usage", None)
    if tracker is None:
        return
    try:
        event = tracker.take_cap_warning()
    except Exception:  # noqa: BLE001 - usage bookkeeping must never break the loop
        log.exception("usage: cap check failed")
        return
    if event:
        emit(event)


def handle_batch(batch, judge, enforcer, emit) -> None:
    """Judge a closed batch and enforce the verdict; never raises.

    Any failure (gateway down, bad model output, enforcement error, or an
    unexpected exception) becomes an alert and traffic keeps flowing: one bad
    batch must not kill the tail loop.
    """
    if batch is None:
        return
    try:
        try:
            verdict = judge.judge_batch(batch)
        except (GatewayError, VerdictError) as exc:
            _alert(emit, f"verdict failed, fail-open: {exc}")
            return
        except Exception as exc:  # noqa: BLE001 - fail-open boundary
            log.exception("unexpected error while judging a batch")
            _alert(emit, f"verdict failed unexpectedly, fail-open: {type(exc).__name__}: {exc}")
            return
    finally:
        _emit_cap_warning(judge, emit)
    try:
        actions = enforcer.apply_batch(batch, verdict, hash_ip=judge.sanitizer.hash_ip)
    except Exception as exc:  # noqa: BLE001 - fail-open boundary
        log.exception("unexpected error while enforcing a verdict")
        actions = []
        enforce_error = exc
    else:
        enforce_error = None
    # One incident = one email: when enforcement events follow, they already carry
    # the reason, score and signals, so the verdict is not notified separately.
    emit(
        {
            "type": "verdict",
            "batch_count": len(batch.records),
            "batch_max_score": round(batch.max_score, 3),
            "followed_by_enforcement": bool(actions),
            **verdict,
        }
    )
    if enforce_error is not None:
        _alert(
            emit,
            f"enforcement failed unexpectedly, fail-open: "
            f"{type(enforce_error).__name__}: {enforce_error}",
        )
        return
    for action in actions:
        if not action.get("ok"):
            _alert(emit, f"enforcement failed, fail-open: {action.get('error')}", action=action)
        emit({"type": "enforcement", **action})


def _cmd_tail(args) -> int:
    cfg = load_config(args.config)
    logging.basicConfig(
        level=str(cfg["agent"].get("log_level", "INFO")).upper(),
        stream=sys.stderr,
        format="%(message)s",
        force=True,
    )
    w = cfg["watcher"]
    t = cfg.get("triage", {})
    ring = RingBuffer(maxlen=w.get("ring_buffer_lines", 10000))
    engine = TriageEngine(
        thresholds=t.get("thresholds"),
        window_seconds=t.get("window_seconds", 60),
        batch_max_lines=t.get("batch_max_lines", 50),
        ignore_mild_paths=t.get("ignore_mild_paths"),
    )
    tracker = UsageTracker.from_config(cfg["gateway"])
    judge = Judge(cfg["gateway"], load_sanitizer(cfg), usage=tracker)
    enforcer = Enforcer(cfg["enforcement"])
    notifier = EmailNotifier(cfg.get("alerts") or {})
    webhook = WebhookNotifier(cfg.get("alerts") or {})
    summary_day = [None]

    def usage_summary() -> None:
        """Month-to-date summary on start and whenever the UTC day changes."""
        day = tracker._keys()[0]
        if summary_day[0] != day:
            summary_day[0] = day
            _emit_json(tracker.summary())

    usage_summary()

    def emit_event(obj: dict) -> None:
        """Emit a pipeline event (verdict/enforcement/alert) to stdout and email
        it when it clears the severity gate and rate limit. Alerting must never
        break the tail loop, so every failure is only logged (fail-open)."""
        _emit_json(obj)
        if obj.get("type") not in ("alert", "verdict", "enforcement"):
            return
        if obj.get("type") == "verdict" and obj.get("followed_by_enforcement"):
            return  # the enforcement event that follows is the one notification
        for name, channel in (("email", notifier), ("webhook", webhook)):
            try:
                result = channel.notify(obj)
            except Exception:  # noqa: BLE001 - fail-open boundary
                log.exception("notify: unexpected error, %s alert not sent", name)
                continue
            if result and not result.get("ok"):
                log.warning("notify: %s alert failed: %s", name, result.get("error"))

    def stats_snapshot() -> dict:
        """Traffic + incident counters for the digest (read from the live objects)."""
        u = tracker.summary()
        return {
            "requests_emitted": tailer.emitted,
            "parse_errors": tailer.parse_errors,
            "ring_kept": len(ring),
            "ring_dropped": ring.dropped,
            "triage": dict(engine.stats),
            "llm_today": u["today"],
            "llm_month": u["month"],
        }

    def maybe_digest() -> None:
        """Send the daily/weekly digest when its interval has passed."""
        try:
            result = notifier.maybe_digest(stats_snapshot())
        except Exception:  # noqa: BLE001 - fail-open boundary
            log.exception("notify: digest failed")
            return
        if result and not result.get("ok"):
            log.warning("notify: digest email failed: %s", result.get("error"))

    def emit_batch(batch) -> None:
        handle_batch(batch, judge, enforcer, emit_event)
        usage_summary()
        maybe_digest()

    def emit(rec: dict) -> None:
        print(json.dumps(rec, separators=(",", ":"), ensure_ascii=False), flush=True)
        if enforcer.is_blocked(rec.get("ip", "")):
            return  # already judged and blocked (or would be, in dry-run): no new verdict call
        emit_batch(engine.process(rec))

    tailer = LogTailer(
        paths=w["log_paths"],
        ring=ring,
        on_record=emit,
        on_tick=lambda: emit_batch(engine.maybe_flush()),
        poll_interval=w.get("poll_interval_s", 0.5),
        rotation_check_interval_s=w.get("rotation_check_interval_s", 5.0),
    )
    log.info(
        "birgitte %s: tailing %d log(s), ring=%d, triage window=%ss batch_max=%d "
        "threshold=%s, enforcement=%s/%s, email_alerts=%s digest=%s webhook=%s, Ctrl-C to stop",
        __version__,
        len(w["log_paths"]),
        ring.maxlen,
        engine.window_seconds,
        engine.batch_max_lines,
        engine.th["suspicion_threshold"],
        enforcer.mode,
        enforcer.target,
        notifier.enabled,
        notifier.digest_mode,
        f"{webhook.kind}" if webhook.enabled else "off",
    )
    try:
        tailer.run()
    except KeyboardInterrupt:
        pass
    log.info(
        "stopped: emitted=%d parse_errors=%d ring_kept=%d dropped=%d triage=%s",
        tailer.emitted,
        tailer.parse_errors,
        len(ring),
        ring.dropped,
        engine.stats,
    )
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="birgitte",
        description="AI sentry for nginx access logs.",
    )
    parser.add_argument("--version", action="version", version=f"birgitte {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    p_check = sub.add_parser("check", help="validate a config file")
    p_check.add_argument("--config", type=Path, required=True)
    p_check.set_defaults(func=_cmd_check)

    p_replay = sub.add_parser("replay", help="parse a log file once; report rate and buffer stats")
    p_replay.add_argument("--log", type=Path, required=True)
    p_replay.add_argument("--buffer", type=int, default=10000, help="ring buffer size")
    p_replay.set_defaults(func=_cmd_replay)

    p_score = sub.add_parser("score", help="run triage over a labelled fixture; print PR report")
    p_score.add_argument("--fixture", type=Path, required=True)
    p_score.add_argument("--config", type=Path, help="optional config for triage thresholds")
    p_score.set_defaults(func=_cmd_score)

    p_judge = sub.add_parser("judge", help="judge a fixture batch via the verdict model")
    p_judge.add_argument("--config", type=Path, required=True)
    p_judge.add_argument("--fixture", type=Path, required=True, help="JSONL of records to judge")
    p_judge.add_argument(
        "--mock", action="store_true", help="built-in mock transport, no server needed"
    )
    p_judge.set_defaults(func=_cmd_judge)

    p_usage = sub.add_parser("usage", help="print today / month-to-date calls, tokens, est. cost")
    p_usage.add_argument("--config", type=Path, required=True)
    p_usage.add_argument("--json", action="store_true")
    p_usage.set_defaults(func=_cmd_usage)

    p_enforce = sub.add_parser("enforce", help="apply/reverse a block manually; audit-logged")
    p_enforce.add_argument("--config", type=Path, required=True)
    p_enforce.add_argument("--action", choices=["block", "unblock", "list"], required=True)
    p_enforce.add_argument("--ip", help="source IP to block/unblock (TEST-NET in tests)")
    p_enforce.add_argument("--reason", default="manual action")
    p_enforce.set_defaults(func=_cmd_enforce)

    p_tail = sub.add_parser("tail", help="follow configured logs; emit JSON lines to stdout")
    p_tail.add_argument("--config", type=Path, required=True)
    p_tail.set_defaults(func=_cmd_tail)

    args = parser.parse_args(argv)
    try:
        return args.func(args)
    except ConfigError as exc:
        print(f"config error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
