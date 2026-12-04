"""Command-line entry point."""

import argparse
import json
import sys
import time
from pathlib import Path

from birgitte import __version__
from birgitte.config import ConfigError, load_config
from birgitte.enforcement import Enforcer
from birgitte.ringbuffer import RingBuffer
from birgitte.sanitizer import load_sanitizer, sanitize_batch
from birgitte.tailer import LogTailer, replay_file
from birgitte.triage import Batch, TriageEngine, evaluate_rows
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


def _cmd_tail(args) -> int:
    cfg = load_config(args.config)
    w = cfg["watcher"]
    t = cfg.get("triage", {})
    ring = RingBuffer(maxlen=w.get("ring_buffer_lines", 10000))
    engine = TriageEngine(
        thresholds=t.get("thresholds"),
        window_seconds=t.get("window_seconds", 60),
        batch_max_lines=t.get("batch_max_lines", 50),
    )
    judge = Judge(cfg["gateway"], load_sanitizer(cfg))
    enforcer = Enforcer(cfg["enforcement"])

    def emit_action(action: dict) -> None:
        if not action.get("ok"):
            print(
                json.dumps(
                    {
                        "type": "alert",
                        "level": "error",
                        "error": f"enforcement failed, fail-open: {action.get('error')}",
                        "action": action,
                    },
                    separators=(",", ":"),
                    ensure_ascii=False,
                ),
                flush=True,
            )
        line = json.dumps(
            {"type": "enforcement", **action}, separators=(",", ":"), ensure_ascii=False
        )
        print(line, flush=True)

    def emit_batch(batch) -> None:
        if batch is None:
            return
        try:
            verdict = judge.judge_batch(batch)
        except (GatewayError, VerdictError) as exc:
            print(
                json.dumps(
                    {
                        "type": "alert",
                        "level": "error",
                        "error": f"verdict failed, fail-open: {exc}",
                    },
                    separators=(",", ":"),
                    ensure_ascii=False,
                ),
                flush=True,
            )
            return
        print(
            json.dumps(
                {
                    "type": "verdict",
                    "batch_count": len(batch.records),
                    "batch_max_score": round(batch.max_score, 3),
                    **verdict,
                },
                separators=(",", ":"),
                ensure_ascii=False,
            ),
            flush=True,
        )
        for action in enforcer.apply_batch(batch, verdict, hash_ip=judge.sanitizer.hash_ip):
            emit_action(action)

    def emit(rec: dict) -> None:
        print(json.dumps(rec, separators=(",", ":"), ensure_ascii=False), flush=True)
        emit_batch(engine.process(rec))

    tailer = LogTailer(
        paths=w["log_paths"],
        ring=ring,
        on_record=emit,
        on_tick=lambda: emit_batch(engine.maybe_flush()),
        poll_interval=w.get("poll_interval_s", 0.5),
        rotation_check_interval_s=w.get("rotation_check_interval_s", 5.0),
    )
    print(
        f"birgitte {__version__}: tailing {len(w['log_paths'])} log(s), ring={ring.maxlen}, "
        f"triage window={engine.window_seconds}s batch_max={engine.batch_max_lines} "
        f"threshold={engine.th['suspicion_threshold']}, "
        f"enforcement={enforcer.mode}/{enforcer.target}, Ctrl-C to stop",
        file=sys.stderr,
    )
    try:
        tailer.run()
    except KeyboardInterrupt:
        pass
    print(
        f"stopped: emitted={tailer.emitted} parse_errors={tailer.parse_errors} "
        f"ring_kept={len(ring)} dropped={ring.dropped} triage={engine.stats}",
        file=sys.stderr,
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
