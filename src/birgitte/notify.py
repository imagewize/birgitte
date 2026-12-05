"""Phase 5 alerting: email through the server's own MTA, no external service.

The message is piped to a sendmail-compatible binary (`alerts.email.sendmail_path`,
default /usr/sbin/sendmail). That covers postfix, the msmtp-mta package Trellis
installs (relaying via the project's SMTP settings), and mailpit's sendmail
mode on dev boxes — all accept `-t -oi` with the full message on stdin.
Plain text only; no key, account, or third-party API is involved.

Alerts are severity-graded (only >= alerts.email.min_severity is emailed) and
rate-limited (alerts.rate_limit_per_minute, sliding window) so a scanner sweep
cannot flood the operator's mailbox. A daily/weekly digest (alerts.digest)
summarizes traffic and incidents. Sending never breaks the tail loop: failures
are returned as {"ok": False} and logged by the caller (fail-open).
"""

import json
import logging
import os
import shlex
import subprocess
import time
from datetime import datetime, timezone
from email.message import EmailMessage
from email.utils import format_datetime

log = logging.getLogger("birgitte")

SEVERITY_ORDER = {"low": 0, "medium": 1, "high": 2, "critical": 3}
DIGEST_INTERVALS = {"off": 0, "daily": 86400, "weekly": 604800}
DEFAULT_SENDMAIL = "/usr/sbin/sendmail"
NOTIFY_EVENT_TYPES = ("alert", "verdict", "enforcement")
MAX_DIGEST_NOTABLE = 50


def severity_of(event: dict) -> str:
    """Grade a pipeline event for the severity gate.

    Fail-open alerts and failed enforcement are high; block verdicts and
    blocks carry the model's severity; challenges are medium; everything
    else (allow verdicts, unblocks, low alerts) is low.
    """
    sev = str(event.get("severity") or "").lower()
    if sev not in SEVERITY_ORDER:
        sev = ""
    etype = event.get("type")
    if etype == "alert":
        return "high" if event.get("level") == "error" else (sev or "medium")
    if etype == "enforcement":
        if not event.get("ok"):
            return "high"
        if event.get("action") == "block":
            return sev or "high"
        return "low"
    if etype == "verdict":
        verdict = event.get("verdict")
        if verdict == "block":
            return sev or "high"
        if verdict == "challenge":
            return sev or "medium"
        return "low"
    return sev or "low"


def summarize(event: dict) -> str:
    """One-line human summary of an event, used in subjects and the digest."""
    etype = event.get("type")
    if etype == "verdict":
        return (
            f"verdict {event.get('verdict')} ({event.get('severity')}): {event.get('reason', '')}"
        )
    if etype == "enforcement":
        return (
            f"{event.get('action')} {event.get('ip')} mode={event.get('mode')}: "
            f"{event.get('reason', '')}"
        )
    if etype == "alert":
        return f"alert {event.get('level')}: {event.get('error', '')}"
    return json.dumps(event, ensure_ascii=False)[:200]


class RateLimiter:
    """Sliding-window limiter: at most `per_minute` sends in any 60 s window."""

    def __init__(self, per_minute: int, clock=time.time):
        self.per_minute = max(1, int(per_minute))
        self.clock = clock
        self._sent: list[float] = []

    def allow(self) -> bool:
        now = self.clock()
        self._sent = [t for t in self._sent if now - t < 60.0]
        if len(self._sent) >= self.per_minute:
            return False
        self._sent.append(now)
        return True


def _run_sendmail(argv: list[str], message: str):
    return subprocess.run(
        argv, input=message, capture_output=True, text=True, timeout=30, check=False
    )


def _utc(ts: float) -> str:
    return datetime.fromtimestamp(ts, timezone.utc).strftime("%Y-%m-%d %H:%M UTC")


class DigestBuffer:
    """Accumulates pipeline events between digests and renders a plain-text digest."""

    def __init__(self, clock=time.time):
        self.clock = clock
        self.since = clock()
        self.total = 0
        self.by_severity: dict[str, int] = {}
        self.by_type: dict[str, int] = {}
        self.notable: list[dict] = []

    def add(self, event: dict, severity: str) -> None:
        self.total += 1
        self.by_severity[severity] = self.by_severity.get(severity, 0) + 1
        etype = str(event.get("type") or "unknown")
        self.by_type[etype] = self.by_type.get(etype, 0) + 1
        if (
            SEVERITY_ORDER.get(severity, 0) >= SEVERITY_ORDER["high"]
            and len(self.notable) < MAX_DIGEST_NOTABLE
        ):
            self.notable.append(event)

    def render(self, stats: dict, mode: str) -> tuple[str, str]:
        now = self.clock()
        subject = f"digest ({mode}) {_utc(now)}: {self.total} events"
        triage = stats.get("triage") or {}
        today = stats.get("llm_today") or {}
        month = stats.get("llm_month") or {}
        lines = [
            f"birgitte digest ({mode}) - {_utc(now)}",
            f"window: {_utc(self.since)} .. {_utc(now)}",
            "",
            "Traffic",
            f"  requests parsed: {stats.get('requests_emitted', 0)} "
            f"({stats.get('parse_errors', 0)} unparseable)",
            f"  ring buffer: kept {stats.get('ring_kept', 0)}, "
            f"dropped {stats.get('ring_dropped', 0)}",
            f"  triage: scored {triage.get('scored', 0)}, "
            f"suspicious {triage.get('suspicious', 0)}, batches {triage.get('batches', 0)}",
        ]
        if today:
            tokens = today.get("prompt_tokens", 0) + today.get("completion_tokens", 0)
            lines.append(
                f"  verdict model today: {today.get('calls', 0)} calls, {tokens} tokens, "
                f"est. ${today.get('est_cost_usd', 0.0):.4f}"
            )
        if month:
            tokens = month.get("prompt_tokens", 0) + month.get("completion_tokens", 0)
            lines.append(
                f"  verdict model month: {month.get('calls', 0)} calls, {tokens} tokens, "
                f"est. ${month.get('est_cost_usd', 0.0):.4f}"
            )
        sev = ", ".join(
            f"{k}={v}"
            for k, v in sorted(
                self.by_severity.items(), key=lambda kv: -SEVERITY_ORDER.get(kv[0], 0)
            )
        )
        lines += [
            "",
            f"Incidents: {self.total} events ({sev or 'none'})",
            f"  by type: {json.dumps(self.by_type, sort_keys=True)}",
        ]
        if self.notable:
            lines += [f"  - [{severity_of(ev)}] {summarize(ev)}" for ev in self.notable]
        else:
            lines.append("  - none at high/critical severity")
        return subject, "\n".join(lines) + "\n"


class EmailNotifier:
    """Emails alerts and digests via the local sendmail binary. Never raises."""

    def __init__(self, alerts_cfg: dict, runner=None, clock=time.time):
        alerts_cfg = alerts_cfg or {}
        email = alerts_cfg.get("email") or {}
        self.enabled = bool(email.get("enabled", False))
        self.to = str(email.get("to", "")).strip()
        self.from_addr = str(email.get("from", "birgitte@localhost")).strip()
        self.sendmail_path = str(email.get("sendmail_path", DEFAULT_SENDMAIL)).strip()
        self.subject_prefix = str(email.get("subject_prefix", "[birgitte]"))
        sev = str(email.get("min_severity", "high")).lower()
        self.min_severity = sev if sev in SEVERITY_ORDER else "high"
        self.rate_limiter = RateLimiter(alerts_cfg.get("rate_limit_per_minute", 10), clock)
        self.digest_mode = str(alerts_cfg.get("digest", "off")).lower()
        if self.digest_mode not in DIGEST_INTERVALS:
            self.digest_mode = "off"
        self.clock = clock
        self._runner = runner or _run_sendmail
        self.digest = DigestBuffer(clock)
        interval = DIGEST_INTERVALS[self.digest_mode]
        self._next_digest = clock() + interval if interval else None

    def build_message(self, subject: str, body: str) -> str:
        """Full RFC 822 message (headers + plain-text body) for `sendmail -t`."""
        msg = EmailMessage()
        msg["Subject"] = f"{self.subject_prefix} {subject}"
        msg["From"] = self.from_addr
        msg["To"] = self.to
        msg["Date"] = format_datetime(datetime.fromtimestamp(self.clock(), timezone.utc))
        msg.set_content(body)
        return msg.as_string()

    def _argv(self) -> list[str]:
        """Command line for the sendmail pipe. `sendmail_path` may carry its own
        arguments (mailpit's `/opt/mailpit/mailpit sendmail`), so it is split
        shell-style. `-oi` (don't treat a lone "." as end of input) is a
        sendmail/postfix/msmtp flag; mailpit's sendmail subcommand rejects it."""
        cmd = shlex.split(self.sendmail_path)
        flags = ["-t"] if os.path.basename(cmd[0]) == "mailpit" else ["-t", "-oi"]
        return cmd + flags

    def send(self, subject: str, body: str) -> dict:
        """Pipe one message to the local sendmail. Returns a result dict; never raises."""
        if not self.enabled:
            return {"ok": True, "skipped": "email disabled"}
        message = self.build_message(subject, body)
        try:
            proc = self._runner(self._argv(), message)
        except (subprocess.TimeoutExpired, OSError, ValueError, IndexError) as exc:
            return {"ok": False, "error": f"sendmail: {exc}"}
        if proc.returncode != 0:
            err = (proc.stderr or "").strip()
            return {"ok": False, "error": err or f"sendmail exit {proc.returncode}"}
        return {"ok": True}

    def notify(self, event: dict) -> dict | None:
        """Grade one pipeline event and email it if it clears the severity gate
        and the rate limit. Every event still feeds the digest. Returns the send
        result, or None when nothing was sent."""
        severity = severity_of(event)
        self.digest.add(event, severity)
        if not self.enabled:
            return None
        if SEVERITY_ORDER.get(severity, 0) < SEVERITY_ORDER.get(self.min_severity, 2):
            return None
        if not self.rate_limiter.allow():
            log.info("notify: alert rate-limited: %s", summarize(event))
            return {"ok": True, "skipped": "rate_limited"}
        subject = f"{severity.upper()}: {summarize(event)}"
        # ASCII-only body keeps the message 7bit — readable raw in any MTA/queue
        body = (
            f"birgitte alert [{severity}] - {_utc(self.clock())}\n\n{json.dumps(event, indent=2)}\n"
        )
        return self.send(subject, body)

    def maybe_digest(self, stats: dict) -> dict | None:
        """Send the digest once its interval has passed. None when off, disabled,
        or not due yet."""
        if self._next_digest is None or not self.enabled:
            return None
        now = self.clock()
        if now < self._next_digest:
            return None
        subject, body = self.digest.render(stats, self.digest_mode)
        result = self.send(subject, body)
        self.digest = DigestBuffer(self.clock)
        self._next_digest = now + DIGEST_INTERVALS[self.digest_mode]
        return result
