"""Deterministic enforcement: verdicts -> firewall actions, dry-run first.

The LLM recommends; the firewall decides. Phase 4 starts in dry-run: every
action is audit-logged and nothing touches the network until the attack
replay passes in live mode. Every block carries a TTL (auto-expiry) and can
be reversed manually via `birgitte enforce --action unblock`.

nftables backend: a dedicated `inet birgitte` table with a base chain at the
input hook. Trellis's ferm role manages its own chains in `ip filter`, so the
two never clobber each other; fail2ban's iptables-nft rules live there too.
"""

import ipaddress
import json
import subprocess
import time
from datetime import datetime, timezone
from pathlib import Path

ENFORCEMENT_TARGETS = ("nftables",)

DEFAULT_TABLE = "birgitte"
DEFAULT_INPUT_PRIORITY = -10  # before ferm's filter INPUT (priority 0)

DEFAULT_BLOCK_PORTS = (80, 443)

# Idempotent: `add` is a no-op for objects that already exist, so this is safe to
# run on every start. The sets (and the blocks in them) are never flushed.
NFT_BOOTSTRAP = """\
add table inet {table}
add set inet {table} blocked4 {{ type ipv4_addr; flags timeout; }}
add set inet {table} blocked6 {{ type ipv6_addr; flags timeout; }}
add chain inet {table} input {{ type filter hook input priority {priority}; policy accept; }}
flush chain inet {table} input
"""


def build_rules(table: str, ports) -> str:
    """The drop rules for the blocked sets, as nft script lines.

    With ports (default 80/443), only web traffic from a blocked address is
    dropped, tcp and udp (HTTP/3 runs over udp/443). SSH and every other
    service stay reachable, so a block can never lock an operator out of the
    host. An empty ports list restores the original behaviour: drop everything.
    """
    ports = [int(p) for p in (ports or [])]
    rules = []
    for fam, name in (("ip", "blocked4"), ("ip6", "blocked6")):
        if not ports:
            rules.append(f"add rule inet {table} input {fam} saddr @{name} drop")
            continue
        portset = ", ".join(str(p) for p in ports)
        for proto in ("tcp", "udp"):
            rules.append(
                f"add rule inet {table} input {fam} saddr @{name} {proto} "
                f"dport {{ {portset} }} drop"
            )
    return "\n".join(rules) + "\n"


# Never auto-blocked: blocking these locks out the host itself, its LAN, or the
# reverse proxy / CDN that fronts it (whose address shows up as remote_addr).
PROTECTED_NETWORKS = [
    ipaddress.ip_network(c)
    for c in (
        "127.0.0.0/8",
        "10.0.0.0/8",
        "172.16.0.0/12",
        "192.168.0.0/16",
        "169.254.0.0/16",
        "100.64.0.0/10",
        "0.0.0.0/8",
        "224.0.0.0/4",
        "::1/128",
        "fc00::/7",
        "fe80::/10",
        "ff00::/8",
        "::/128",
    )
]


def is_protected(ip: str) -> bool:
    """True for loopback/private/link-local/multicast addresses (incl. v4-mapped v6)."""
    try:
        addr = ipaddress.ip_address(ip.split("%", 1)[0])
    except ValueError:
        return False
    if addr.version == 6 and addr.ipv4_mapped is not None:
        addr = addr.ipv4_mapped
    return any(addr in net for net in PROTECTED_NETWORKS)


def _utcnow() -> str:
    return datetime.now(timezone.utc).isoformat()


def _is_missing_element(proc) -> bool:
    """nft's error for deleting an element that is not in the set (already
    expired/never blocked); anything else (EPERM, bad table) is a real failure."""
    err = (proc.stderr or "").lower()
    return "no such file or directory" in err or "does not exist" in err


def _run_nft(args: list[str], stdin: str | None = None, timeout: float = 10.0):
    """Run the nft CLI. Returns the CompletedProcess; raises on timeout/OSError."""
    return subprocess.run(
        ["nft", *args],
        input=stdin,
        capture_output=True,
        text=True,
        timeout=timeout,
        check=False,
    )


def merge_reasons(reasons: list[str]) -> list[str]:
    """Collapse per-request triage reasons into one entry per signal.

    Counter-style reasons (`ip_rate=158`, `error_mix=155/158`, `repeat_path=3`,
    `ua_entropy=5.08`) are re-emitted on every request of a sweep, so exact-string
    dedup left one entry per request (hundreds per audit line). Keep the first
    position of each signal but its latest value; flag-style reasons
    (`critical_path:env-file`, `path:php-probe`) still dedup by exact string.
    """
    merged: dict[str, str] = {}
    for r in reasons:
        key = r.split("=", 1)[0] if "=" in r else r
        merged[key] = r  # re-assigning keeps first-seen order, latest value
    return list(merged.values())


class Enforcer:
    """Applies verdicts deterministically. Never raises on backend failure —
    fail-open: the action is returned with ok=False and the caller alerts."""

    def __init__(self, enforcement_cfg: dict, runner=None, audit_path=None):
        self.mode = enforcement_cfg.get("mode", "dry-run")
        self.target = enforcement_cfg.get("target", "nftables")
        if self.target not in ENFORCEMENT_TARGETS:
            raise ValueError(f"enforcement.target must be one of {ENFORCEMENT_TARGETS}")
        self.ttl = int(enforcement_cfg.get("block_ttl_seconds", 3600))
        self.table = enforcement_cfg.get("nft_table", DEFAULT_TABLE)
        self.priority = int(enforcement_cfg.get("nft_input_priority", DEFAULT_INPUT_PRIORITY))
        self.min_confidence = float(enforcement_cfg.get("min_confidence", 0.7))
        self.fallback_min_score = float(enforcement_cfg.get("fallback_min_ip_score", 1.5))
        ports = enforcement_cfg.get("block_ports", list(DEFAULT_BLOCK_PORTS))
        self.block_ports = [int(p) for p in (ports or [])]
        self._blocked: dict[str, float] = {}  # ip -> monotonic expiry
        self.protect_private = bool(enforcement_cfg.get("protect_private_ranges", True))
        self.allowlist = [
            ipaddress.ip_network(c, strict=False)
            for c in enforcement_cfg.get("allowlist_ips", [])
            if c
        ]
        self.audit_log = Path(
            audit_path or enforcement_cfg.get("audit_log", "/var/lib/birgitte/audit.log")
        )
        self._runner = runner or _run_nft
        self._ruleset_ready = False

    def is_allowlisted(self, ip: str) -> bool:
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            return False
        return any(addr in net for net in self.allowlist)

    def is_blocked(self, ip: str, now: float | None = None) -> bool:
        """True while a block for `ip` is in force (live) or would be (dry-run).

        Lets the tail loop stop feeding an already-judged IP into new batches:
        in dry-run nothing is dropped, so a sweeping scanner otherwise earns a
        fresh verdict call every window for as long as it keeps probing.
        """
        expiry = self._blocked.get(ip)
        if expiry is None:
            return False
        if (time.monotonic() if now is None else now) >= expiry:
            del self._blocked[ip]
            return False
        return True

    def _set_for(self, ip: str) -> str:
        addr = ipaddress.ip_address(ip)  # raises ValueError on garbage
        return "blocked4" if addr.version == 4 else "blocked6"

    def _ensure_ruleset(self) -> str | None:
        """Create (or re-apply) the dedicated table/chain/sets/rules once per process.

        One atomic nft transaction: the rules are replaced in place, so a changed
        `block_ports` takes effect on restart and an old full-drop ruleset from
        an earlier version is migrated without a window of no protection.
        Returns an error string or None."""
        if self._ruleset_ready:
            return None
        try:
            script = NFT_BOOTSTRAP.format(table=self.table, priority=self.priority) + build_rules(
                self.table, self.block_ports
            )
            boot = self._runner(["-f", "-"], stdin=script)
            if boot.returncode != 0:
                return f"nft bootstrap failed: {boot.stderr.strip()}"
            self._ruleset_ready = True
            return None
        except (subprocess.TimeoutExpired, OSError) as exc:
            return f"nft ensure_ruleset: {exc}"

    def _audit(self, action: dict) -> dict:
        action = {"ts": _utcnow(), **action}
        try:
            self.audit_log.parent.mkdir(parents=True, exist_ok=True)
            with open(self.audit_log, "a", encoding="utf-8") as fh:
                fh.write(json.dumps(action, ensure_ascii=False) + "\n")
        except OSError:
            pass  # audit failure must never break enforcement or traffic
        return action

    def _apply(
        self, action: str, ip: str, reason: str, verdict: dict | None, extra: dict | None = None
    ) -> dict:
        base = {
            **(extra or {}),
            "action": action,
            "ip": ip,
            "mode": self.mode,
            "target": self.target,
            "ttl_seconds": self.ttl if action == "block" else None,
            "reason": reason,
            "verdict": verdict.get("verdict") if verdict else None,
            "severity": verdict.get("severity") if verdict else None,
        }
        if not ip:
            return self._audit({**base, "ok": False, "error": "no ip in record"})
        try:
            ipaddress.ip_address(ip)
        except ValueError:
            return self._audit({**base, "ok": False, "error": f"invalid ip {ip!r}"})
        if action == "block" and self.is_allowlisted(ip):
            return self._audit({**base, "ok": True, "skipped": "allowlisted"})
        if action == "block" and self.protect_private and is_protected(ip):
            return self._audit({**base, "ok": True, "skipped": "protected_range"})
        if self.mode == "dry-run":
            cmd = self._command(action, ip)
            self._track(action, ip)
            return self._audit({**base, "ok": True, "dry_run": True, "would_run": cmd})
        err = self._ensure_ruleset()
        if err:
            return self._audit({**base, "ok": False, "error": err})
        cmd = self._command(action, ip)
        try:
            proc = self._runner(cmd[1:])
            if proc.returncode != 0 and not (action == "unblock" and _is_missing_element(proc)):
                err = proc.stderr.strip() or "nft error"
                return self._audit({**base, "ok": False, "error": err, "command": cmd})
            self._track(action, ip)
            return self._audit({**base, "ok": True, "command": cmd})
        except (subprocess.TimeoutExpired, OSError) as exc:
            return self._audit({**base, "ok": False, "error": str(exc), "command": cmd})

    def _track(self, action: str, ip: str) -> None:
        if action == "block":
            self._blocked[ip] = time.monotonic() + self.ttl
        else:
            self._blocked.pop(ip, None)

    def _command(self, action: str, ip: str) -> list[str]:
        nft_set = self._set_for(ip)
        if action == "block":
            return [
                "nft",
                "add",
                "element",
                "inet",
                self.table,
                nft_set,
                f"{{ {ip} timeout {self.ttl}s }}",
            ]
        return ["nft", "delete", "element", "inet", self.table, nft_set, f"{{ {ip} }}"]

    def block(
        self, ip: str, reason: str = "", verdict: dict | None = None, extra: dict | None = None
    ) -> dict:
        return self._apply("block", ip, reason, verdict, extra)

    def unblock(self, ip: str, reason: str = "manual unblock") -> dict:
        return self._apply("unblock", ip, reason, None)

    def _skip_batch(self, why: str, verdict: dict, **detail) -> dict:
        return self._audit(
            {
                "action": "block",
                "ip": None,
                "mode": self.mode,
                "target": self.target,
                "reason": verdict.get("reason", ""),
                "verdict": verdict.get("verdict"),
                "severity": verdict.get("severity"),
                "ok": True,
                "skipped": why,
                **detail,
            }
        )

    def apply_batch(self, batch, verdict: dict, hash_ip=None) -> list[dict]:
        """Enforce a 'block' verdict on the sources that earned it, not the whole batch.

        Attribution: the IPs the model named in `offenders` (hashes, mapped back
        via `hash_ip`); if it named none, only IPs whose own triage score reaches
        `fallback_min_ip_score`. Hallucinated hashes match nothing. A verdict below
        `min_confidence` blocks nobody. Skips are audit-logged. Allowlist and
        protected ranges still apply per IP in `block`.
        """
        if verdict.get("verdict") != "block":
            return []
        confidence = verdict.get("confidence", 1.0)
        if confidence < self.min_confidence:
            return [
                self._skip_batch(
                    "low_confidence",
                    verdict,
                    confidence=confidence,
                    min_confidence=self.min_confidence,
                )
            ]
        per_ip: dict[str, dict] = {}
        for rec in batch.records:
            ip = rec.get("ip", "")
            info = per_ip.setdefault(ip, {"score": 0.0, "reasons": []})
            info["score"] = max(info["score"], rec.get("triage_score", 0.0))
            info["reasons"].extend(rec.get("triage_reasons", []))

        named = set(verdict.get("offenders") or [])
        if named and hash_ip is not None:
            attribution = "llm"
            selected = [ip for ip in per_ip if hash_ip(ip) in named]
        else:
            attribution = "triage_score"
            selected = [ip for ip, i in per_ip.items() if i["score"] >= self.fallback_min_score]
        if not selected:
            return [
                self._skip_batch(
                    "no_attributable_offender",
                    verdict,
                    attribution=attribution,
                    batch_ips=len(per_ip),
                )
            ]
        return [
            self.block(
                ip,
                reason=verdict.get("reason", ""),
                verdict=verdict,
                extra={
                    "attribution": attribution,
                    "ip_score": round(per_ip[ip]["score"], 3),
                    "ip_reasons": merge_reasons(per_ip[ip]["reasons"]),
                    "batch_ips": len(per_ip),
                    "batch_ips_spared": len(per_ip) - len(selected),
                },
            )
            for ip in selected
        ]

    def list_blocks(self) -> dict:
        """Current contents of the birgitte nft table (read-only)."""
        if self.mode == "dry-run":
            return {"mode": self.mode, "note": "dry-run: no firewall state", "table": self.table}
        try:
            proc = self._runner(["list", "table", "inet", self.table])
            return {
                "mode": self.mode,
                "table": self.table,
                "ok": proc.returncode == 0,
                "ruleset": proc.stdout if proc.returncode == 0 else proc.stderr.strip(),
            }
        except (subprocess.TimeoutExpired, OSError) as exc:
            return {"mode": self.mode, "table": self.table, "ok": False, "error": str(exc)}
