# Why Birgitte (and how it complements fail2ban)

Trellis servers already run **fail2ban** with jails for `sshd` and
`wp-login.php`. So why add Birgitte? Because they watch different surfaces
with different brains:

| | fail2ban (Trellis default) | Birgitte |
|---|---|---|
| Watches | auth logs / filtered access.log lines | the full nginx `access.log` (combined + JSON), per site |
| Brain | static regex filters + counters | cheap local heuristics first; only anomalies go to a verdict LLM (local Mistral by default) |
| Decides | "N matches of this regex in T seconds → ban" | structured verdict per batch: allow / challenge / block + reason + confidence |
| Blocks with | iptables chains (`f2b-*`) | its own nftables table (`inet birgitte`), web ports only (80/443 by default, SSH untouched), TTL auto-expiry |
| Reversible | manual `unban` | TTL expiry + `birgitte enforce --action unblock`; every action audit-logged |
| Operator safety | `ignoreip` | allowlist (defaults to Trellis `ip_whitelist`) — never blocked, by IP or CIDR |
| Failure mode | keeps running (no external deps) | fail-open: on crash/timeout traffic flows + alert fires |
| Privacy | logs stay local | IPs HMAC-hashed, queries/cookies/bodies stripped before anything leaves the box |

## What fail2ban does well — and keeps doing

fail2ban is simple, battle-tested, and has zero dependencies. It stays the
right tool for **SSH and wp-login brute force**: known-bad patterns, counted,
banned. Birgitte does not replace it; on a Trellis box both run side by side
(fail2ban's `f2b-*` chains and ferm live in `ip filter` via iptables-nft;
Birgitte's blocks live in their own `inet birgitte` table, so the two never
clobber each other). If you rely on fail2ban for wp-login and xmlrpc, set
`triage.ignore_mild_paths` so Birgitte does not spend verdict calls on the same
traffic (see OPERATIONS.md, section 5).

## What Birgitte adds on the web tier

1. **Semantic verdicts, not just regex hits.** A batch of suspicious requests
   (scanner UAs, `.env`/`.git` probes, SQLi shapes, brute-force bursts) is
   judged as a whole by the verdict model: *is this an active attack, a
   false positive, or something ambiguous?* fail2ban can only count matches
   against rules someone wrote yesterday.
2. **Cheap local triage in the hot path.** Every request is scored by
   heuristics (path/UA entropy, scanner signatures, per-IP rate and error
   mix, repeat-path detection) in-process at ~96k lines/s; the LLM only ever
   sees the small suspicious batches — that is what keeps cost at ~$1.60 per
   100k requests in API mode and zero in local mode.
3. **Reversible, auditable, deterministic enforcement.** The LLM recommends;
   the firewall decides. Blocks are nftables set elements with a TTL
   (auto-expiry), every action is a JSON line in the audit log
   (what/when/why), and allowlisted operator IPs are structurally incapable
   of being blocked.
4. **Dry-run first.** `enforcement.mode: dry-run` ships by default; nothing
   blocks until an attack replay from a test IP has been verified live.
5. **Privacy by default.** Before any record leaves the box it is sanitized:
   IPs keyed-HMAC-hashed, cookies stripped, query strings and bodies dropped.
   fail2ban patterns can leak details into logs; Birgitte's outbound prompts
   are built to carry none.

## When to prefer plain fail2ban

If you only need SSH/wp-login brute-force bans and want zero moving parts,
fail2ban alone is fine. Birgitte earns its keep when the web tier itself is
the attack surface — scanner sweeps, sensitive-file probes, injection
attempts — and you want those judged in context, blocked reversibly, and
audited, without putting an LLM in the request path.
