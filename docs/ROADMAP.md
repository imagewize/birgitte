# Birgitte — roadmap

Phased plan from empty repo to a guard that watches, judges, and acts.
Each phase ends with something runnable and verifiable.

## Status snapshot (2026-12-04)

Phases 0–4 done (enforcement live in dry-run): 60 tests pass, ruff clean. The
pipeline runs end to end (`birgitte tail` → verdict → enforcement action,
dry-run); nothing blocks until the live attack replay passes on the server.
Key numbers: ~96k lines/s replay (ring kept 10k / dropped 190k at 200k lines),
triage PR 1.000 on the 27-record labelled fixture, verdict ≈$1.60 per 100k
requests (api mode), fail-open verified live. Dev commands and CLI reference:
see `AGENTS.md` → "Current state".

Next: flip `enforcement.mode: live` after the on-server attack replay, then
Phase 5 (alerting) and Phase 7 (Ansible role push) — the maintainer wants the
Ansible part next.

## Phase 0 — foundation (this commit)

- [x] Repo skeleton: `README.md`, `docs/ROADMAP.md`
- [x] `config.example.yaml` — log paths, buffer size, triage thresholds, gateway (local/api/hybrid), enforcement target, alert webhook
- [x] `pyproject.toml` — Python 3.11+ chosen, Node ruled out (see AGENTS.md)
- [x] `systemd/birgitte.service` + `systemd/install.sh` (unprivileged user, read-only on logs, key file 0600)
- [x] `LICENSE` (MIT)
- [x] `AGENTS.md`, `docs/MODELS.md`, `src/birgitte` CLI skeleton + smoke tests

## Phase 1 — the watcher: log tailer

- [x] Follow one or more nginx `access.log` files (combined + JSON formats), handle rotation via inode check (`src/birgitte/tailer.py`)
- [x] Parse into structured records (`src/birgitte/logparse.py`); bounded ring buffer (default 10k lines) with drop-oldest (`src/birgitte/ringbuffer.py`)
- [x] Emit normalized JSON lines to stdout (`birgitte tail`); `birgitte replay` for one-shot parsing
- [x] Verify: replayed 200k-line synthetic log — 200,000 parsed, 0 errors, ~96k lines/s; ring kept=10,000 dropped=190,000 (drop-oldest confirmed); live `tail` smoke emitted 5/6 fixture lines + 1 parse error, clean SIGINT shutdown

## Phase 2 — local triage (no LLM yet)

- [x] Feature extraction: Shannon entropy of path/UA, scanner/tool UA signatures, critical/mild path signatures, per-IP request window, status-code mix, repeat-path (brute force), time-of-day baseline (`src/birgitte/features.py`, `src/birgitte/triage.py`)
- [x] Scorer: tuned heuristics, weighted, threshold 1.0 (ONNX model stays optional — open question below)
- [x] Batch suspicious lines (window 60s or N lines) for escalation — timer-driven `maybe_flush` so quiet periods still close batches
- [x] Verify: labelled fixture 27 records (15 attack / 12 normal, `tests/fixtures/triage.labelled.jsonl`) → `birgitte score` reports **precision=1.000 recall=1.000 f1=1.000**; live tail smoke emitted a batch on the timer

## Phase 3 — verdict model (local and/or API behind one localhost interface)

- [x] Local mode (default): agent POSTs to `gateway.local_url` (Ollama/llama.cpp OpenAI-compatible, `ministral-3:3b`); no key anywhere
- [x] API mode: agent POSTs to `gateway.api_url` (LiteLLM-style proxy holding the key); the agent never reads, holds, or sends a key
- [x] Hybrid mode (`src/birgitte/verdict.py` `Judge`): local first; API when local verdict is `challenge` with confidence < 0.8 or the local call fails
- [ ] Gateway key issued via Requesty/OpenRouter-style router with per-key monthly cap + alerts (api/hybrid only) — operational step, outside the agent
- [x] Sanitizer (`src/birgitte/sanitizer.py`): keyed HMAC IP hashes (key in 0600 file, ephemeral in dev), query strings/cookies/raw stripped, fields truncated
- [x] Structured verdict prompt + schema-validated parsing: `verdict: allow|challenge|block`, severity, confidence, reason, suggested_rule; `response_format: json_object`, temperature 0
- [x] Batching keeps prompts small (max_prompt_records=50); fail-open on any gateway/verdict error (alert emitted, traffic flows)
- [x] Verify: `birgitte judge --mock` on `tests/fixtures/verdict.sample.jsonl` → schema-valid verdicts in local and api mode; 342 prompt tokens for 3 records → est. **$1.60 per 100k requests** at $0.14/M (cap $10); live tail smoke with no model running emitted a fail-open alert and kept flowing

## Phase 4 — enforcement (deterministic)

- [x] Dry-run mode first: verdicts logged as `{"type":"enforcement"}` actions, nothing blocked
- [x] nftables block via CLI with TTL (auto-expiry), allowlist for your own IPs — dedicated
  `inet birgitte` table, input-hook chain at priority -10, `blocked4`/`blocked6` timeout sets,
  so Trellis ferm (`ip filter`) and fail2ban (iptables-nft) never clash (`src/birgitte/enforcement.py`)
- [ ] Optional: CrowdSec bouncer integration; optional: njs `js_access` 403 for per-request inline blocking
- [x] Audit log of every action taken (JSON lines: ts/action/ip/mode/ttl/reason/verdict, reversible
  via TTL + `birgitte enforce --action unblock`)
- [x] Verify: attack replay from a test IP blocked in dry-run — integration test fake log → triage
  → mocked LLM → enforcement dry-run (`tests/test_enforcement.py`), allowlisted IP never blocked
- [x] Verify live on the dev VM (2026-12-04, Lima imagewize.com, 8 GiB): `trellis provision --tags
  birgitte development` green; seeded sqlmap line → local ministral-3:3b verdict
  `block/critical` → dry-run enforcement action in journal + `/var/lib/birgitte/audit.log`
  with `would_run: nft add element inet birgitte blocked4 { 198.51.100.23 timeout 3600s }`.
  Live-mode block still pending: flip `enforcement.mode: live` only after a live attack replay
  on a production box

## Phase 5 — alerting ("sending a trump")

- [x] Webhook notifier (`alerts.webhook*`, `WebhookNotifier` in `src/birgitte/notify.py`, 0.6.0): Slack, Telegram or generic JSON;
  same severity gate and sliding-window rate limit as email; https-only URL treated as a secret (never logged), no redirects, fail-open
- [x] Email notifier via the server's own MTA (`alerts.email.*`, `src/birgitte/notify.py`): the message is piped to a
  sendmail-compatible binary (`alerts.email.sendmail_path`, default `/usr/sbin/sendmail` — postfix, Trellis's
  msmtp-mta, or mailpit `sendmail` on dev boxes), so no external service, key, or account is needed. Plain-text
  alerts to `alerts.email.to`, severity-graded (`alerts.email.min_severity`, default `high`) and rate-limited
  (`alerts.rate_limit_per_minute`, sliding window) — no alert storms. Send failures only log a warning (fail-open).
  On Trellis the role defaults `to` to `mail_admin` and relies on the msmtp role's `/usr/sbin/sendmail`.
- [x] Daily/weekly digest of traffic pattern + incidents by email (`alerts.digest: off|daily|weekly`, needs
  `email.enabled`): requests/ring/triage counters, verdict-model usage, incident counts by severity with the
  high/critical events listed; sent when the interval passes in the tail loop.
- [x] Verify (email, dev): seeded sqlmap-style lines into a dev-VM `access.log`; the alert email landed in mailpit
  (2026-12-05, birgitte 0.5.4 + role v1.5.1, `alerts.email.sendmail_path` = `<mailpit>/mailpit sendmail`). The check
  found that `sendmail_path` could not carry arguments and that mailpit rejects `-oi`; fixed in 0.5.4 and covered by
  `tests/test_notify_sendmail_exec.py` (real subprocess against stub sendmail binaries; 213 tests)
- [ ] Verify (email, prod): an alert reaches `mail_admin` through the msmtp/Brevo relay on a real server
- [x] Webhook: shipped (0.6.0, role v1.6.0) but deliberately unused — alerting stays email-only (prod via msmtp/Brevo to `mail_admin`, dev via mailpit). No Slack/Telegram account, and WhatsApp has no free reliable path. Unit + local-HTTP-server tests cover it; no live endpoint tried. A free push channel (ntfy) would be a small `kind` if wanted later

## Phase 6 — hardening & tests

- [x] Unit tests: parser, sanitizer, feature extractor, verdict schema/routing, tailer, triage — 43 passing
- [ ] Integration test: fake log stream → triage → (mocked) LLM → enforcement dry-run (partially covered by `judge --mock`; needs the enforcement leg)
- [x] Failure-mode tests: log rotation mid-stream, gateway down (fail-open + alert), malformed lines
- [ ] Load test: sustained high request rate, confirm RAM stays flat (ring buffer) and latency unaffected (one-shot 200k-line replay at ~96k lines/s done; sustained test pending)
- [ ] Security review of the agent itself: no secrets in memory/logs, minimal privileges, read-only FS access

## Phase 7 — deployment: standalone Ansible Galaxy role (next up, alongside Phase 4)

Decision (2026-12-04): the role is a **standalone Galaxy role**, not vendored into
the Trellis repo. It lives in its own repo `~/code/birgitte-ansible-role` →
`github.com/imagewize/birgitte-ansible-role`, Galaxy role **`imagewize.birgitte`**
(following the `imagewize/trellis-wp-monitoring` precedent: role at repo root,
`role_name`/`namespace` in `meta/main.yml`, MIT, consumed by Trellis via
`galaxy.yml` with pinned `src:` + `version:`, then one guarded line in
`server.yml`). The birgitte package stays in this repo; the role pip-installs
it (`birgitte_pip_spec`, git URL until PyPI).

- [x] Role scaffolded at `~/code/birgitte-ansible-role`: `meta/` (role_name `birgitte`, namespace `imagewize`), `defaults/` (every config var; log paths default to per-Trellis-site `{{ www_root }}/<site>/logs/access.log` from `wordpress_sites`; allowlist defaults to `ip_whitelist`), `tasks/` (user in `adm`, dirs, pip install, HMAC key 0600 from vault var or persisted seed, config + unit templates, enable/start), `handlers/`, `templates/` (config.yaml.j2, birgitte.service.j2, litellm proxy unit+config)
- [x] `birgitte_local_model: true` → install Ollama, pull `ministral-3:3b`, `gateway.mode: local`; api/hybrid installs a LiteLLM proxy as a separate `birgitte-proxy` user (0600 key) so the agent user can never read it
- [x] `imagewize/birgitte` pushed, tagged `v0.1.0` (2026-12-04). `imagewize/birgitte-ansible-role` tagged `v1.0.0` locally; push + Galaxy import on galaxy.ansible.com pending (user-side click; no token in chat)
- [x] Trellis wiring on branch `birgitte-wiring` (2026-12-04): `galaxy.yml` pinned entry (git src until Galaxy import, then switch to `src: imagewize.birgitte`), guarded `server.yml` line `when: birgitte_enabled | default(false)` tags `[birgitte]`, `group_vars/all/birgitte.yml` (vault placeholders) + `group_vars/development/birgitte.yml` (opt-in; light 4 GiB profile without the model, full 8 GiB profile with it). Merged to Trellis `main` (imagewize.com#410, 2026-12-04), role pinned to `v1.1.0`
- [ ] Keep `systemd/install.sh` in this repo as the non-Ansible fallback
- [x] Local verification: `ansible-playbook server.yml -i hosts/development -e env=development --syntax-check` clean; config/unit templates render checked
- [x] Real run on the dev VM (2026-12-04, Lima `imagewize.com` @ 127.0.0.1, 8 GiB): `trellis provision --tags birgitte development` green (user in adm+www-data, python3-pip, nftables, HMAC key 0600 on-server, config+unit, ollama + ministral-3:3b); `systemctl status birgitte` active, tailing 4 site logs; seeded attack line → verdict + dry-run enforcement in audit.log (see Phase 4). Role fixes found by this run: pip3 prerequisite, controller-side lookup bug, web-group log perms

## Open questions

- [x] Python vs Node runtime — Python 3.11+ (ONNX ecosystem, LiteLLM, systemd packaging); see AGENTS.md
- [x] Verdict model: local on-box Mistral vs capped API — both, via `gateway.mode: local | api | hybrid`; default `local`; see docs/MODELS.md
- [ ] Ship with heuristics-only triage, or bundle a small local model for offline mode?
- [x] Which enforcement first: **nftables** (decided 2026-12-04) — dedicated `inet birgitte`
  table coexists with Trellis ferm + fail2ban on Ubuntu 24.04 (iptables-nft); CrowdSec/njs later
- [ ] Multi-site support: one agent per vhost, or one agent tailing many logs with per-site baselines?
- [ ] Publish to PyPI/npm under `birgitte` (name is free on both) or keep GitHub-only?
