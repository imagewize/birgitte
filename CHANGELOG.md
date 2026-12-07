# Changelog

## 0.7.0 — 2026-12-07

### Added

- `alerts.ip_cooldown_seconds` (default `86400`, `0` = off): one block alert per
  offending IP per cooldown, for both email and webhook. A scanner that returns
  after its 60 min block expires used to send a fresh alert every time. Only
  successful enforcement events with an IP are held back; failed enforcement and
  alerts always pass, and the cooldown starts only once an alert was really sent.
  The daily digest still counts every event. Existing configs get the 24 h default.

## 0.6.2 — 2026-12-07

### Changed

- One incident now sends one alert: when a verdict is followed by enforcement
  events, the verdict is no longer emailed or posted to the webhook, since the
  enforcement alert already carries the IP, reason, score and signals. Verdicts
  with no enforcement action (challenge, spared IPs) still notify. Verdict events
  gain `followed_by_enforcement`. The verdict is now emitted after enforcement
  runs, but before the enforcement events.

## 0.6.1 — 2026-12-06

### Changed

- Alert emails are now readable instead of a bare JSON dump: a one-line headline
  (`DRY RUN - would block <ip> (nothing was blocked)`), an aligned fact table
  (IP, reason, score, signals, duration, target, mode, batch), the would-run
  command for dry runs, and the verdict summary with LLM cost. The full event JSON
  stays at the bottom under "Raw event:". Unknown event types still send raw JSON.

## 0.6.0 — 2026-12-05

### Added

- Phase 5 webhook notifier (`WebhookNotifier` in `notify.py`, `alerts.webhook*`):
  the same severity gate (`alerts.webhook.min_severity`, default `high`) and
  sliding-window rate limit (`alerts.rate_limit_per_minute`, counted per channel)
  as email, posted to Slack (`{"text"}`), Telegram (`sendMessage` with
  `chat_id`) or a generic JSON endpoint (`{source,severity,summary,ts,event}`).
  Stdlib HTTP only; redirects are not followed; `alerts.webhook_url` must be
  https (http only for localhost) and is never logged or included in an error
  (a Telegram bot token lives in the URL). Off by default
  (`alerts.webhook.enabled: false`); failures only log a warning (fail-open).
  New keys: `alerts.webhook.{enabled,kind,min_severity,chat_id,timeout_s}`;
  `alerts.webhook_url` is now read. The webhook receives the one-line summary,
  which for enforcement events includes the offending IP; email already carries
  the full event.

## 0.5.4 — 2026-12-05

### Fixed

- `alerts.email.sendmail_path` may now carry arguments. It was run as a single
  executable path, so mailpit's documented dev setting
  (`/opt/mailpit/mailpit sendmail`) failed with `No such file or directory`
  and no alert mail was delivered. The value is split shell-style (quote paths
  containing spaces). For a `mailpit` executable, `-oi` is no longer appended
  because mailpit's sendmail subcommand rejects it; other commands still get
  `-t -oi`. An unparsable value fails open like any other send error.

## 0.5.3 — 2026-12-05

### Added

- Phase 5 email alerting (`alerts.email.*`, new `src/birgitte/notify.py`):
  verdict/enforcement/alert events that clear `alerts.email.min_severity`
  (default `high`) and the `alerts.rate_limit_per_minute` sliding window are
  emailed as plain text to `alerts.email.to`. The message is piped to
  `alerts.email.sendmail_path -t -oi` (default `/usr/sbin/sendmail`), so it
  works with postfix, Trellis's msmtp-mta (relay via the project's SMTP
  settings), or mailpit's `sendmail` on dev boxes — no external service, key,
  or account. `alerts.digest: off|daily|weekly` emails a digest of traffic
  (requests, ring buffer, triage counters, verdict-model usage) and incidents
  (counts by severity, high/critical events listed) when the interval passes.
  Send failures never break the tail loop: they log a warning (fail-open).
  New keys: `alerts.email.{enabled,to,from,sendmail_path,min_severity,subject_prefix}`;
  `alerts.rate_limit_per_minute` and `alerts.digest` are now consumed (the
  webhook notifier remains unimplemented; `alerts.webhook_url` is still unread).

## 0.5.2 — 2026-12-05

### Fixed

- Audit-log `ip_reasons` no longer grows by one entry per request. Counter
  reasons (`ip_rate=N`, `error_mix=E/N`, `repeat_path=N`, `ua_entropy=X`) were
  deduplicated by exact string, so a 500-request sweep wrote ~250 entries (several
  KB) into a single audit line. They are now merged per signal, keeping the
  latest value; flag reasons (`critical_path:*`, `path:*`) are unchanged.
- An IP that already has a block in force (live) or would have one (dry-run) no
  longer feeds new triage batches, so it stops earning a fresh verdict call every
  window. In dry-run nothing is dropped, so a scanner kept probing and was
  re-judged up to 10 times in about 70 seconds. The state is in memory and expires
  with `block_ttl_seconds`; allowlisted, protected-range and failed blocks are not
  tracked, and `birgitte enforce --action unblock` clears it. A restart resets it.

## 0.5.1 — 2026-12-05

### Fixed

- `birgitte --version` (and the `check` and start lines) reported `0.3.0` on
  0.4.0 and 0.5.0 because `__version__` was a hardcoded string that was not
  bumped. It is now read from the installed package metadata, so
  `pyproject.toml` is the only place the version lives; a test asserts they
  match. No behaviour change otherwise.

## 0.5.0 — 2026-12-05

### Added

- `triage.ignore_mild_paths` (default `[]`): mild path signals that score
  nothing, for installs where another layer already covers them, e.g.
  `[wp-login, xmlrpc]` with fail2ban's wp-login jail and an nginx 444 on
  xmlrpc. Without it, three wp-login hits cross the 1.0 threshold (wp-login 0.25
  + the generic `php-probe` 0.25 + `repeat_path` 0.8) and spend a verdict call
  on traffic fail2ban only bans at six.
  Valid names: `wp-login`, `xmlrpc`, `phpmyadmin`, `admin-probe`, `php-probe`,
  `injection`; an ignored name also suppresses `php-probe` for that same
  request. Unknown names fail `birgitte check`. Critical paths (`.env`,
  `.git`, `wp-config`, ...) cannot be ignored. Default behaviour is unchanged. Documented in
  `docs/OPERATIONS.md` (section 5) and `docs/WHY-BIRGITTE.md`.

## 0.4.0 — 2026-12-05

### Changed

- **Blocks no longer cut SSH (or any non-web service).** The nftables rules now
  drop only `tcp`/`udp` ports 80 and 443 from a blocked address instead of all
  inbound traffic. Previously `ip saddr @blocked4 drop` matched every port, so
  a block (for example of an operator IP that was not allowlisted) also locked
  that address out of SSH for the whole TTL.
- New `enforcement.block_ports` (default `[80, 443]`). An empty list restores
  the old drop-everything behaviour.
- The ruleset is re-applied atomically on every agent start (`flush chain` plus
  the rules in one `nft -f` transaction; the blocked sets are not touched), so
  a changed `block_ports`, or an upgrade from 0.3.x with the old full-drop
  rules, takes effect on restart with no unprotected window. Because the chain
  is flushed, changing `nft_input_priority` of an existing table still needs
  `nft delete table inet birgitte` first.

Untested against a real nft in CI (the suite uses a fake runner). Validate the
generated script on the host with `nft -c -f -` before enabling live mode.

## 0.3.0 — 2026-12-04

### Added

- **Runtime API usage tracking** (#13). Every verdict event now carries a
  `usage` object (`calls`, `prompt_tokens`, `completion_tokens`,
  `unknown_usage_calls`, `est_cost_usd`; hybrid batches sum both legs). Running
  totals per UTC day and month are kept in `gateway.usage_file`
  (default `/var/lib/birgitte/usage.json`, atomic writes) and survive restarts.
  A response without `usage` still counts the call (tokens unknown, cost 0).
  Only api calls carry an estimated cost.
- `{"type":"usage"}` summary line on start and at each UTC day change.
- `gateway.spend_cap_usd_monthly` is now a soft cap read by the agent: passing
  it logs one warning alert per month. `gateway.spend_cap_action: fail-open`
  also stops api calls (alert per batch, traffic keeps flowing; hybrid keeps
  the local verdict) until the month rolls over. Default `warn`.
- `birgitte usage --config … [--json]` prints today / month-to-date totals.

Estimates only: the provider invoice stays authoritative and the key's limit
in the provider console remains the hard cap.

## 0.2.1 — 2026-12-04

### Fixed

- **Parser: Trellis nginx `main` log format.** `log_format main` on Trellis
  servers appends `"$http_x_forwarded_for"` after the user-agent, so the
  combined-format regex matched nothing (replay on a Trellis box: 31532
  lines, 0 parsed). The trailing quoted field is now accepted and exposed as
  `record["xff"]` (JSON logs: `x_forwarded_for` / `xff`). Plain combined
  lines still parse unchanged.

## 0.2.0 — 2026-12-04

Hardening release from the first repo review (`docs/REVIEW.md`). Enforcement is
still **dry-run by default**; the live-mode attack replay on a real box is the
remaining gate before flipping `enforcement.mode: live`.

### Changed — upgrade notes

- **Config is stricter.** `birgitte check` / `tail` now reject:
  `sanitizer.strip_cookies: false`, `sanitizer.drop_bodies: false`,
  `agent.fail_open: false`, a non-null `triage.onnx_model_path`, and any
  `gateway.local_url` / `api_url` that is not an http(s) loopback URL without
  credentials. `sanitizer.hash_ips: false` and `drop_query_strings: false`
  are only allowed with `gateway.mode: local`.
  If you deploy with the `imagewize.birgitte` role, make sure it does not set
  those values to false.
- **A `block` verdict now blocks only the sources it names** (`offenders`),
  and only at confidence >= `enforcement.min_confidence` (0.7). If the model
  names none, only IPs whose own triage score is >= `fallback_min_ip_score`
  (1.5) are blocked. Previously every IP in the batch was blocked.
- `tail` starts at the end of existing log files instead of replaying history.
- `agent.log_level` now works (stdlib logging on stderr).

### Added

- `enforcement.protect_private_ranges` (default true): loopback, RFC1918,
  CGNAT, link-local, ULA and multicast addresses are never auto-blocked.
- `enforcement.min_confidence`, `enforcement.fallback_min_ip_score`.
- Audit entries record attribution, the IP's own score/reasons, and skipped
  blocks (`low_confidence`, `no_attributable_offender`, `protected_range`).
- `tests/test_config_keys.py`: fails if a documented config key is never read.
- `docs/REVIEW.md`: review findings and remaining todos.

### Fixed

- Restart replayed the whole access log into one triage window (false
  positives, old attacks re-blocked).
- In-place log truncation (copytruncate) stalled the tailer silently.
- Triage per-IP/per-path state grew without bound.
- A failed `unblock` (e.g. EPERM) was reported as success.
- `http.client` errors (`IncompleteRead`, `BadStatusLine`) and undecodable
  responses crashed `tail`; batch handling can no longer raise.
- systemd unit lacked `CAP_NET_ADMIN`, so live nft blocks could never work.
  It now grants exactly that capability (ambient + bounding set).

### Security

- Gateway URLs must be loopback; redirects are refused and `http(s)_proxy`
  environment variables are ignored, so sanitized data cannot leave the box
  through a typo, a redirect or an outside proxy.

## 0.1.0

Initial release: tailer, parser, ring buffer, heuristic triage, sanitizer,
verdict client (local/api/hybrid), nftables enforcement in dry-run.
