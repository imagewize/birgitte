# AGENTS.md — Birgitte

House rules for any AI agent working in this repo. `docs/ARCHITECTURE.md` is the vision;
this file is how we build it. When in doubt, its design principles win.

## What this project is

**birgitte** is an AI sentry that tails nginx `access.log` (locally or from a
reverse proxy), triages requests with a cheap local scorer, escalates only
anomalies to an LLM through a capped gateway, and enforces verdicts
deterministically (nftables/ipset, CrowdSec, or njs 403). Named after
Birgitte Silverbow, Warder of the Wheel of Time.

Pipeline: `access.log → tailer (ring buffer) → local triage → LLM verdict
(via localhost gateway) → deterministic enforcement + alerts`.

## Current state — Phases 0–4 done, Phase 5 email alerting landed (2026-12-05, enforcement in dry-run)

The pipeline is live end to end; nothing blocks yet (`enforcement.mode:
dry-run` — flip to `live` only after the on-server attack replay passes).

`tail → parse → ring buffer → heuristic triage → suspicious batch → sanitizer → verdict → nftables enforcement (dry-run) + audit log → JSON on stdout → email alerts/digest via the local MTA (`alerts.email.*`)`

Phase 5 email (0.5.3): verdict/enforcement/alert events that clear
`alerts.email.min_severity` (default `high`) and the `alerts.rate_limit_per_minute`
sliding window are piped as plain-text mail to `alerts.email.sendmail_path -t -oi`
(`/usr/sbin/sendmail` — postfix, Trellis msmtp-mta, or mailpit on dev; `to` defaults
to the operator address, on Trellis `mail_admin`). `alerts.digest: daily|weekly`
emails a traffic + incidents digest. Send failures only log a warning (fail-open).

Phase 5 webhook (0.6.0): `alerts.webhook.enabled` posts the same gated events to
Slack/Telegram/generic JSON via `alerts.webhook_url` (a secret — never log it or
put it in an error; https only, no redirects). Same rate limit, counted per channel.

CLI subcommands (all runnable today):

- `birgitte check --config config.example.yaml` — validate config
- `birgitte replay --log <file>` — one-shot parse, rate + ring-buffer stats
- `birgitte score --fixture tests/fixtures/triage.labelled.jsonl` — triage PR report (currently 1.000/1.000/1.000)
- `birgitte judge --config … --fixture tests/fixtures/verdict.sample.jsonl --mock` — verdict + token/cost report, no server needed
- `birgitte enforce --config … --action block|unblock|list --ip <ip>` — manual, audit-logged, TTL'd (dry-run by default)
- `birgitte usage --config …` — today / month-to-date calls, tokens, est. cost (state in `gateway.usage_file`)
- `birgitte tail --config …` — follow logs; emits record JSON, `{"type":"verdict"}`, `{"type":"enforcement"}`, `{"type":"alert"}` lines

Measured: ~96k lines/s replay (200k lines; ring kept 10k, dropped 190k); triage
precision/recall 1.000 on the 27-record labelled fixture; verdict prompt ≈342
tokens for 3 records ≈ $1.60 per 100k requests at $0.14/M (api mode); fail-open
verified live (gateway down → alert, traffic flows).

Dev setup:

```
python3 -m venv .venv && .venv/bin/pip install -e '.[dev]'
.venv/bin/pytest -q && .venv/bin/ruff check src tests && .venv/bin/ruff format --check src tests
```

## Running & operating

Local checks:

```
.venv/bin/pytest -q
.venv/bin/ruff check src tests && .venv/bin/ruff format --check src tests
.venv/bin/birgitte check --config config.example.yaml
```

Dev VM (machine-specific — this box only; other setups use their own Trellis
dev VM): the Lima VM of the imagewize.com site project. From
`~/code/imagewize.com`: `trellis vm shell imagewize.com` for a VM shell.
The VM runs on the stock 4 GiB; Birgitte is opt-in there (light profile
without the model, or 8 GiB for the full local-model profile — see
`docs/DEV.md`). Provision from `~/code/imagewize.com/trellis` on `main`:

```
trellis provision --tags birgitte development   # options BEFORE the env arg
```

Gotchas learned the hard way: this trellis CLI rejects `provision development
--tags …` ("too many arguments") — options must come first. It installs the
`galaxy.yml` roles into `vendor/roles` itself (git src until the Galaxy
import lands, then switch `src:` to `imagewize.birgitte`). With Lima the
inventory is auto-generated at `.trellis/lima/inventory` — do NOT hand-edit
`hosts/development` for the Lima VM.

Verify on the VM:

```
systemctl status birgitte
journalctl -u birgitte --no-pager | tail -20
# seed an attack line, then watch the journal for {"type":"verdict"} +
# {"type":"enforcement"} (dry-run) and the audit log for the action:
echo '198.51.100.23 - - [04/Dec/2026:10:15:32 +0000] "GET /admin/config.php HTTP/1.0" 404 153 "-" "sqlmap/1.7.5"' >> /srv/www/<site>/logs/access.log
cat /var/lib/birgitte/audit.log
sudo -u birgitte birgitte enforce --config /etc/birgitte/config.yaml --action list
```

On a real server: config at `/etc/birgitte/config.yaml`, `systemctl restart
birgitte` after changes, audit log at `/var/lib/birgitte/audit.log`.

## Non-negotiable design principles

1. **RAM budget first.** Agent process targets < 300 MB. Local models (the
   ONNX triage scorer or a local verdict LLM) cap at 3B Q4 (~2.5 GB) and only
   run on 4 GB+ boxes. Local verdict inference is the default; the capped API
   gateway is the fallback, not the other way around.
2. **Key hygiene.** In `api`/`hybrid` mode the LLM API key lives in a
   `chmod 600` file or env var, read only by a tiny localhost proxy
   (LiteLLM-style). The agent calls `http://localhost:<port>` and never holds
   or logs the key. Keys come from a gateway with per-key spend caps. In
   `local` mode (default) there is no key at all — an Apache-2.0 Mistral model
   served by Ollama/llama.cpp on the same box answers on localhost.
3. **Privacy by default.** Hash/pseudonymize IPs (keyed HMAC, local-only
   key), strip cookies, truncate or drop query strings and bodies before
   anything leaves the box.
4. **Deterministic enforcement.** Blocking is a firewall rule or a 403 —
   reversible, auditable, instant. The LLM recommends; it never sits in the
   request path.
5. **Fail-safe.** On agent crash or LLM timeout: fail-open (keep traffic
   flowing) + alert, unless explicitly configured otherwise.

## Runtime and layout

- **Runtime: Python 3.11+** (`pyproject.toml`). Picked for the ONNX runtime
  ecosystem, LiteLLM, and systemd packaging. Do not introduce Node.
- Layout (create as you go, per the roadmap):

```
birgitte/
├── AGENTS.md            ← this file
├── README.md
├── docs/
│   ├── ARCHITECTURE.md  ← pipeline and design principles
│   ├── ROADMAP.md       ← phased plan
│   ├── MODELS.md        ← local vs API verdict-model modes
│   ├── WHY-BIRGITTE.md  ← what Birgitte adds over fail2ban
│   └── DEV.md           ← dev setup, dev-VM guide, first-provision findings
├── pyproject.toml
├── config.example.yaml
├── src/birgitte/        ← cli, config, logparse, ringbuffer, tailer, features, triage, sanitizer, verdict
├── systemd/             ← birgitte.service + install.sh (unprivileged user, read-only logs, key 0600)
├── tests/               ← fixtures (sample log, labelled triage set, verdict sample) + unit tests
└── LICENSE.md           ← MIT
```

## Working rules

- **Phases are the unit of work.** Follow `docs/ROADMAP.md`. Each phase ends
  runnable and verifiable — no phase is "done" without its verification step
  executed and its output read (parse-rate report, precision/recall report,
  block replay, cost measurement, RAM-flat load test).
- **Dry-run before enforcement.** Phase 4 starts in dry-run; nothing blocks
  until the attack-replay verification passes.
- **Every enforcement action is audit-logged** (what/when/why, reversible)
  and covered by an allowlist for operator IPs.
- **Tests:** 60 unit/integration tests cover parser, sanitizer, features, verdict
  schema + mode routing, tailer rotation, triage scoring/batching, and enforcement
  (dry-run, nft command construction, allowlist, audit log, fail-open, plus the
  fake-log → triage → mocked LLM → enforcement dry-run integration leg). Still
  owed (Phase 6): live-mode nft block on a real box, and a sustained RAM-flat
  load test. Failure-mode coverage so far: log rotation mid-stream, gateway
  down (fail-open), nft crash/timeout (fail-open), malformed lines.
- **Deployment:** on Trellis-managed client servers install via the standalone
  Galaxy role `imagewize.birgitte` (repo `~/code/birgitte-ansible-role`,
  consumed through the Trellis `galaxy.yml` — never vendored into the Trellis
  repo). `systemd/install.sh` remains the non-Ansible fallback.
- **Dev/test environment:** on this machine the test target is the Lima VM of
  the imagewize.com site project (see "Running & operating" above for the
  exact commands). Other setups have their own dev VMs — those paths are
  machine-specific.
- **No secrets in code, logs, or memory dumps.** Sanitizer runs before any
  outbound call; verify with tests.
- **Style:** standard Python (ruff for lint/format), type hints throughout,
  structured logging (stdlib `logging`, JSON lines to stdout). Docstrings on
  public functions; comments describe behavior, not deliberation.
- **Commits:** small, one phase-step each, message in imperative mood.
- **Versioning:** the version lives only in `pyproject.toml`; `birgitte.__version__`
  is read from package metadata (`importlib.metadata`). Never hardcode it elsewhere,
  and bump `pyproject.toml` plus a `CHANGELOG.md` entry in every release PR. After
  changing `pyproject.toml` in a dev checkout, run `pip install -e .` again so the
  metadata (and `test_version_matches_pyproject`) catch up. Confirm a deployed
  version with `pip3 show birgitte`, which also reads the metadata.
- **Releases:** the GitHub release title is always the tag itself (`v0.2.0`,
  not "v0.2.0: summary"); put the summary in the release notes.
- **Never edit `docs/ARCHITECTURE.md`'s design principles or this file's
  "Non-negotiable" section** without an explicit human decision recorded in
  the commit message.

## Resolved decisions

- **Runtime:** Python 3.11+ (`pyproject.toml`); Node ruled out (ONNX runtime,
  LiteLLM, systemd packaging).
- **Verdict model:** local on-box Mistral (Ollama/llama.cpp, Apache-2.0,
  `ministral-3:3b` default) **and** capped API — both behind the same
  localhost gateway interface, selected by `gateway.mode: local | api |
  hybrid`. Default mode: `local`. See `docs/MODELS.md`.
- **Enforcement target:** nftables, decided 2026-12-04 before Phase 4. The agent
  manages its own `inet birgitte` table (input hook, priority -10, timeout sets
  for TTL'd blocks) so it never clashes with Trellis ferm / fail2ban, which
  live in `ip filter` via iptables-nft on Ubuntu 24.04. CrowdSec/njs remain
  optional later targets.

## Open decisions (resolve in order, record the choice in the roadmap)

1. Heuristics-only triage, or bundle a small ONNX model for offline mode?
2. Multi-site: one agent per vhost, or one agent tailing many logs with
   per-site baselines?
3. Publish to PyPI as `birgitte` or keep GitHub-only?

## Verification checklist before claiming done

- Relevant tests pass (`pytest`), run fresh, output read.
- `ruff check src tests` and `ruff format --check src tests` are clean.
- `birgitte check --config config.example.yaml` exits 0.
- The phase's roadmap verification step was executed, not assumed.
- No API keys, IPs, cookies, or query strings in any committed fixture,
  log sample, or test output.
