# Birgitte

> "I am sworn to guard. Let the shadow come — the arrow is already nocked."

**Birgitte** is an AI sentry that stands guard alongside Nginx — on the server itself or on a reverse proxy — watching the flow of HTTP traffic, learning what "normal" looks like for your site, and acting when something walks off-pattern.

Named after **Birgitte Silverbow** of Robert Jordan's *Wheel of Time*: a Warder, the greatest archer in the world, sworn to protect her charge. The concept nods to **Ghostwheel** from Roger Zelazny's *Amber*: a watcher that knows the Pattern of its place and notices when something does not belong.

## What it does

```
nginx access.log ──▶ tailer (ring buffer) ──▶ local triage (cheap classifier)
                                                    │ only anomalies
                                                    ▼
                                        LLM verdict via localhost gateway (local Mistral or capped API)
                                                    │
                              ┌─────────────────────┴──────────────────┐
                              ▼                                        ▼
                    deterministic enforcement                  alerts (Telegram/Slack)
              (nftables / ipset / CrowdSec / njs 403)              ("sending a trump")
```

1. **Watch** — follow `access.log` (or stream from a proxy) into a bounded ring buffer. Low RAM, never grows unbounded.
2. **Triage locally** — per-request and per-window features (path entropy, User-Agent signatures, request rate per IP, status-code mix) scored by a small local classifier or heuristics. ~100–500 MB RAM; no LLM in the hot path.
3. **Escalate** — only suspicious batches go to a verdict LLM through a localhost gateway: a local Apache-2.0 Mistral model on the same box by default (`ministral-3:3b` via Ollama/llama.cpp), or an external API (a router, or the Mistral API directly, which keeps a small server light) behind a local proxy that holds the key so the agent process never sees it (`hybrid` = local first, API for hard cases). Logs are sanitized in every mode before anything is sent: IPs hashed, cookies/queries/bodies stripped.
4. **Act** — the LLM returns a structured verdict (allow / challenge / block + reason). Enforcement itself is always deterministic: nftables/ipset, a CrowdSec bouncer, or an njs 403. The LLM reasons; it never sits in the request path.
5. **Report** — alerts and verdict summaries out via webhook (Telegram, Slack, email).

## Design principles

- **RAM budget first.** The agent process targets < 300 MB. If a local model is used (triage scorer or verdict LLM), a 3B Q4 (~2.5 GB) is the ceiling, and only on boxes with 4 GB+ to spare. Default is local inference on the box; API-based inference ("their RAM, our key") is the fallback.
- **Key hygiene.** In API mode the key lives in a `chmod 600` file or env var read only by a tiny local proxy (e.g. LiteLLM on localhost); in local mode there is no key at all. Either way the agent calls `http://localhost:<port>` and never sees the key. Keys are issued through a gateway (Requesty/OpenRouter-style) with per-key spend caps and alerts.
- **Privacy by default.** Hash/pseudonymize IPs, drop cookies, truncate or drop query strings and bodies before anything leaves the box. Cut tokens 5–10x and keep PII inside.
- **Deterministic enforcement.** Blocking is a firewall rule or a 403 — reversible, auditable, instant. The LLM only recommends.
- **Fail-safe.** On agent crash or LLM timeout, the default is to keep traffic flowing and alert (fail-open), unless configured otherwise.

## Repo layout

```
birgitte/
├── README.md            ← you are here
├── AGENTS.md            ← house rules for agents working on this repo
├── docs/
│   ├── ROADMAP.md       ← phased plan from foundation to enforcement
│   ├── MODELS.md        ← local vs API verdict-model modes
│   ├── WHY-BIRGITTE.md  ← what Birgitte adds over fail2ban on the web tier
│   ├── DEV.md           ← dev setup, dev-VM guide, first-provision findings
│   └── OPERATIONS.md    ← health checks and the end-to-end verification test
├── pyproject.toml       ← Python 3.11+ packaging
├── config.example.yaml  ← copy to /etc/birgitte/config.yaml
├── src/birgitte/        ← agent code (cli, config, logparse, tailer, ringbuffer)
├── systemd/             ← unit + install script
├── tests/               ← smoke tests now; sample logs + fixtures in Phase 6
└── LICENSE.md           ← MIT
```

## Deployment

Out of the box, Birgitte targets **Roots Trellis** servers (Ubuntu 24.04,
per-site nginx logs under `{{ www_root }}/<site>/logs/`, ferm firewall,
`ip_whitelist`) via the standalone Ansible Galaxy role **`imagewize.birgitte`**
(repo `imagewize/birgitte-ansible-role`): one pinned `galaxy.yml` entry, one
guarded role line in `server.yml`, `birgitte_enabled: true` — the role derives
log paths and the allowlist from Trellis vars automatically. On non-Trellis
hosts use `systemd/install.sh` instead; the agent itself is generic, but log
paths, allowlist, and firewall coexistence then need manual configuration.

Checking a deployed agent and proving the pipeline end to end:
[docs/OPERATIONS.md](docs/OPERATIONS.md).

## Status

Phases 0–4 complete — the pipeline runs end to end and enforcement is live in
**dry-run** (nftables, dedicated `inet birgitte` table; flip to `live` after
the on-server attack replay). 136 tests pass. The Ansible role is published as
`imagewize/birgitte-ansible-role` v1.0.0 (Galaxy import pending). Next: Phase 5
(alerting), then live enforcement. See [docs/ROADMAP.md](docs/ROADMAP.md).

## License

MIT
