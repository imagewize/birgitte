<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/logos/birgitte-dark.svg">
    <img src="assets/logos/birgitte-primary.svg" alt="Birgitte logo" width="96" height="96">
  </picture>
</p>
<div align="center">
<h1>Birgitte</h1>
</div>
<div align="center">

[![Release](https://img.shields.io/github/v/release/imagewize/birgitte)](https://github.com/imagewize/birgitte/releases/latest)
[![Role](https://img.shields.io/github/v/release/imagewize/birgitte-ansible-role?label=ansible%20role)](https://github.com/imagewize/birgitte-ansible-role/releases/latest)
![Python](https://img.shields.io/badge/python-%E2%89%A53.11-blue)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE.md)

</div>

> "I am sworn to guard. Let the shadow come — the arrow is already nocked."

**Birgitte** is an AI sentry that stands guard alongside Nginx — on the server itself or on a reverse proxy — watching the flow of HTTP traffic, learning what "normal" looks like for your site, and acting when something walks off-pattern.

Named after **Birgitte Silverbow** of Robert Jordan's *Wheel of Time*: a Warder, the greatest archer in the world, sworn to protect her charge. The concept nods to **Ghostwheel** from Roger Zelazny's *Amber*: a watcher that knows the Pattern of its place and notices when something does not belong.

## How it works

Birgitte follows nginx access logs into a bounded ring buffer, triages them
locally, and sends only suspicious batches to a verdict model through a
loopback gateway (a local Mistral model, or a capped API behind a key-holding
proxy). Enforcement is always deterministic (nftables/ipset, a CrowdSec bouncer
or an njs 403); the model recommends and never sits in the request path.

The full pipeline and the design principles (RAM budget, key hygiene, privacy
by default, deterministic enforcement, fail-safe) are in
[docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

## Repo layout

```
birgitte/
├── README.md            ← you are here
├── AGENTS.md            ← house rules for agents working on this repo
├── docs/
│   ├── ARCHITECTURE.md  ← pipeline and design principles
│   ├── ROADMAP.md       ← phased plan from foundation to enforcement
│   ├── MODELS.md        ← local vs API verdict-model modes
│   ├── WHY-BIRGITTE.md  ← what Birgitte adds over fail2ban on the web tier
│   ├── DEV.md           ← dev setup, dev-VM guide, first-provision findings
│   └── OPERATIONS.md    ← health checks and the end-to-end verification test
├── pyproject.toml       ← Python 3.11+ packaging
├── config.example.yaml  ← copy to /etc/birgitte/config.yaml
├── src/birgitte/        ← agent code (cli, config, logparse, tailer, ringbuffer)
├── systemd/             ← unit + install script
├── assets/logos/        ← logo mark (SVG, light + dark variant)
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

Phases 0–4 are complete and the pipeline has been verified end to end on a
production Trellis server (2026-12-04): real scanner requests produced a
`block` verdict from the Mistral API (through a loopback nginx proxy that holds
the key) and a dry-run enforcement entry in the audit log. Enforcement
(nftables, dedicated `inet birgitte` table) is in **dry-run** there and stays
so until a soak period on normal traffic shows no false positives; then it
flips to `live`. Releases since that verification: **0.4.0** scopes blocks to
web ports 80/443 only (`enforcement.block_ports`, so a block never cuts SSH),
**0.5.0** adds `triage.ignore_mild_paths`, and **0.5.2** deduplicates audit-log
`ip_reasons` and stops re-judging IPs that are already blocked — see
[CHANGELOG.md](CHANGELOG.md). The Ansible role is
[`imagewize/birgitte-ansible-role`](https://github.com/imagewize/birgitte-ansible-role),
installed from its git tag. Next: live enforcement, then Phase 5 (alerting) and
Phase 6 (hardening and load tests). See [docs/ROADMAP.md](docs/ROADMAP.md) and
[docs/OPERATIONS.md](docs/OPERATIONS.md).

## License

MIT

## Credits

- Icon: **carbon-ai-governance-tracked** from the [Carbon Icons](https://github.com/carbon-design-system/carbon) set (IBM), via [Blade Icons](https://blade-ui-kit.com/blade-icons/carbon-ai-governance-tracked) — licensed under the [Apache License 2.0](https://www.apache.org/licenses/LICENSE-2.0). Used as the logo above, unmodified except for recoloring, from `assets/logos/birgitte-primary.svg` (light mode) and `assets/logos/birgitte-dark.svg` (dark mode).
