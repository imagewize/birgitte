<p align="center">
  <svg class="w-64 h-64" width="64" height="64" xmlns="http://www.w3.org/2000/svg" viewBox="0 0 32 32" fill="currentColor"><defs></defs><polygon points="23 27.5898 20.41 24.9999 19 26.41 23 30.41 31 22.41 29.5899 21 23 27.5898"></polygon><path d="m16,23l-2.1387-1.0127c-1.7383-.8223-2.8613-2.5967-2.8613-4.5195v-6.4678h10v6.4678c0,1.9229-1.123,3.6973-2.8613,4.5195l-2.1387,1.0127Zm-3-10v4.4678c0,1.1533.6738,2.2178,1.7168,2.7109l1.2832.6074,1.2832-.6074c1.043-.4932,1.7168-1.5576,1.7168-2.7109v-4.4678h-6Z"></path><path d="m4.1208,17.6562c.5305-.3594.8792-.9673.8792-1.6562,0-1.1045-.8955-2-2-2s-2,.8955-2,2c0,.7886.4607,1.4644,1.124,1.79.6792,5.334,4.3472,9.8477,9.5686,11.5347l.6147-1.9033c-4.4355-1.4326-7.5642-5.2461-8.1865-9.7651Z"></path><path d="m29.876,14.21c-.6792-5.334-4.3472-9.8477-9.5686-11.5347l-.6147,1.9033c4.4355,1.4326,7.5642,5.2461,8.1865,9.7651-.5305.3594-.8792.9673-.8792,1.6562,0,1.1045.8955,2,2,2s2-.8955,2-2c0-.7886-.4604-1.4644-1.124-1.79Z"></path><path d="m16,1c-.7888,0-1.4644.4604-1.7898,1.124-5.334.6792-9.8479,4.3472-11.5349,9.5684l1.9033.6152c1.4329-4.4355,5.2461-7.5645,9.7651-8.1865.3596.5303.967.8789,1.6562.8789,1.1045,0,2-.8955,2-2s-.8955-2-2-2Z"></path><rect id="_Transparent_Rectangle_" data-name="&amp;lt;Transparent Rectangle&amp;gt;" class="cls-1" width="32" height="32" fill="none"></rect></svg>
</p>

# Birgitte

[![Release](https://img.shields.io/github/v/release/imagewize/birgitte)](https://github.com/imagewize/birgitte/releases/latest)
[![Role](https://img.shields.io/github/v/release/imagewize/birgitte-ansible-role?label=ansible%20role)](https://github.com/imagewize/birgitte-ansible-role/releases/latest)
![Python](https://img.shields.io/badge/python-%E2%89%A53.11-blue)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE.md)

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
flips to `live`. The Ansible role is
[`imagewize/birgitte-ansible-role`](https://github.com/imagewize/birgitte-ansible-role),
installed from its git tag. Next: live enforcement, then Phase 5 (alerting) and
Phase 6 (hardening and load tests). See [docs/ROADMAP.md](docs/ROADMAP.md) and
[docs/OPERATIONS.md](docs/OPERATIONS.md).

## License

MIT

## Credits

- Icon: **carbon-ai-governance-tracked** from the [Carbon Icons](https://github.com/carbon-design-system/carbon) set (IBM), via [Blade Icons](https://blade-ui-kit.com/blade-icons/carbon-ai-governance-tracked) — licensed under the [Apache License 2.0](https://www.apache.org/licenses/LICENSE-2.0). Used unmodified as the logo above.
