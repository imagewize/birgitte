# Birgitte — development & dev-VM findings

How to run Birgitte locally and on the Trellis dev VM, plus the findings from
the first real provision (2026-12-04). Machine-specific paths are marked as
such — other setups have their own dev VMs.

## Local development

```
python3 -m venv .venv && .venv/bin/pip install -e '.[dev]'
.venv/bin/pytest -q                                        # 60 tests
.venv/bin/ruff check src tests && .venv/bin/ruff format --check src tests
.venv/bin/birgitte check --config config.example.yaml
.venv/bin/birgitte judge --config config.example.yaml --fixture tests/fixtures/verdict.sample.jsonl --mock
```

## Dev VM (this machine: Lima VM of ~/code/imagewize.com)

- VM: `limactl list imagewize.com` → SSH at `127.0.0.1:<port>`; shell via
  `cd ~/code/imagewize.com && trellis vm shell imagewize.com`.
- **The port changes on VM restart.** Trellis generates the inventory at
  `trellis/.trellis/lima/inventory` when you run `trellis vm start` — do NOT
  hand-edit `hosts/development` for Lima VMs (the old `192.168.56.5`
  VirtualBox entry is retired).
- **trellis CLI arg order:** options come BEFORE the environment —
  `trellis provision --tags birgitte development` works;
  `trellis provision development --tags birgitte` fails with
  "too many arguments".
- **RAM:** the local verdict model `ministral-3:3b` (~3 GB) OOM-kills the
  llama-server on a 4 GiB VM with the OS + nginx + PHP resident. The dev VM
  is set to 8 GiB (`~/.lima/imagewize.com/lima.yaml` `memory:` +
  `trellis.cli.yml` `vm.memory`). Production rule of thumb: only enable
  `gateway.mode: local` on boxes with 4 GB+ *free* (see AGENTS.md principle 1).
- Provision: from `~/code/imagewize.com/trellis` on branch `birgitte-wiring`:
  `trellis provision --tags birgitte development`
  (installs the galaxy.yml roles into `vendor/roles` itself).
- Verify: `systemctl status birgitte`; `journalctl -u birgitte --no-pager`;
  seed an attack line, wait one triage window (60 s), then check the journal
  for `{"type":"verdict"}` + `{"type":"enforcement"}` and
  `/var/lib/birgitte/audit.log` (readable as root only).

## Findings from the first real provision (all fixed in the role)

1. **Minimal VMs lack pip3** — `ansible.builtin.pip` failed with "Unable to
   find any of pip3". Fix: role installs `python3-pip` first.
2. **HMAC key generation used a controller-side lookup** — `lookup()` runs on
   the Ansible controller, so writing the seed to `/etc/birgitte/...` failed
   on the server. Fix: generate on the server (`head -c 48 /dev/urandom |
   base64`), `creates:` keeps it stable across re-runs, 0600 birgitte:birgitte.
3. **Per-site logs are not covered by `adm`** — Trellis site logs are
   `/srv/www/<site>/logs/access.log` at `0640 web_user:www-data`, so the agent
   crashed with PermissionError. Fix: birgitte user and the systemd unit get
   the web group too (`SupplementaryGroups=adm {{ web_group | default('www-data') }}`).
4. **4 GiB VM OOM-kills the 3B model** (see RAM above) — the agent correctly
   fail-opened with an alert while ollama was down; after the VM bump the
   same seeded line produced `verdict: block, severity: critical` from the
   local model and a dry-run enforcement action in the audit log.

## Verified end to end on the dev VM (2026-12-04)

Seeded line `198.51.100.23 ... "GET /admin/config.php HTTP/1.0" 404 ... "sqlmap/1.7.5"`
→ parsed → triage batch (score 1.5) → local verdict
`{"verdict":"block","severity":"critical","confidence":1.0,"reason":"SQL
injection scanner (sqlmap) probing admin/config.php"}` → dry-run enforcement:
`{"action":"block","ip":"198.51.100.23","mode":"dry-run","would_run":["nft",
"add","element","inet","birgitte","blocked4","{ 198.51.100.23 timeout 3600s }"]}`
in both the journal and `/var/lib/birgitte/audit.log`.

## Still open

- Live-mode flip (`enforcement.mode: live`) only after a live attack replay
  on a production box; dry-run is the shipping default.
- Galaxy import of `imagewize/birgitte-ansible-role` (user-side click on
  galaxy.ansible.com); then switch the Trellis `galaxy.yml` entry from the
  git src to `src: imagewize.birgitte`.
- Phase 5 alerting, Phase 6 sustained RAM-flat load test.
