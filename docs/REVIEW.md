# Repo review — 2026-12-04

Review of `main` at `02741a1` (Phases 0–4, enforcement in dry-run). Baseline was
green: 60 tests, ruff clean, `birgitte check` exit 0. Findings below were
confirmed with a probe script, not inferred from reading alone.

Strengths: small readable code; fail-open paths and audit log are consistent;
dry-run default; nft args are passed as a list after `ipaddress` validation, so
there is no injection path.

Status key: **fixed** = landed on branch `fix/review-batch-1` with tests;
**todo** = open.

## Blockers for live mode

| # | Finding | Status |
|---|---|---|
| 1 | Tailer read from byte 0 on startup, so a restart replayed the whole log and triage (wall-clock windows) saw history as one burst → false `ip_rate`/`repeat_path`/`error_mix`, old attacks re-blocked. | **fixed** — `start_at_end` (default on); later-appearing and rotated files read from 0. Triage still uses wall-clock `now`; fine for a live stream. |
| 2 | Batch-level `block` blocked **every** IP in the batch; the LLM only sees HMAC hashes and could not name the attacker, and there was no confidence floor. | **fixed** — verdict returns `offenders` (IP hashes); only those are blocked. No offenders named → only IPs with own triage score ≥ `fallback_min_ip_score` (1.5). `min_confidence` (0.7) gates all blocks. Hallucinated hashes match nothing. Skips and spared-IP counts are audit-logged. |
| 3 | No default protection against self-lockout; loopback/private IPs were blockable. Behind a proxy/CDN `remote_addr` is the proxy → one verdict = outage. | **fixed** — protected ranges skipped (`protect_private_ranges`, default true). Host's own public IP and a public-IP proxy still need `allowlist_ips`. |
| 4 | `systemd/birgitte.service` runs unprivileged with `NoNewPrivileges=true` and no `CAP_NET_ADMIN`, so live `nft` calls fail (fail-open, but nothing is ever blocked). | **todo** | **fixed** — unit grants `AmbientCapabilities`/`CapabilityBoundingSet=CAP_NET_ADMIN` (the Ansible role already did). Verified on the dev VM: `nft list tables` as `birgitte` under `NoNewPrivileges` fails EPERM without the capability and works with it. Live block replay still owed (Phase 6). |

## Bugs

| # | Finding | Status |
|---|---|---|
| 5 | `unblock` reported `ok: True` for any nft error (EPERM included). | **fixed** — only "no such file/does not exist" is tolerated. |
| 6 | `_ip_windows` / `_ip_path` never deleted keys: 20k unique IPs/paths left 20,001 keys each. Violates the RAM budget; would fail the RAM-flat load test. | **fixed** — expired keys swept once per window. |
| 7 | Truncation check compared the file with itself (same inode ⇒ same size), so copytruncate rotation stalled the tailer silently. | **fixed** — compares size to `fh.tell()`; reads via `readline`. |
| 8 | `http.client.IncompleteRead`/`BadStatusLine` (not `OSError`) and `UnicodeDecodeError` escape `GatewayError` and crash `tail`; systemd restarts it. | **todo** | **fixed** — `VerdictClient` wraps `HTTPException`/`ValueError`; `handle_batch` is a never-raising fail-open boundary for judge and enforcement. |

## Design gaps vs. stated principles

- ~~**Dead config keys.**~~ **fixed** — `sanitizer.hash_ips` and `drop_query_strings`
  are wired up (local mode only); `strip_cookies`, `drop_bodies`, `agent.fail_open=false`
  and `triage.onnx_model_path` are rejected by `load_config` with an explanation;
  `agent.log_level` configures stdlib logging on stderr. `tests/test_config_keys.py`
  fails if a documented key is not read by the code.
- ~~**Localhost-only not enforced.**~~ **fixed** — `validate_gateway_url` (config and
  `VerdictClient`) requires an http(s) loopback host with no credentials; runtime
  refuses redirects and ignores `http(s)_proxy` env vars (which would have routed
  even 127.0.0.1 requests through an outside proxy).
- **`tail` echoes every record (incl. `raw`) to stdout** → journald stores full
  IPs and query strings, duplicating the access log. Emit only verdict /
  enforcement / alert lines by default.
- **Synchronous LLM call in the read loop** with a 10 s timeout; a 3B CPU model
  will often exceed it and fail open. Longer timeout, worker thread or circuit
  breaker.
- **Prompt injection (evasion).** UA/path go into the prompt verbatim; a crafted
  UA can push toward `allow`. Let strong triage reasons (`scanner_ua`,
  `critical_path`) floor the verdict at `challenge`.
- **Docs drift.** `config.example.yaml` documents `alerts.*` as working;
  Phase 5 is not implemented. AGENTS.md "Still owed" should list the open items.
- **Small:** `ENFORCEMENT_TARGETS` duplicated in `config.py` and
  `enforcement.py`; IPv6 scope IDs (`fe80::1%eth0`) pass `ipaddress` but nft
  will likely reject them; mock `suggested_rule` mentions ipset, enforcement
  uses nftables.

## Todos (suggested order)

1. [x] **#2 Verdict attribution** (done: option c, both). (a) prompt returns the offending
   IP hashes and the agent maps hash → IP; (b) block only IPs whose own triage
   score/reasons clear a bar; (c) both. Add `enforcement.min_confidence`.
   Test: batch with one attacker + one false-positive IP blocks only the attacker.
2. [x] **#4 systemd capabilities.** `AmbientCapabilities=CAP_NET_ADMIN` +
   `CapabilityBoundingSet=CAP_NET_ADMIN`, keep `NoNewPrivileges`; update
   `install.sh` and the Ansible role. Verify on the dev VM with a live block.
3. [x] **#8 Gateway exception handling.** Catch `http.client.HTTPException` and
   `ValueError` in `VerdictClient.complete`; test with a transport raising
   `IncompleteRead`. Also guard `emit_batch` so no single batch can kill the loop.
4. [x] Validate gateway URLs are loopback in `load_config`; disable redirects.
5. [ ] Stop echoing raw records from `tail` by default (flag to re-enable).
6. [x] Wire up or remove dead config keys; add a config test that every
   documented key is consumed.
7. [ ] Verdict floor from strong triage reasons (prompt-injection mitigation).
8. [ ] Move the LLM call off the read loop or add a circuit breaker.
9. [x] Mark `alerts.*` "not yet implemented" in `config.example.yaml` until
   Phase 5 lands.
10. [ ] Add the open items above to AGENTS.md "Still owed (Phase 6)" and keep
    the live-mode attack replay gated on #2–#4.
11. [ ] Phase 6 carry-overs: live nft block on a real box; sustained RAM-flat
    load test (now meaningful after #6).
