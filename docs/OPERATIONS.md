# Birgitte — operating and verifying a server

How to check that a deployed agent is healthy and how to prove the whole
pipeline works (request → log line → triage → verdict model → enforcement).
Written from the first production verification on a Trellis server
(2026-12-04, birgitte 0.2.1, Mistral API mode through the loopback nginx proxy,
enforcement in `dry-run`).

Commands that read the journal, `/etc/birgitte` or `/var/lib/birgitte` need a
user in `adm`/`systemd-journal` or sudo. The Trellis `web` user can run
`systemctl status` but sees `-- No entries --` from `journalctl`, which looks
like a quiet agent and is not.

## 1. Is it running?

```bash
systemctl status birgitte --no-pager
sudo -u birgitte birgitte check --config /etc/birgitte/config.yaml
birgitte --version
```

Healthy: `active (running)`, a start time that is not resetting, ~13 MB
resident when idle, and a start line such as
`birgitte 0.2.1: tailing 4 log(s), ring=10000, triage window=60s`.
The `Active:` timestamp is also how you tell whether an upgrade took effect:
a new package version does not apply until the service restarts.

## 2. Does it parse your logs?

```bash
birgitte replay --log /srv/www/<site>/logs/access.log
```

Expect `N lines, N parsed, 0 unparseable`. The ring buffer reporting
`dropped=…` on a long log is normal (it keeps the newest `maxlen` lines).
Any unparseable lines mean the nginx log format is not recognised.

## 3. Does the verdict model answer?

Proxy only (about 20 tokens), from the server:

```bash
curl -s -m 30 -w '\nHTTP %{http_code}\n' -X POST http://127.0.0.1:4000/chat/completions \
  -H 'Content-Type: application/json' \
  -d '{"model":"<api model>","messages":[{"role":"user","content":"ping"}],"max_tokens":5}'
```

`200` with a completion: key and model id work. `401`: key wrong or empty.
`404`/model error: the model id is not valid for the upstream.

Agent plus proxy, against the sample fixture (omit `--mock` to call the real
model; copy `tests/fixtures/verdict.sample.jsonl` to the server first):

```bash
sudo -u birgitte birgitte judge --config /etc/birgitte/config.yaml \
  --fixture /tmp/verdict.sample.jsonl
```

## 4. End-to-end test with real requests

Safe while `enforcement.mode` is `dry-run`: nothing is blocked, the would-be
firewall command is only logged.

On the server, follow the journal, keeping just the interesting events (every
request is also emitted as a JSON line, so the raw journal is noisy):

```bash
sudo journalctl -u birgitte -f | grep -E '"type":"(verdict|enforcement)"'
```

From another machine, send scanner-looking requests:

```bash
for p in "/admin/config.php?id=1'%20OR%20'1'='1" \
         "/wp-login.php?x=1%20UNION%20SELECT%201,2,3" \
         "/phpmyadmin/index.php" "/.env" \
         "/admin/config.php?id=2'%20AND%20SLEEP(5)--"; do
  curl -s -o /dev/null -A 'sqlmap/1.7.5' "https://<site>$p"
done
```

Use the site's real hostname. Five requests were enough to cross the triage
threshold; one may not be. The batch is judged when the 60 s triage window
closes, so expect the result about a minute after the last request.

**Which address is yours?** On a dual-stack client, curl may connect over IPv6
while an "what is my IP" service reports IPv4. Read the offending address from
the `"ip"` field of the logged requests instead of assuming it. Use `curl -4`
or `curl -6` to force one.

### What a pass looks like

A `verdict` event:

```json
{"type":"verdict","batch_count":5,"batch_max_score":2.3,"verdict":"block",
 "severity":"critical","offenders":["h:0305dcdd…"],"confidence":1.0,
 "reason":"active SQL injection tool detected","suggested_rule":"…"}
```

Offenders are keyed-hash pseudonyms (`h:…`), because the model never sees real
IPs. `suggested_rule` is model text and is never executed; enforcement is the
deterministic step below.

An `enforcement` event for the real address, with the triage reasons:

```json
{"type":"enforcement","attribution":"llm","ip_score":2.3,
 "ip_reasons":["scanner_ua","path:admin-probe,php-probe","critical_path:env-file","error_mix=4/5"],
 "batch_ips":1,"batch_ips_spared":0,"action":"block","mode":"dry-run",…}
```

The same entry lands in the audit log, with the command it would have run:

```bash
sudo tail -5 /var/lib/birgitte/audit.log
# … "mode": "dry-run", "target": "nftables", "ttl_seconds": 3600,
#   "would_run": ["nft","add","element","inet","birgitte","blocked6","{ <ip> timeout 3600s }"]
```

`birgitte enforce --action list` prints `dry-run: no firewall state` in
dry-run, which is expected; the audit log is the record until `live`.

### If nothing shows up

- No verdict for your address: it may be on the allowlist (the role defaults it
  to Trellis `ip_whitelist`, and loopback/RFC1918/link-local are never blocked),
  or the batch scored under the threshold. Send more requests, or test from a
  network that is not allowlisted.
- Request lines appear but no verdict: look for fail-open alerts and proxy
  errors with `journalctl -u birgitte -p warning`, then repeat step 3.
- Nothing at all: confirm the site's log is one of the files the start line
  counted, and that the `birgitte` user can read it (log `0640`, group
  `www-data`).

A live block drops only web traffic (tcp and udp, ports from
`enforcement.block_ports`, default 80 and 443) from the offender, so SSH and
other services stay reachable even if an operator IP is blocked by mistake.
Set `block_ports: []` to drop all traffic from a blocked address instead.
Before the first live run, check the generated rules parse on the host:
`sudo nft -c -f <script>` (the script is what `_ensure_ruleset` sends to
`nft -f -`; in dry-run it is not applied).

Flip `enforcement.mode` to `live` only after this passes and the dry-run audit
log has shown sensible decisions over normal traffic for a while.

## 5. Tuning: skip signals another layer already covers

Birgitte scores wp-login and xmlrpc hits as mild signals. On a box where
fail2ban's wp-login jail bans after six hits and nginx returns 444 on
`xmlrpc.php`, those hits are already handled, yet three wp-login requests still
cross the suspicion threshold (wp-login 0.25 + the generic `php-probe` 0.25 +
`repeat_path` 0.8 = 1.3 against 1.0) and cost a verdict call. To stop scoring
them:

```yaml
triage:
  ignore_mild_paths: [wp-login, xmlrpc]
```

- Valid names: `wp-login`, `xmlrpc`, `phpmyadmin`, `admin-probe`, `php-probe`,
  `injection`. An unknown name fails `birgitte check`.
- An ignored name also suppresses the generic `php-probe` for that request,
  because `/wp-login.php` is a `.php` URL and would otherwise leak its score
  back in. `injection` and `phpmyadmin` are not affected.
- Critical paths (`.env`, `.git`, `wp-config`, `.ssh`, traversal) can never be
  ignored; an IP that probes them is still flagged.
- Default is empty (nothing ignored). Only set it when the other layer really
  is running: an IP that only brute-forces wp-login will never reach the model.
- Verify: `birgitte check --config …`, then watch `journalctl -u birgitte`; the
  `reasons` on suspicious records should no longer list `path:wp-login`.
