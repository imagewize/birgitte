# Birgitte — verdict model modes: local, api, hybrid

The agent never calls an external API directly. It always posts to a localhost
URL speaking the OpenAI chat-completions shape — `gateway.local_url` (Ollama /
llama.cpp) or `gateway.api_url` (the key-holding proxy). This is enforced, not
just documented: both URLs must be http(s) with a loopback host and no embedded
credentials (`birgitte check` and `VerdictClient` reject anything else), and
at runtime redirects are refused and proxy environment variables ignored.
Three backends fit behind that one interface — pick with `gateway.mode`:

| mode | backend | key | cost | privacy | extra RAM |
|------|---------|-----|------|---------|-----------|
| `local` (default) | Ollama or llama.cpp on this box, `ministral-3:3b` (Apache-2.0) | none | zero | nothing leaves the box | ~2.5 GB (Q4) |
| `api` | localhost LiteLLM-style proxy holding a capped gateway key | yes, proxy-only | capped | sanitized batches only | agent < 300 MB |
| `hybrid` | local first; API only for uncertain batches | yes, proxy-only | near zero | as local | ~2.5 GB + agent |

## RAM budget

- Agent process: < 300 MB.
- Local verdict model: **Ministral 3B at Q4_K_M (~2.1 GB weights + KV cache)**
  is the ceiling — only on boxes with 4 GB+ to spare. Ministrial 8B Q4
  (~4.9 GB) needs 8 GB+. Mistral Small has no open weights, so for `api`
  mode any DeepSeek-class model behind the capped router works.
- Residency: Ollama loads the model on demand and unloads it after its
  `keep_alive` (default 5 min), so it only costs RAM around verdict calls. On
  a busy public site expect it resident most of the time and budget for it.
  A 3B model OOM-kills on a 4 GiB box with the OS, nginx and PHP running
  (seen on the dev VM); use `api` there. Role var `birgitte_local_model:
  false` skips Ollama and the model pull for low-RAM dev (see `docs/DEV.md`).
- The optional ONNX triage scorer (`triage.onnx_model_path`) is separate from
  the verdict model: it scores every request cheaply, and only suspicious
  batches reach the verdict model at all.

## Rules

- In `local` mode no key exists anywhere; `api_key_file` must stay `null`.
- In `api`/`hybrid` mode the key lives in a `chmod 600` file read only by the
  localhost proxy; the agent process never reads, holds, or logs it. The key
  is issued through a router with a per-key monthly spend cap + alerts.
- The sanitizer (keyed-HMAC IP hashing, stripped cookies/queries/bodies) runs
  in every mode — local included — so prompts and logs carry no PII either way.
- Hybrid escalation rule: a batch goes to the API when the local verdict is
  `challenge` with confidence < 0.8, or when the local call fails.
- Fail-open on any verdict-model timeout, in every mode.
