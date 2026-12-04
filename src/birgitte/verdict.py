"""Verdict model client: prompt building, schema-validated parsing, mode routing.

The agent only ever POSTs to a localhost OpenAI-compatible endpoint
(`gateway.local_url` = Ollama/llama.cpp, `gateway.api_url` = LiteLLM-style
proxy). It never holds an API key — in api/hybrid mode the proxy adds it.
"""

import http.client
import json
import re
import urllib.error
import urllib.request

from birgitte.config import validate_gateway_url
from birgitte.sanitizer import Sanitizer, sanitize_batch
from birgitte.usage import UsageTracker, estimate_cost, parse_usage

VERDICTS = {"allow", "challenge", "block"}
SEVERITIES = {"low", "medium", "high", "critical"}

SYSTEM_PROMPT = """\
You are birgitte, a security sentry judging a batch of sanitized nginx access-log \
records. IPs are HMAC hashes; query strings, cookies, and bodies are already stripped.

Return exactly one JSON object and nothing else:
{"verdict": "allow"|"challenge"|"block",
 "severity": "low"|"medium"|"high"|"critical",
 "confidence": 0.0-1.0,
 "reason": "one short sentence",
 "offenders": ["ip hash of each source that is itself attacking"],
 "suggested_rule": "optional firewall rule, or null"}

"offenders" lists only the "ip" values (hashes, copied exactly from the batch) of \
sources whose own requests are attacks. Never list a source that merely appears in \
the same batch. Use [] for allow/challenge.

Block only for clear active attacks: known scanner UAs, path traversal, SQLi/XSS \
injection, sensitive-file probes (.env, .git, wp-config), brute-force bursts. \
Challenge when suspicious but ambiguous. Allow otherwise."""


class GatewayError(Exception):
    """The localhost gateway could not be reached or returned garbage."""


class SpendCapError(GatewayError):
    """Estimated monthly spend passed the cap and gateway.spend_cap_action is fail-open."""


class VerdictError(Exception):
    """The model output did not validate against the verdict schema."""


def build_verdict_prompt(records: list[dict]) -> list[dict]:
    return [
        {"role": "system", "content": SYSTEM_PROMPT},
        {"role": "user", "content": json.dumps({"batch": records}, ensure_ascii=False)},
    ]


def parse_verdict(text: str) -> dict:
    """Parse and validate a model verdict; raise VerdictError on any deviation."""
    if not text or not text.strip():
        raise VerdictError("empty verdict")
    s = text.strip()
    if s.startswith("```"):
        s = re.sub(r"^```(?:json)?\s*", "", s)
        s = re.sub(r"\s*```$", "", s)
    try:
        obj, _ = json.JSONDecoder().raw_decode(s)
    except json.JSONDecodeError as exc:
        raise VerdictError(f"no JSON object in verdict: {exc}") from exc
    if not isinstance(obj, dict):
        raise VerdictError("verdict is not a JSON object")
    verdict = obj.get("verdict")
    if verdict not in VERDICTS:
        raise VerdictError(f"bad verdict {verdict!r}, expected one of {sorted(VERDICTS)}")
    severity = obj.get("severity", "medium")
    if severity not in SEVERITIES:
        severity = "medium"
    try:
        confidence = float(obj.get("confidence", 1.0))
    except (TypeError, ValueError):
        confidence = 1.0
    offenders = obj.get("offenders")
    if isinstance(offenders, list):
        offenders = list(dict.fromkeys(o for o in offenders if isinstance(o, str)))[:50]
    else:
        offenders = []
    return {
        "verdict": verdict,
        "severity": severity,
        "offenders": offenders,
        "confidence": max(0.0, min(1.0, confidence)),
        "reason": str(obj.get("reason", ""))[:500],
        "suggested_rule": obj.get("suggested_rule") or None,
    }


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """A gateway must answer directly; following a redirect could leave the box."""

    def redirect_request(self, *args, **kwargs):
        return None


# ProxyHandler({}) ignores http_proxy/https_proxy env vars, which would otherwise
# route even a 127.0.0.1 request through an outside proxy.
_OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirect)


def _http_post_json(url: str, payload: dict, timeout: float, transport=None) -> dict:
    if transport is not None:
        return transport(url, payload, timeout)
    data = json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(url, data=data, headers={"Content-Type": "application/json"})
    with _OPENER.open(req, timeout=timeout) as resp:
        return json.loads(resp.read().decode("utf-8"))


class VerdictClient:
    """Minimal OpenAI-compatible chat client pointed at a localhost gateway."""

    def __init__(self, base_url: str, model: str, timeout_s: float = 10, transport=None):
        validate_gateway_url(base_url, "gateway url")  # defence in depth, beyond load_config
        self.url = base_url.rstrip("/") + "/chat/completions"
        self.model = model
        self.timeout_s = timeout_s
        self.transport = transport

    def complete(self, messages: list[dict]) -> str:
        return self.complete_with_usage(messages)[0]

    def complete_with_usage(self, messages: list[dict]) -> tuple[str, dict | None]:
        """Return (content, usage); usage is None when the response carries none."""
        payload = {
            "model": self.model,
            "messages": messages,
            "temperature": 0.0,
            "response_format": {"type": "json_object"},
        }
        try:
            resp = _http_post_json(self.url, payload, self.timeout_s, self.transport)
        # ValueError covers JSONDecodeError and UnicodeDecodeError; HTTPException
        # covers IncompleteRead/BadStatusLine, which are not OSErrors.
        except (urllib.error.URLError, http.client.HTTPException, OSError, ValueError) as exc:
            raise GatewayError(f"gateway {self.url}: {exc}") from exc
        try:
            content = resp["choices"][0]["message"]["content"]
        except (KeyError, IndexError, TypeError) as exc:
            raise GatewayError(f"gateway {self.url}: unexpected response shape: {exc}") from exc
        return content, parse_usage(resp)


def mock_transport(url, payload, timeout):
    """Deterministic test/demo double: inspects the batch (user message only)."""
    user = "".join(
        m.get("content", "") for m in payload.get("messages", []) if m.get("role") == "user"
    )
    if "sqlmap" in user or "/.env" in user or "passwd" in user:
        try:
            recs = json.loads(user).get("batch", [])
        except json.JSONDecodeError:
            recs = []
        offenders = sorted(
            {
                r["ip"]
                for r in recs
                if any(m in json.dumps(r) for m in ("sqlmap", "/.env", "passwd"))
            }
        )
        content = {
            "verdict": "block",
            "severity": "critical",
            "confidence": 0.97,
            "reason": "known scanner or sensitive-file probe",
            "offenders": offenders,
            "suggested_rule": "ipset add birgitte-block <ip-hash>",
        }
    elif "wp-login" in user:
        content = {
            "verdict": "challenge",
            "severity": "medium",
            "confidence": 0.5,
            "reason": "possible brute-force burst",
            "suggested_rule": None,
        }
    else:
        content = {
            "verdict": "allow",
            "severity": "low",
            "confidence": 0.9,
            "reason": "no attack pattern in batch",
            "suggested_rule": None,
        }
    text = json.dumps(content)
    prompt_tokens = len(user) // 4
    return {
        "choices": [{"message": {"content": text}}],
        "usage": {"prompt_tokens": prompt_tokens, "completion_tokens": len(text) // 4},
    }


class Judge:
    """Routes batches to the verdict model per gateway.mode: local | api | hybrid."""

    def __init__(
        self,
        gateway_cfg: dict,
        sanitizer: Sanitizer,
        transport=None,
        usage: UsageTracker | None = None,
    ):
        self.usage = usage
        self.last_usage: dict | None = None
        self.price = float(gateway_cfg.get("api_price_per_million_tokens", 0.0) or 0.0)
        self.mode = gateway_cfg.get("mode", "local")
        self.sanitizer = sanitizer
        self.max_prompt_records = gateway_cfg.get("max_prompt_records", 50)
        timeout = gateway_cfg.get("timeout_s", 10)
        self._local = (
            VerdictClient(
                gateway_cfg["local_url"], gateway_cfg.get("model", ""), timeout, transport
            )
            if gateway_cfg.get("local_url")
            else None
        )
        self._api = (
            VerdictClient(
                gateway_cfg["api_url"],
                gateway_cfg.get("api_model") or gateway_cfg.get("model", ""),
                timeout,
                transport,
            )
            if gateway_cfg.get("api_url")
            else None
        )

    def _call(self, client, billable: bool, messages: list[dict], acc: dict) -> str:
        """One model call: count it (even if the verdict later fails to parse)."""
        if billable and self.usage is not None and self.usage.blocks_api():
            raise SpendCapError("monthly spend cap reached (spend_cap_action: fail-open)")
        text, usage = client.complete_with_usage(messages)
        acc["calls"] += 1
        if usage is None:
            acc["unknown_usage_calls"] += 1
        else:
            acc["prompt_tokens"] += usage["prompt_tokens"]
            acc["completion_tokens"] += usage["completion_tokens"]
        if billable:
            acc["est_cost_usd"] += estimate_cost(usage, self.price)
        if self.usage is not None:
            self.usage.record(usage, billable)
        return text

    def judge_batch(self, batch) -> dict:
        acc = {
            "calls": 0,
            "prompt_tokens": 0,
            "completion_tokens": 0,
            "unknown_usage_calls": 0,
            "est_cost_usd": 0.0,
        }
        self.last_usage = acc  # also populated when the batch raises
        verdict = self._judge(batch, acc)
        verdict["usage"] = {**acc, "est_cost_usd": round(acc["est_cost_usd"], 8)}
        return verdict

    def _judge(self, batch, acc: dict) -> dict:
        records = sanitize_batch(batch.records, self.sanitizer, self.max_prompt_records)
        messages = build_verdict_prompt(records)
        if self.mode == "api":
            return parse_verdict(self._call(self._api, True, messages, acc))
        try:
            verdict = parse_verdict(self._call(self._local, False, messages, acc))
        except (GatewayError, VerdictError) as exc:
            if self.mode == "local":
                raise  # caller fails open + alerts
            verdict = parse_verdict(self._call(self._api, True, messages, acc))
            verdict["escalated_to_api"] = True
            verdict["local_error"] = str(exc)
            return verdict
        if (
            self.mode == "hybrid"
            and verdict["verdict"] == "challenge"
            and verdict["confidence"] < 0.8
        ):
            try:
                escalated = parse_verdict(self._call(self._api, True, messages, acc))
            except SpendCapError:
                return verdict  # cap reached: keep the local verdict
            escalated["escalated_to_api"] = True
            return escalated
        return verdict
