"""Load and validate birgitte's YAML config."""

import ipaddress
from pathlib import Path
from urllib.parse import urlsplit

import yaml

from birgitte.features import MILD_PATH_NAMES
from birgitte.notify import WEBHOOK_KINDS, webhook_url_ok
from birgitte.usage import CAP_ACTIONS

REQUIRED_SECTIONS = ("watcher", "triage", "gateway", "sanitizer", "enforcement", "alerts", "agent")
GATEWAY_MODES = ("local", "api", "hybrid")
ENFORCEMENT_MODES = ("dry-run", "live")
ENFORCEMENT_TARGETS = ("nftables",)


class ConfigError(Exception):
    pass


def validate_gateway_url(url, name: str = "gateway url") -> None:
    """Require an http(s) URL whose host is literally loopback (localhost, 127.0.0.0/8, ::1).

    The agent only ever talks to a gateway on this box; a typo or a pasted
    remote URL must not send sanitized (or any) data off-box. Credentials in
    the URL are refused too: the agent never holds a key.
    """
    if not isinstance(url, str) or not url.strip():
        raise ConfigError(f"{name} must be a non-empty URL string")
    try:
        parts = urlsplit(url.strip())
        parts.port  # noqa: B018 - raises ValueError on a bad port
    except ValueError as exc:
        raise ConfigError(f"{name}: invalid URL {url!r}: {exc}") from exc
    if parts.scheme not in ("http", "https"):
        raise ConfigError(f"{name} must be an http(s) URL, got {url!r}")
    if parts.username or parts.password:
        raise ConfigError(f"{name} must not embed credentials: the agent never holds a key")
    host = (parts.hostname or "").lower()
    if host != "localhost":
        try:
            addr = ipaddress.ip_address(host)
        except ValueError:
            addr = None
        if addr is not None and addr.version == 6 and addr.ipv4_mapped is not None:
            addr = addr.ipv4_mapped
        if addr is None or not addr.is_loopback:
            raise ConfigError(
                f"{name} must point at this machine (localhost, 127.0.0.0/8 or ::1), got host "
                f"{parts.hostname!r}; run a local proxy and point the agent at it"
            )


LOG_LEVELS = ("DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL")
ALERT_SEVERITIES = ("low", "medium", "high", "critical")
DIGEST_MODES = ("off", "daily", "weekly")


def _validate_alerts(cfg: dict) -> None:
    """alerts.* — the email and webhook notifiers (Phase 5)."""
    al = cfg.get("alerts") or {}
    rl = al.get("rate_limit_per_minute", 10)
    if isinstance(rl, bool) or not isinstance(rl, int) or rl <= 0:
        raise ConfigError("alerts.rate_limit_per_minute must be a positive int")
    cd = al.get("ip_cooldown_seconds", 86400)
    if isinstance(cd, bool) or not isinstance(cd, (int, float)) or cd < 0:
        raise ConfigError("alerts.ip_cooldown_seconds must be a number >= 0 (0 = off)")
    digest = str(al.get("digest", "off")).lower()
    if digest not in DIGEST_MODES:
        raise ConfigError(f"alerts.digest must be one of {DIGEST_MODES}, got {al.get('digest')!r}")
    em = al.get("email") or {}
    if not isinstance(em, dict):
        raise ConfigError("alerts.email must be a mapping")
    if "enabled" in em and not isinstance(em["enabled"], bool):
        raise ConfigError("alerts.email.enabled must be true or false")
    for key in ("sendmail_path", "subject_prefix"):
        if key in em and not (isinstance(em[key], str) and em[key].strip()):
            raise ConfigError(f"alerts.email.{key} must be a non-empty string")
    ms = str(em.get("min_severity", "high")).lower()
    if ms not in ALERT_SEVERITIES:
        raise ConfigError(
            f"alerts.email.min_severity must be one of {ALERT_SEVERITIES}, "
            f"got {em.get('min_severity')!r}"
        )
    if em.get("enabled"):
        to = em.get("to")
        if not isinstance(to, str) or "@" not in to:
            raise ConfigError(
                "alerts.email.enabled requires alerts.email.to, an operator address "
                "(local part@host, e.g. root@localhost)"
            )
        if "@" not in str(em.get("from", "birgitte@localhost")):
            raise ConfigError("alerts.email.from must be an address (local part@host)")
    _validate_webhook(al)


def _validate_webhook(al: dict) -> None:
    hook = al.get("webhook") or {}
    if not isinstance(hook, dict):
        raise ConfigError("alerts.webhook must be a mapping")
    if "enabled" in hook and not isinstance(hook["enabled"], bool):
        raise ConfigError("alerts.webhook.enabled must be true or false")
    kind = str(hook.get("kind", "generic")).lower()
    if kind not in WEBHOOK_KINDS:
        raise ConfigError(
            f"alerts.webhook.kind must be one of {WEBHOOK_KINDS}, got {hook.get('kind')!r}"
        )
    ms = str(hook.get("min_severity", "high")).lower()
    if ms not in ALERT_SEVERITIES:
        raise ConfigError(
            f"alerts.webhook.min_severity must be one of {ALERT_SEVERITIES}, "
            f"got {hook.get('min_severity')!r}"
        )
    timeout = hook.get("timeout_s", 10)
    if isinstance(timeout, bool) or not isinstance(timeout, (int, float)) or timeout <= 0:
        raise ConfigError("alerts.webhook.timeout_s must be a positive number")
    if hook.get("enabled"):
        url = al.get("webhook_url")
        if not isinstance(url, str) or not webhook_url_ok(url.strip()):
            raise ConfigError(
                "alerts.webhook.enabled requires alerts.webhook_url, an https URL "
                "(http only for localhost)"
            )
        if kind == "telegram" and not str(hook.get("chat_id", "")).strip():
            raise ConfigError("alerts.webhook.kind telegram requires alerts.webhook.chat_id")


def _validate_privacy(cfg: dict, gateway_mode: str) -> None:
    """Privacy knobs: the always-on ones may not be disabled; the debug ones are local-only."""
    san = cfg.get("sanitizer") or {}
    for key in ("strip_cookies", "drop_bodies"):
        if san.get(key, True) is not True:
            raise ConfigError(
                f"sanitizer.{key} cannot be disabled: the agent never reads or forwards it"
            )
    for key in ("hash_ips", "drop_query_strings"):
        val = san.get(key, True)
        if not isinstance(val, bool):
            raise ConfigError(f"sanitizer.{key} must be true or false")
        if not val and gateway_mode != "local":
            raise ConfigError(
                f"sanitizer.{key}: false is only allowed with gateway.mode=local "
                "(nothing may leave the box un-sanitized)"
            )
    if (cfg.get("triage") or {}).get("onnx_model_path"):
        raise ConfigError("triage.onnx_model_path is not implemented yet; leave it null")


def _validate_agent(cfg: dict) -> None:
    agent = cfg.get("agent") or {}
    if agent.get("fail_open", True) is not True:
        raise ConfigError(
            "agent.fail_open=false is not supported: birgitte is never in the request "
            "path, so failing closed has no meaning"
        )
    level = str(agent.get("log_level", "INFO")).upper()
    if level not in LOG_LEVELS:
        raise ConfigError(f"agent.log_level must be one of {LOG_LEVELS}")


def load_config(path) -> dict:
    path = Path(path)
    try:
        cfg = yaml.safe_load(path.read_text(encoding="utf-8"))
    except FileNotFoundError as exc:
        raise ConfigError(f"{path}: no such file") from exc
    except yaml.YAMLError as exc:
        raise ConfigError(f"{path}: invalid YAML: {exc}") from exc
    if not isinstance(cfg, dict):
        raise ConfigError(f"{path}: top level must be a mapping")
    missing = [s for s in REQUIRED_SECTIONS if s not in cfg]
    if missing:
        raise ConfigError(f"{path}: missing sections: {', '.join(missing)}")

    gw = cfg["gateway"]
    mode = gw.get("mode", "local")
    if mode not in GATEWAY_MODES:
        raise ConfigError(f"gateway.mode must be one of {GATEWAY_MODES}, got {mode!r}")
    if mode == "local" and gw.get("api_key_file"):
        raise ConfigError("gateway.mode=local but api_key_file is set — local mode has no key")
    if mode == "local" and not gw.get("local_url"):
        raise ConfigError("gateway.mode=local requires gateway.local_url (Ollama/llama.cpp)")
    if mode == "api" and not gw.get("api_url"):
        raise ConfigError("gateway.mode=api requires gateway.api_url (LiteLLM-style proxy)")
    if mode == "hybrid" and not (gw.get("local_url") and gw.get("api_url")):
        raise ConfigError("gateway.mode=hybrid requires both gateway.local_url and gateway.api_url")

    for key in ("local_url", "api_url"):
        if gw.get(key) not in (None, ""):
            validate_gateway_url(gw[key], f"gateway.{key}")

    if gw.get("spend_cap_action", "warn") not in CAP_ACTIONS:
        raise ConfigError(f"gateway.spend_cap_action must be one of {CAP_ACTIONS}")
    cap = gw.get("spend_cap_usd_monthly")
    if cap is not None and (isinstance(cap, bool) or not isinstance(cap, (int, float)) or cap < 0):
        raise ConfigError("gateway.spend_cap_usd_monthly must be a non-negative number")
    price = gw.get("api_price_per_million_tokens", 0)
    if isinstance(price, bool) or not isinstance(price, (int, float)) or price < 0:
        raise ConfigError("gateway.api_price_per_million_tokens must be a non-negative number")
    if "usage_file" in gw and not (isinstance(gw["usage_file"], str) and gw["usage_file"]):
        raise ConfigError("gateway.usage_file must be a non-empty path")

    w = cfg["watcher"]
    if not isinstance(w.get("log_paths"), list) or not w["log_paths"]:
        raise ConfigError("watcher.log_paths must be a non-empty list")
    ring = w.get("ring_buffer_lines", 10000)
    if not isinstance(ring, int) or ring <= 0:
        raise ConfigError("watcher.ring_buffer_lines must be a positive int")

    en = cfg["enforcement"]
    if en.get("mode", "dry-run") not in ENFORCEMENT_MODES:
        raise ConfigError(f"enforcement.mode must be one of {ENFORCEMENT_MODES}")
    if en.get("target", "nftables") not in ENFORCEMENT_TARGETS:
        raise ConfigError(f"enforcement.target must be one of {ENFORCEMENT_TARGETS}")
    ignore = (cfg.get("triage") or {}).get("ignore_mild_paths") or []
    if not isinstance(ignore, list):
        raise ConfigError("triage.ignore_mild_paths must be a list of mild path names")
    bad = sorted(set(map(str, ignore)) - set(MILD_PATH_NAMES))
    if bad:
        raise ConfigError(
            f"triage.ignore_mild_paths has unknown name(s) {bad}; valid: {list(MILD_PATH_NAMES)}"
        )
    ttl = en.get("block_ttl_seconds", 3600)
    if not isinstance(ttl, int) or ttl <= 0:
        raise ConfigError("enforcement.block_ttl_seconds must be a positive int")
    ports = en.get("block_ports", [80, 443])
    if not isinstance(ports, list) or any(
        isinstance(x, bool) or not isinstance(x, int) or not 1 <= x <= 65535 for x in ports
    ):
        raise ConfigError(
            "enforcement.block_ports must be a list of ports 1-65535 (empty = all ports)"
        )
    _validate_privacy(cfg, mode)
    _validate_agent(cfg)
    _validate_alerts(cfg)
    for key in ("min_confidence", "fallback_min_ip_score"):
        v = en.get(key)
        if v is not None and (isinstance(v, bool) or not isinstance(v, (int, float)) or v < 0):
            raise ConfigError(f"enforcement.{key} must be a non-negative number")
    if en.get("min_confidence", 0.7) > 1:
        raise ConfigError("enforcement.min_confidence must be between 0 and 1")
    return cfg
