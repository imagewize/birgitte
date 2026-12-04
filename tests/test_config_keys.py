"""Every key documented in config.example.yaml is consumed, validated, or marked unused."""

from pathlib import Path

import pytest
import yaml

from birgitte.config import ConfigError, load_config

ROOT = Path(__file__).parent.parent
EXAMPLE = ROOT / "config.example.yaml"

# Documented but intentionally not read by the agent:
INFORMATIONAL = {
    "api_key_file",  # read only by the localhost proxy; config check refuses it in local mode
    "webhook_url",  # alerts.* — Phase 5, marked "NOT IMPLEMENTED YET" in the example
    "rate_limit_per_minute",
    "digest",
}


def _leaf_keys(node, out=None):
    out = set() if out is None else out
    if isinstance(node, dict):
        for k, v in node.items():
            if isinstance(v, dict) and v:
                _leaf_keys(v, out)
            else:
                out.add(k)
    return out


def test_every_documented_key_is_consumed_by_the_code():
    keys = _leaf_keys(yaml.safe_load(EXAMPLE.read_text()))
    source = "\n".join(p.read_text() for p in (ROOT / "src" / "birgitte").glob("*.py"))
    dead = sorted(k for k in keys - INFORMATIONAL if f'"{k}"' not in source)
    assert dead == [], f"documented in config.example.yaml but never read: {dead}"


def _write(tmp_path, patch):
    cfg = yaml.safe_load(EXAMPLE.read_text())
    for dotted, value in patch.items():
        section, key = dotted.split(".")
        cfg[section][key] = value
    p = tmp_path / "c.yaml"
    p.write_text(yaml.safe_dump(cfg))
    return p


def test_example_config_loads():
    load_config(EXAMPLE)


def test_ignore_mild_paths_accepts_known_names(tmp_path):
    load_config(_write(tmp_path, {"triage.ignore_mild_paths": ["wp-login", "xmlrpc"]}))


@pytest.mark.parametrize(
    "patch,needle",
    [
        ({"sanitizer.strip_cookies": False}, "strip_cookies cannot be disabled"),
        ({"sanitizer.drop_bodies": False}, "drop_bodies cannot be disabled"),
        ({"agent.fail_open": False}, "fail_open=false is not supported"),
        ({"agent.log_level": "LOUD"}, "log_level"),
        ({"triage.onnx_model_path": "/m.onnx"}, "not implemented"),
        ({"sanitizer.hash_ips": "yes"}, "must be true or false"),
        ({"triage.ignore_mild_paths": [".env"]}, "unknown name"),
        ({"triage.ignore_mild_paths": "wp-login"}, "must be a list"),
    ],
)
def test_unsupported_values_rejected(tmp_path, patch, needle):
    with pytest.raises(ConfigError, match=needle):
        load_config(_write(tmp_path, patch))


@pytest.mark.parametrize("key", ["hash_ips", "drop_query_strings"])
def test_debug_privacy_knobs_local_mode_only(tmp_path, key):
    load_config(_write(tmp_path, {f"sanitizer.{key}": False}))  # mode: local -> ok
    with pytest.raises(ConfigError, match="only allowed with gateway.mode=local"):
        cfg = yaml.safe_load(EXAMPLE.read_text())
        cfg["gateway"]["mode"] = "hybrid"
        cfg["sanitizer"][key] = False
        p = tmp_path / "h.yaml"
        p.write_text(yaml.safe_dump(cfg))
        load_config(p)


def test_log_level_case_insensitive(tmp_path):
    load_config(_write(tmp_path, {"agent.log_level": "debug"}))
