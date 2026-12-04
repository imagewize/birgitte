"""Smoke tests: packaging, entry point, version, config check."""

import pytest

import birgitte
from birgitte.cli import main

MINIMAL_CONFIG = """\
watcher:
  log_paths:
    - /var/log/nginx/access.log
triage: {}
gateway:
  mode: local
  local_url: http://127.0.0.1:11434/v1
  model: ministral-3:3b
sanitizer: {}
enforcement:
  mode: dry-run
alerts: {}
agent: {}
"""


def test_version_present():
    assert birgitte.__version__


def test_cli_version(capsys):
    try:
        main(["--version"])
    except SystemExit as exc:
        assert exc.code == 0
    assert "birgitte" in capsys.readouterr().out


def test_cli_check_config(tmp_path, capsys):
    cfg = tmp_path / "config.yaml"
    cfg.write_text(MINIMAL_CONFIG, encoding="utf-8")
    assert main(["check", "--config", str(cfg)]) == 0
    out = capsys.readouterr().out
    assert "gateway.mode=local" in out


def test_cli_check_rejects_bad_config(tmp_path, capsys):
    cfg = tmp_path / "config.yaml"
    cfg.write_text("watcher: {}\n", encoding="utf-8")
    assert main(["check", "--config", str(cfg)]) == 2
    assert "missing sections" in capsys.readouterr().err


@pytest.mark.parametrize(
    "line", ["min_confidence: 1.5", "min_confidence: -1", "fallback_min_ip_score: x"]
)
def test_cli_check_rejects_bad_attribution_settings(tmp_path, capsys, line):
    cfg = tmp_path / "config.yaml"
    cfg.write_text(
        MINIMAL_CONFIG.replace("enforcement:", f"enforcement:\n  {line}", 1), encoding="utf-8"
    )
    assert main(["check", "--config", str(cfg)]) == 2
    assert "enforcement." in capsys.readouterr().err


def test_version_matches_pyproject():
    """__version__ comes from package metadata, so it cannot drift from pyproject.toml."""
    import tomllib
    from pathlib import Path

    import birgitte

    pyproject = tomllib.loads((Path(__file__).parent.parent / "pyproject.toml").read_text())
    assert birgitte.__version__ == pyproject["project"]["version"]
