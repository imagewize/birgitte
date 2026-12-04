"""The shipped unit must be able to run nft without widening privileges."""

from pathlib import Path

UNIT = Path(__file__).parent.parent / "systemd" / "birgitte.service"


def _directives() -> dict[str, list[str]]:
    out: dict[str, list[str]] = {}
    for line in UNIT.read_text().splitlines():
        line = line.strip()
        if line and not line.startswith(("#", "[")) and "=" in line:
            k, v = line.split("=", 1)
            out.setdefault(k, []).append(v)
    return out


def test_unit_grants_only_net_admin():
    d = _directives()
    assert d["AmbientCapabilities"] == ["CAP_NET_ADMIN"]
    assert d["CapabilityBoundingSet"] == ["CAP_NET_ADMIN"]


def test_unit_stays_hardened_and_unprivileged():
    d = _directives()
    assert d["User"] == ["birgitte"]
    assert d["NoNewPrivileges"] == ["true"]
    assert d["ProtectSystem"] == ["strict"]
    assert d["ReadWritePaths"] == ["/var/lib/birgitte"]
