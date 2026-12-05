"""Phase 5 email: real subprocess delivery against stub sendmail executables.

test_notify.py swaps the runner for a fake; these tests go through the real
`_run_sendmail`, so they catch argv/PATH/stdin problems a fake cannot (e.g. a
`sendmail_path` with arguments being run as one filename).
"""

import stat
import sys

import pytest

from birgitte.notify import EmailNotifier


def _stub(path, record, reject_oi=False):
    """Executable that records its argv + stdin; optionally fails on -oi like mailpit."""
    path.write_text(
        f"#!{sys.executable}\n"
        "import sys\n"
        f"argv = sys.argv[1:]\n"
        f"if {reject_oi!r} and '-oi' in argv:\n"
        "    sys.stderr.write(\"Error: unknown shorthand flag: 'o' in -oi\\n\")\n"
        "    sys.exit(1)\n"
        f"open({str(record)!r}, 'w').write(' '.join(argv) + '\\n---\\n' + sys.stdin.read())\n"
    )
    path.chmod(path.stat().st_mode | stat.S_IXUSR)
    return path


def _notifier(sendmail_path):
    return EmailNotifier(
        {
            "email": {
                "enabled": True,
                "to": "ops@example.com",
                "from": "birgitte@example.com",
                "sendmail_path": sendmail_path,
            }
        }
    )


def test_plain_sendmail_gets_t_and_oi_and_message_on_stdin(tmp_path):
    record = tmp_path / "rec.txt"
    stub = _stub(tmp_path / "sendmail", record)
    assert _notifier(str(stub)).send("HIGH: probe", "body\n") == {"ok": True}
    argv, _, message = record.read_text().partition("\n---\n")
    assert argv == "-t -oi"
    assert "Subject: [birgitte] HIGH: probe" in message
    assert "To: ops@example.com" in message


def test_mailpit_style_command_with_argument_delivers(tmp_path):
    """`<dir>/mailpit sendmail`: argument split off, -oi omitted (mailpit rejects it)."""
    record = tmp_path / "rec.txt"
    mailpit = _stub(tmp_path / "mailpit", record, reject_oi=True)
    result = _notifier(f"{mailpit} sendmail").send("HIGH: probe", "body\n")
    assert result == {"ok": True}
    argv, _, message = record.read_text().partition("\n---\n")
    assert argv == "sendmail -t"
    assert "Subject: [birgitte] HIGH: probe" in message


def test_path_with_spaces_when_quoted(tmp_path):
    record = tmp_path / "rec.txt"
    d = tmp_path / "my dir"
    d.mkdir()
    stub = _stub(d / "sendmail", record)
    assert _notifier(f'"{stub}"').send("s", "b") == {"ok": True}
    assert record.read_text().startswith("-t -oi\n---\n")


def test_nonzero_exit_reports_stderr_and_does_not_raise(tmp_path):
    stub = _stub(tmp_path / "sendmail", tmp_path / "rec.txt", reject_oi=True)
    result = _notifier(str(stub)).send("s", "b")  # plain name -> -oi appended -> stub rejects
    assert result["ok"] is False
    assert "unknown shorthand flag" in result["error"]


def test_missing_binary_fails_open(tmp_path):
    result = _notifier(str(tmp_path / "nope")).send("s", "b")
    assert result["ok"] is False
    assert "sendmail:" in result["error"]
