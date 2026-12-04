"""Feature extraction tests."""

from birgitte.features import request_features, shannon_entropy


def test_entropy():
    assert shannon_entropy("") == 0.0
    assert shannon_entropy("aaaa") == 0.0
    assert shannon_entropy("ab") == 1.0


def _rec(**kw):
    base = {"ip": "203.0.113.1", "method": "GET", "path": "/", "status": 200, "ua": "x"}
    base.update(kw)
    return base


def test_scanner_ua_detected():
    f = request_features(_rec(ua="sqlmap/1.7.5 (http://sqlmap.org)"))
    assert f["scanner_ua"] and not f["tool_ua"]


def test_tool_ua_is_weak():
    f = request_features(_rec(ua="curl/8.5.0"))
    assert f["tool_ua"] and not f["scanner_ua"]


def test_critical_and_mild_paths():
    assert "env-file" in request_features(_rec(path="/.env"))["critical_paths"]
    assert "path-traversal" in request_features(_rec(path="/../../etc/passwd"))["critical_paths"]
    mild = request_features(_rec(path="/wp-login.php"))["mild_paths"]
    assert "wp-login" in mild and "php-probe" in mild
    assert request_features(_rec(path="/blog/post-1"))["mild_paths"] == []


def test_unknown_method():
    assert request_features(_rec(method="FOO"))["unknown_method"]
    assert not request_features(_rec(method="GET"))["unknown_method"]
    assert not request_features(_rec(method=""))["unknown_method"]
