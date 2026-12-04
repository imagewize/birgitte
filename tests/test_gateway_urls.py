"""The agent only talks to a gateway on this machine."""

import http.server
import threading

import pytest

from birgitte.config import ConfigError, validate_gateway_url
from birgitte.verdict import GatewayError, VerdictClient

GOOD = [
    "http://127.0.0.1:11434/v1",
    "http://localhost:4000",
    "https://localhost/v1",
    "http://127.1.2.3:9",
    "http://[::1]:11434/v1",
    "http://[::ffff:127.0.0.1]:11434",
    "HTTP://LOCALHOST:4000",
]
BAD = [
    "http://api.openai.com/v1",
    "http://192.168.1.10:11434",
    "http://10.0.0.5:4000",
    "http://0.0.0.0:11434",
    "http://localhost.evil.com/v1",
    "http://127.0.0.1.evil.com/v1",
    "http://evil.com#@127.0.0.1/",
    "http://user:key@127.0.0.1:4000",
    "ftp://127.0.0.1/x",
    "127.0.0.1:11434",
    "http://127.0.0.1:99999",
    "",
    None,
    42,
]


@pytest.mark.parametrize("url", GOOD)
def test_loopback_urls_accepted(url):
    validate_gateway_url(url)


@pytest.mark.parametrize("url", BAD)
def test_non_loopback_urls_rejected(url):
    with pytest.raises(ConfigError):
        validate_gateway_url(url, "gateway.local_url")


@pytest.mark.parametrize("key", ["local_url", "api_url"])
def test_load_config_rejects_remote_gateway_url(tmp_path, key):
    import yaml

    from birgitte.config import load_config

    cfg = yaml.safe_load(open("config.example.yaml"))
    cfg["gateway"][key] = "https://api.example.com/v1"
    p = tmp_path / "c.yaml"
    p.write_text(yaml.safe_dump(cfg))
    with pytest.raises(ConfigError, match=f"gateway.{key}"):
        load_config(p)


def test_verdict_client_refuses_remote_url_even_without_config():
    with pytest.raises(ConfigError):
        VerdictClient("http://203.0.113.9:11434/v1", "m")


class _Server:
    """Tiny loopback HTTP server that records hits and answers with `handler`."""

    def __init__(self, respond):
        hits = self.hits = []

        class H(http.server.BaseHTTPRequestHandler):
            def do_POST(self):
                hits.append(self.path)
                self.rfile.read(int(self.headers.get("Content-Length", 0)))
                respond(self)

            do_GET = do_POST  # a followed 302 turns the POST into a GET

            def log_message(self, *a):
                pass

        self.srv = http.server.HTTPServer(("127.0.0.1", 0), H)
        self.url = f"http://127.0.0.1:{self.srv.server_port}"
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()

    def close(self):
        self.srv.shutdown()
        self.srv.server_close()


def _ok(h):
    body = b'{"choices":[{"message":{"content":"{\\"verdict\\":\\"allow\\"}"}}]}'
    h.send_response(200)
    h.send_header("Content-Length", str(len(body)))
    h.end_headers()
    h.wfile.write(body)


def test_redirects_are_not_followed():
    target = _Server(_ok)
    redirector = _Server(
        lambda h: (
            h.send_response(302),
            h.send_header("Location", target.url + "/x"),
            h.end_headers(),
        )
    )
    try:
        with pytest.raises(GatewayError):
            VerdictClient(redirector.url, "m").complete([{"role": "user", "content": "x"}])
        assert redirector.hits and target.hits == []
    finally:
        redirector.close()
        target.close()


def test_env_proxy_is_ignored(monkeypatch):
    proxy = _Server(_ok)
    gateway = _Server(_ok)
    for var in ("http_proxy", "HTTP_PROXY"):
        monkeypatch.setenv(var, proxy.url)
    monkeypatch.delenv("no_proxy", raising=False)
    monkeypatch.delenv("NO_PROXY", raising=False)
    try:
        out = VerdictClient(gateway.url, "m").complete([{"role": "user", "content": "x"}])
        assert "allow" in out
        assert gateway.hits and proxy.hits == []
    finally:
        proxy.close()
        gateway.close()
