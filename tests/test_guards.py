"""Network and file guards: the public internet only, and only the files a scan is for."""

from __future__ import annotations

from pathlib import Path

import httpx
import pytest

from creative_safety_scanner.landing import follow
from creative_safety_scanner.netguard import blocked_reason, is_public_ip
from creative_safety_scanner.safefetch import Refused, stream_public
from creative_safety_scanner.sandbox import is_private_host
from creative_safety_scanner.scan import _fetch_source
from creative_safety_scanner.server import build_block_list_tool, check_domains_tool, scan_creative_tool
from creative_safety_scanner.threats import ThreatChecker

pytestmark = pytest.mark.anyio


@pytest.fixture
def anyio_backend() -> str:
    return "asyncio"


def client(handler) -> httpx.Client:  # type: ignore[no-untyped-def]
    return httpx.Client(transport=httpx.MockTransport(handler))


@pytest.mark.parametrize(
    "host",
    ["localhost", "127.0.0.1", "::1", "[::1]", "10.2.3.4", "169.254.169.254", "nas.local", "0.0.0.0", "100.64.1.1", ""],
)
def test_private_hosts(host: str) -> None:
    assert is_private_host(host)


def test_public_hosts() -> None:
    assert not is_private_host("cdn.adserver.example") and not is_private_host("93.184.216.34")
    assert is_public_ip("93.184.216.34") and not is_public_ip("::ffff:127.0.0.1")
    assert blocked_reason("https://x.example/", resolve=lambda h: ["10.0.0.1"])


def test_stream_public_checks_every_hop() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/start":
            return httpx.Response(302, headers={"location": "http://169.254.169.254/latest/meta-data/"})
        return httpx.Response(200, text="ok")

    with stream_public(client(handler), "https://cdn.example/ok", resolve=None) as res:
        assert res.status_code == 200
    with pytest.raises(Refused), stream_public(client(handler), "https://cdn.example/start", resolve=None):
        pass
    with pytest.raises(Refused), stream_public(client(handler), "file:///etc/passwd", resolve=None):
        pass
    with (
        pytest.raises(Refused, match=r"10\.0\.0\.9"),
        stream_public(client(handler), "https://rebind.example/ok", resolve=lambda h: ["10.0.0.9"]),
    ):
        pass
    loop = client(lambda r: httpx.Response(302, headers={"location": "/again"}))
    with pytest.raises(Refused, match="redirects"), stream_public(loop, "https://cdn.example/", resolve=None):
        pass


def test_creative_url_that_redirects_inside_is_not_read() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.host == "cdn.example":
            return httpx.Response(302, headers={"location": "http://127.0.0.1:8080/admin"})
        return httpx.Response(200, text="<b>internal admin page</b>")

    assert _fetch_source("https://cdn.example/tag.js", client(handler), allow_private=False) is None
    assert (
        _fetch_source("https://cdn.example/tag.js", client(handler), allow_private=True) == "<b>internal admin page</b>"
    )


def test_click_chain_stops_at_a_private_hop() -> None:
    seen: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(str(request.url))
        return httpx.Response(302, headers={"location": "http://192.168.1.1/setup"})

    chain = follow("https://click.example/go", client(handler))
    assert chain == ["https://click.example/go", "http://192.168.1.1/setup"] and seen == ["https://click.example/go"]
    assert follow("https://rebind.example/", client(handler), resolve=lambda h: ["127.0.0.1"]) == [
        "https://rebind.example/"
    ]


def test_feed_that_redirects_inside_is_refused(tmp_path: Path) -> None:
    http = client(lambda r: httpx.Response(302, headers={"location": "https://10.0.0.5/feed.txt"}))
    checker = ThreatChecker.from_sources(
        ["https://feeds.example/bad.txt"], use_env=False, client=http, cache_dir=tmp_path
    )
    assert not checker.lists and "could not be read" in checker.errors[0]


async def test_mcp_tools_refuse_secret_files(tmp_path: Path) -> None:
    key = tmp_path / "id_rsa"
    key.write_text("-----BEGIN OPENSSH PRIVATE KEY-----\nAAAA\n")
    hidden = tmp_path / ".aws"
    hidden.mkdir()
    (hidden / "hosts.txt").write_text("evil.example\n")

    out = await scan_creative_tool(str(key), static_only=True)
    assert out["ok"] is False and "Refused to read id_rsa" in out["verdict"]
    out = await scan_creative_tool("demo:clean", static_only=True, threat_lists=[str(hidden / "hosts.txt")])
    assert out["ok"] is False and "hidden" in out["verdict"]
    assert "Refused" in check_domains_tool(["evil.example"], threat_lists=[str(key)])["verdict"]
    assert "Refused" in (await build_block_list_tool([str(key)], static_only=True))["verdict"]


async def test_mcp_tools_still_read_creatives_and_lists(tmp_path: Path) -> None:
    creative = tmp_path / "banner.html"
    creative.write_text('<a href="https://shop.example/"><img src="https://cdn.example/a.gif"></a>')
    lists = tmp_path / "bad.txt"
    lists.write_text("shop.example\n")
    out = await scan_creative_tool(str(creative), static_only=True, threat_lists=[str(lists)])
    assert out.get("ok") is not False or "Refused" not in out["verdict"]
    assert check_domains_tool(["shop.example"], threat_lists=[str(lists)])["ok"] is False


def test_missing_browser_driver_says_how_to_install_it(monkeypatch: pytest.MonkeyPatch) -> None:
    """Installed from PyPI without the extra, the hint must name the extra, not only the clone command."""
    import asyncio
    import sys

    from creative_safety_scanner.sandbox import SandboxError, render_async

    monkeypatch.setitem(sys.modules, "playwright.async_api", None)
    with pytest.raises(SandboxError) as err:
        asyncio.run(render_async("<p>hi</p>"))
    message = str(err.value)
    assert "creative-safety-scanner[render]" in message
    assert "playwright install chromium" in message
