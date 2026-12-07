"""The MCP server over the protocol, with an in-process client."""

import json
from pathlib import Path
from typing import Any

import pytest
from mcp import Client

from creative_safety_scanner.server import INSTRUCTIONS, build_server

pytestmark = pytest.mark.anyio

TOOLS = {"scan_creative", "check_domains", "build_block_list"}


@pytest.fixture
def anyio_backend() -> str:
    return "asyncio"


@pytest.fixture(autouse=True)
def no_env(monkeypatch: pytest.MonkeyPatch) -> None:
    for name in ("SAFE_BROWSING_API_KEY", "URLHAUS_AUTH_KEY", "CSS_THREAT_LISTS"):
        monkeypatch.delenv(name, raising=False)


def payload(res: Any) -> Any:
    if res.structured_content is not None:
        sc = res.structured_content
        return sc.get("result", sc) if isinstance(sc, dict) and set(sc) == {"result"} else sc
    return json.loads(res.content[0].text)


async def test_tools_are_listed_and_read_only() -> None:
    async with Client(build_server()) as client:
        tools = {t.name: t for t in (await client.list_tools()).tools}
    assert set(tools) == TOOLS
    for t in tools.values():
        assert t.annotations is not None
        assert t.annotations.read_only_hint is True and t.annotations.destructive_hint is False
    assert (
        "OpenAds by Zayeem" in INSTRUCTIONS
        and "demo:malicious" in INSTRUCTIONS
        and "never changes an ad server" in INSTRUCTIONS
    )


async def test_scan_creative() -> None:
    async with Client(build_server()) as client:
        bad = payload(await client.call_tool("scan_creative", {"creative": "demo:malicious", "include_domains": False}))
        clean = payload(await client.call_tool("scan_creative", {"creative": "demo:clean"}))
        static = payload(
            await client.call_tool("scan_creative", {"creative": "<script>alert('hi')</script>", "static_only": True})
        )
        missing = payload(await client.call_tool("scan_creative", {"creative": "nope.html"}))
    assert bad["rating"] == "unsafe" and bad["ok"] is False and "domains" not in bad and len(bad["block"]) == 3
    assert clean["rating"] == "safe" and clean["domains"][0]["domain"] == "contoso-travel.example"
    assert static["mode"] == "static" and any(f["code"] == "dialog-in-source" for f in static["findings"])
    assert missing["ok"] is False and missing["verdict"].startswith("Not scanned: No such file")


async def test_check_domains(tmp_path: Path) -> None:
    mine = tmp_path / "mine.txt"
    mine.write_text("fabrikam-shoes.example\n")
    async with Client(build_server()) as client:
        demo = payload(
            await client.call_tool(
                "check_domains", {"domains": ["demo:claim-prize-now.example", "demo:contoso-travel.example"]}
            )
        )
        own = payload(
            await client.call_tool(
                "check_domains", {"domains": ["www.contoso-travel.example"], "threat_lists": [str(mine)]}
            )
        )
        none = payload(await client.call_tool("check_domains", {"domains": ["contoso-travel.example"]}))
    assert demo["ok"] is False and demo["verdict"] == "1 of 2 on a threat list." and demo["results"][0]["lists"]
    assert own["ok"] is True and "does not make them safe" in own["verdict"]
    assert none["ok"] is False and "no threat list is configured" in none["verdict"]


async def test_build_block_list() -> None:
    async with Client(build_server()) as client:
        gam = payload(
            await client.call_tool(
                "build_block_list", {"creatives": ["demo:malicious", "demo:clean"], "add_domains": ["extra.example"]}
            )
        )
        empty = payload(
            await client.call_tool("build_block_list", {"creatives": ["demo:clean"], "format": "springserve"})
        )
        bad_format = payload(await client.call_tool("build_block_list", {"creatives": ["demo:clean"], "format": "xml"}))
        bad_input = payload(await client.call_tool("build_block_list", {"creatives": ["demo:nope"]}))
    assert gam["block_list"].splitlines() == [
        "claim-prize-now.example",
        "extra.example",
        "secure-login-verify.example",
        "shadyads.example",
    ]
    assert gam["verdict"].startswith("4 domain(s) to block from 2 creative(s)") and "Protections" in gam["how_to_use"]
    assert [c["rating"] for c in gam["creatives"]] == ["unsafe", "safe"]
    assert empty["block_list"] == "" and empty["verdict"].startswith("Nothing to block")
    assert bad_format["ok"] is False and bad_input["ok"] is False and "Unknown demo" in bad_input["verdict"]
