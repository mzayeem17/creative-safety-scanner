import json

import httpx

from creative_safety_scanner import build_block_list, format_block_list
from creative_safety_scanner.blocklist import GAM_CHUNK, BlockEntry, BlockList, how_to_use
from creative_safety_scanner.landing import follow, follow_all
from creative_safety_scanner.models import Report

from .conftest import web


def report(name: str, block: dict[str, str], rating: str = "unsafe") -> Report:
    return Report(verdict="v", ok=rating in ("safe", "review"), rating=rating, name=name, block=block)  # type: ignore[arg-type]


def test_follow_click_chain() -> None:
    client = web(
        {
            "https://click.brightpath-ads.example/c": "https://trk.fabrikam-ads.example/r",
            "https://trk.fabrikam-ads.example/r": "/final?x=1",
            "https://trk.fabrikam-ads.example/final": (200, "landing"),
            "https://loop.example/a": "https://loop.example/b",
            "https://loop.example/b": "https://loop.example/a",
            "https://to-private.example/": "http://10.0.0.5/admin",
        }
    )
    assert follow("https://click.brightpath-ads.example/c?x=1", client) == [
        "https://click.brightpath-ads.example/c?x=1",
        "https://trk.fabrikam-ads.example/r",
        "https://trk.fabrikam-ads.example/final?x=1",
    ]
    assert follow("https://loop.example/a", client) == ["https://loop.example/a", "https://loop.example/b"]
    assert follow("https://to-private.example/", client) == ["https://to-private.example/", "http://10.0.0.5/admin"]
    assert follow("http://127.0.0.1/x", client) == ["http://127.0.0.1/x"]
    assert follow("market://details?id=x", client) == ["market://details?id=x"]
    assert (
        follow("https://click.brightpath-ads.example/c", client, max_hops=1)[-1] == "https://trk.fabrikam-ads.example/r"
    )


def test_follow_survives_network_errors_and_limits_urls() -> None:
    def boom(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("down", request=request)

    client = httpx.Client(transport=httpx.MockTransport(boom))
    assert follow("https://down.example/", client) == ["https://down.example/"]
    chains = follow_all([f"https://u{i}.example/" for i in range(12)] + ["https://u0.example/"], client, limit=3)
    assert list(chains) == ["https://u0.example/", "https://u1.example/", "https://u2.example/"]
    assert follow_all([]) == {}


def test_build_merges_reports_and_hand_added_domains() -> None:
    bl = build_block_list(
        [
            report("a.html", {"bad-landing.example": "forced redirect", "203.0.113.9": "forced redirect"}),
            report("b.html", {"bad-landing.example": "on a threat list", "Bücher.example": "landing"}),
            report("c.html", {}),
            report("d.html", {}, rating="safe"),
        ],
        extra=["https://www.Extra.example/path", "bad-landing.example", "nonsense", "10.0.0.1"],
    )
    assert bl.domains == ["bad-landing.example", "www.extra.example", "xn--bcher-kva.example"]
    first = bl.entries[0]
    assert first.reasons == ["forced redirect", "on a threat list", "added by hand"] and first.creatives == [
        "a.html",
        "b.html",
    ]
    assert (
        bl.unresolved == ["c.html"]
        and any("IP address" in n for n in bl.notes)
        and any("1 unsafe creative" in n for n in bl.notes)
    )


def test_formats() -> None:
    bl = BlockList(
        entries=[
            BlockEntry(domain="a.example", reasons=["x", "y"], creatives=["c1"]),
            BlockEntry(domain="b.example", reasons=["z"]),
        ]
    )
    assert format_block_list(bl, "gam") == "a.example\nb.example" == format_block_list(bl, "springserve")
    assert format_block_list(bl, "csv").splitlines() == [
        "domain,reasons,creatives",
        "a.example,x; y,c1",
        "b.example,z,",
    ]
    assert json.loads(format_block_list(bl, "json"))["entries"][0]["domain"] == "a.example"
    assert format_block_list(bl, "text").splitlines()[0] == "a.example  x; y"
    assert format_block_list(BlockList(), "text") == "Nothing to block." and format_block_list(BlockList(), "gam") == ""


def test_gam_output_is_split_at_the_paste_limit() -> None:
    bl = BlockList(entries=[BlockEntry(domain=f"d{i:05d}.example") for i in range(GAM_CHUNK + 5)])
    blocks = format_block_list(bl, "gam").split("\n\n")
    assert [len(b.splitlines()) for b in blocks] == [GAM_CHUNK, 5]
    assert "one block at a time" in how_to_use("gam", GAM_CHUNK + 5) and "one block" not in how_to_use("gam", 3)
    assert "first 25000" in how_to_use("gam", 30_000)
    assert "Advertiser Domain Lists" in how_to_use("springserve", 3) and how_to_use("csv", 3) == ""
