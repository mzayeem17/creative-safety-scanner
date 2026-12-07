from pathlib import Path

import httpx
import pytest

from creative_safety_scanner import ThreatChecker, parse_list
from creative_safety_scanner.domains import host_of, parents, root_domain, scheme_of, to_ascii
from creative_safety_scanner.threats import SAFE_BROWSING_URL, URLHAUS_URL, ThreatList

from .conftest import web

FEED = "https://feeds.contoso-security.example/bad.txt"


def test_domain_helpers() -> None:
    assert (
        host_of("https://A.B.Example.com:8443/x?y") == "a.b.example.com"
        and host_of("ads.example.co.uk") == "ads.example.co.uk"
    )
    assert (
        host_of("") == "" and host_of("http://[::1]/") == "::1" and host_of("//cdn.example.com/a") == "cdn.example.com"
    )
    assert (
        root_domain("https://ads.shop.example.co.uk/x") == "example.co.uk"
        and root_domain("192.168.1.1") == "192.168.1.1"
    )
    assert parents("a.b.example.com") == ["a.b.example.com", "b.example.com", "example.com"]
    assert to_ascii("Bücher.example") == "xn--bcher-kva.example" and scheme_of("WSS://x.example/") == "wss"


def test_parse_list_formats() -> None:
    text = """# comment
! adblock comment
[Adblock Plus]
bad-landing.example
0.0.0.0 hosts-style.example
127.0.0.1 localhost
https://url-style.example/path?x=1   # trailing comment
"quoted.example",2026-12-01,phishing
||adblock-style.example^
not a domain

"""
    lst = parse_list(text, "mixed")
    assert lst.hosts == {
        "bad-landing.example",
        "hosts-style.example",
        "url-style.example",
        "quoted.example",
        "adblock-style.example",
    }
    assert lst.match("deep.sub.bad-landing.example") and not lst.match("notbad-landing.example")


def test_local_lists_and_env(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    a, b = tmp_path / "a.txt", tmp_path / "b.txt"
    a.write_text("bad-landing.example\n")
    b.write_text("evil-cdn.example\n")
    monkeypatch.setenv("CSS_THREAT_LISTS", f"{b}, {tmp_path / 'missing.txt'}")
    checker = ThreatChecker.from_sources([str(a)])
    assert (
        checker.sources == ["a.txt (1 hosts)", "b.txt (1 hosts)"]
        and "missing.txt could not be read" in checker.errors[0]
    )
    hits, summary = checker.check(
        ["https://www.bad-landing.example/x", "static.evil-cdn.example", "ok.example", "ok.example", "nodot"]
    )
    assert hits == {"www.bad-landing.example": ["a.txt"], "static.evil-cdn.example": ["b.txt"]}
    assert summary.checked == 3 and summary.hits == 2 and len(summary.errors) == 1
    assert ThreatChecker.from_sources([str(a)], use_env=False).sources == ["a.txt (1 hosts)"]


def test_remote_feed_is_cached(tmp_path: Path) -> None:
    calls = []

    def feed(request: httpx.Request) -> httpx.Response:
        calls.append(1)
        return httpx.Response(200, text="bad-landing.example\n")

    client = web({FEED: feed})
    first = ThreatChecker.from_sources([FEED], use_env=False, client=client, cache_dir=tmp_path)
    second = ThreatChecker.from_sources([FEED], use_env=False, client=client, cache_dir=tmp_path)
    assert len(calls) == 1 and first.sources == second.sources == ["feeds.contoso-security.example (1 hosts)"]
    ThreatChecker.from_sources([FEED], use_env=False, client=client, cache_dir=False)
    assert len(calls) == 2
    first.close()  # a client that was passed in is left open
    assert not client.is_closed


def test_feed_errors_are_reported_without_the_url() -> None:
    secret = "https://feeds.contoso-security.example/key-abc123/list.txt"
    client = web({})
    checker = ThreatChecker.from_sources(
        [secret, "http://plain.example/list.txt"], use_env=False, client=client, cache_dir=False
    )
    assert checker.lists == [] and len(checker.errors) == 2
    assert "abc123" not in " ".join(checker.errors) and "https" in checker.errors[1]


def test_safe_browsing(monkeypatch: pytest.MonkeyPatch) -> None:
    seen: dict[str, object] = {}

    def api(request: httpx.Request) -> httpx.Response:
        seen["key"] = request.headers.get("x-goog-api-key")
        seen["urls"] = request.url.params.get_list("urls")
        seen["query"] = str(request.url.query)
        return httpx.Response(
            200,
            json={
                "threats": [{"url": "bad-landing.example/", "threatTypes": ["SOCIAL_ENGINEERING"]}],
                "cacheDuration": "300s",
            },
        )

    monkeypatch.setenv("SAFE_BROWSING_API_KEY", "test-key")
    checker = ThreatChecker.from_sources(client=web({SAFE_BROWSING_URL: api}))
    hits, summary = checker.check(["www.bad-landing.example", "ok.example"])
    assert hits == {"www.bad-landing.example": ["Google Safe Browsing (social engineering)"]}
    assert seen["key"] == "test-key" and seen["urls"] == ["www.bad-landing.example/", "ok.example/"]
    assert "test-key" not in str(seen["query"]) and summary.lists == ["Google Safe Browsing"]


def test_urlhaus_and_api_failures() -> None:
    def urlhaus(request: httpx.Request) -> httpx.Response:
        assert request.headers["auth-key"] == "k"
        host = request.content.decode().split("=", 1)[1]
        if host == "evil-cdn.example":
            return httpx.Response(200, json={"query_status": "ok", "urls": [{"url_status": "online"}]})
        if host == "cleaned.example":
            return httpx.Response(200, json={"query_status": "ok", "urls": [{"url_status": "offline"}]})
        return httpx.Response(200, json={"query_status": "no_results"})

    checker = ThreatChecker(urlhaus_key="k", client=web({URLHAUS_URL: urlhaus}))
    hits, summary = checker.check(
        ["evil-cdn.example", "cleaned.example", "ok.example"], priority=["https://ok.example/x"]
    )
    assert hits == {"evil-cdn.example": ["URLhaus (malware distribution)"]} and summary.lists == ["URLhaus"]

    down = ThreatChecker(safe_browsing_key="k", urlhaus_key="k", client=web({SAFE_BROWSING_URL: (403, "denied")}))
    hits, summary = down.check([f"h{i}.example" for i in range(45)])
    assert hits == {} and "Google Safe Browsing could not be asked: HTTP 403" in summary.errors
    assert any("URLhaus could not be asked" in e for e in summary.errors) and any(
        "first 40 of 45" in e for e in summary.errors
    )


def test_checker_owns_its_client() -> None:
    checker = ThreatChecker([ThreatList("x", {"a.example"})])
    client = checker.client
    checker.close()
    assert client.is_closed
    checker.close()
