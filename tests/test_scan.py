from pathlib import Path

import pytest

from creative_safety_scanner import ThreatChecker, load_creative, scan
from creative_safety_scanner.demo import DEMOS, demo, demo_threats, demo_trace
from creative_safety_scanner.sandbox import _blocked_target, _insecure_url, is_private_host, wrap_creative
from creative_safety_scanner.scan import Creative

from .conftest import BAD, codes, web


def test_load_creative_kinds(tmp_path: Path) -> None:
    assert load_creative("demo:clean").demo == "clean" and load_creative("demo:").demo == "malicious"
    url = load_creative(" https://tags.brightpath-ads.example/t.html?x=1 ")
    assert url.kind == "url" and url.name == "tags.brightpath-ads.example"
    assert load_creative("<script src='https://x.example/a.js'></script>").kind == "tag"
    assert load_creative("<!DOCTYPE html><html></html>").kind == "html"
    assert load_creative("var a = 1;\nvar b = 2;").kind == "tag"
    page, tag, js, saved = (tmp_path / n for n in ("p.html", "t.html", "t.js", "x.trace.json"))
    page.write_text("<html><body>x</body></html>")
    tag.write_text("<div>x</div>")
    js.write_text("document.write('x')")
    saved.write_text(demo_trace("clean").model_dump_json())
    assert load_creative(str(page)).kind == "html" and load_creative(str(tag)).kind == "tag"
    wrapped = load_creative(str(js))
    assert wrapped.kind == "tag" and wrapped.source.startswith("<script>") and wrapped.name == "t.js"
    assert load_creative(str(saved)).kind == "trace"
    for bad in ("", "   ", "missing.html"):
        with pytest.raises(ValueError):
            load_creative(bad)
    huge = tmp_path / "huge.html"
    huge.write_bytes(b"x" * (5 * 1024 * 1024 + 1))
    with pytest.raises(ValueError, match="larger than 5 MB"):
        load_creative(str(huge))
    with pytest.raises(ValueError, match="Unknown demo"):
        load_creative("demo:nope")


def test_demo_scans_use_the_recordings() -> None:
    bad, trace = scan("demo:malicious")
    assert (
        bad.mode == "recorded" and bad.rating == "unsafe" and trace is not None and trace.browser.startswith("Chromium")
    )
    assert {
        "auto-redirect",
        "popup-on-load",
        "dialog",
        "insecure-request",
        "private-network-call",
        "permission-request",
        "threat-landing",
        "obfuscated-code",
    } == codes(bad)
    assert set(bad.block) == {"claim-prize-now.example", "secure-login-verify.example", "shadyads.example"}
    assert "brightpath-ads.example" not in bad.block and "Demo mode" in bad.notes[0]
    assert bad.landing == ["https://claim-prize-now.example/landing"] and len(bad.paths) == 3
    heavy, _ = scan("demo:heavy")
    assert heavy.rating == "fails" and codes(heavy) == {"heavy-ad-network", "heavy-ad-cpu-peak"} and heavy.block == {}
    clean, _ = scan("demo:clean")
    assert (
        clean.rating == "safe"
        and clean.findings == []
        and clean.landing == ["https://www.contoso-travel.example/winter-sun"]
    )
    assert set(DEMOS) == {"malicious", "heavy", "clean"} and demo_threats().match("x.shadyads.example")
    with pytest.raises(ValueError):
        demo("nope")


def test_static_only_scan_of_a_demo_and_a_file(tmp_path: Path) -> None:
    r, trace = scan("demo:malicious", static_only=True)
    assert trace is None and r.mode == "static" and r.rating == "unsafe"
    assert {
        "insecure-url-in-source",
        "window-open-in-source",
        "dialog-in-source",
        "permission-in-source",
        "threat-landing",
    } <= codes(r)
    # The click chain is still followed, so the advertiser behind the tracker is found.
    assert r.landing == ["https://claim-prize-now.example/landing"] and "claim-prize-now.example" in r.block
    f = tmp_path / "ad.html"
    f.write_text(
        "<a href='https://click.brightpath-ads.example/c'><img src='https://cdn.contoso-travel.example/a.jpg'></a>"
    )
    client = web({"https://click.brightpath-ads.example/c": "https://bad-landing.example/x"})
    r, _ = scan(str(f), static_only=True, http=client, threats=ThreatChecker([BAD]))
    assert r.landing == ["https://bad-landing.example/x"] and "threat-landing" in codes(r) and not client.is_closed
    r, _ = scan(str(f), static_only=True, follow=False, threats=ThreatChecker([BAD]))
    assert r.landing == ["https://click.brightpath-ads.example/c"] and r.rating == "safe" and not r.paths[0].followed


def test_static_scan_of_a_url() -> None:
    tag = "https://tags.fabrikam-ads.example/t.html"
    client = web({tag: (200, "<script>top.location='https://bad-landing.example/'</script>")})
    r, _ = scan(tag, static_only=True, http=client)
    assert r.mode == "static" and "top-navigation-in-source" in codes(r) and r.name == "tags.fabrikam-ads.example"
    for missing in ("https://tags.fabrikam-ads.example/gone.html", "http://127.0.0.1/t.html"):
        with pytest.raises(ValueError, match="could not be fetched"):
            scan(missing, static_only=True, http=client)
    with pytest.raises(ValueError, match="could not be fetched"):
        scan(tag, static_only=True, offline=True, http=client)


def test_saved_trace_is_reanalysed(tmp_path: Path) -> None:
    f = tmp_path / "x.trace.json"
    f.write_text(demo_trace("malicious").model_dump_json())
    r, trace = scan(str(f), threats=ThreatChecker([demo_threats()]))
    assert r.mode == "recorded" and r.rating == "unsafe" and r.name == "demo:malicious" and trace is not None
    f.write_text('{"requests": "nope"}')
    with pytest.raises(ValueError, match="not a saved trace"):
        scan(str(f))


def test_sandbox_helpers() -> None:
    for host in (
        "localhost",
        "127.0.0.1",
        "10.1.2.3",
        "192.168.0.1",
        "169.254.169.254",
        "[::1]",
        "printer.local",
        "db.internal",
        "0.0.0.0",
    ):
        assert is_private_host(host), host
    for host in ("example.com", "8.8.8.8", "cdn.contoso-travel.example"):
        assert not is_private_host(host), host
    assert wrap_creative("<div>x</div>").startswith("<!doctype html>") and "<div>x</div>" in wrap_creative(
        "<div>x</div>"
    )
    assert wrap_creative("  <!DOCTYPE html><html></html>") == "  <!DOCTYPE html><html></html>"
    msg = "Unsafe attempt to initiate navigation for frame with origin 'https://publisher-sandbox.test' from frame with URL 'https://tds.fabrikam-ads.example/x'."
    assert _blocked_target(msg) == "https://tds.fabrikam-ads.example/x" and _blocked_target("no url here") == "unknown"
    mixed = "Mixed Content: The page at 'https://publisher-sandbox.test/' was loaded over HTTPS, but requested an insecure element 'http://p.example/i.gif'."
    assert _insecure_url(mixed) == "http://p.example/i.gif" and _insecure_url("nothing") == ""


def test_empty_binary_and_markup_free_creatives_are_not_called_safe(tmp_path: Path) -> None:
    empty = tmp_path / "empty.html"
    empty.write_text(" \n")
    with pytest.raises(ValueError, match="is empty"):
        scan(str(empty), static_only=True)
    blob = tmp_path / "blob.html"
    blob.write_bytes(bytes(range(128, 256)) * 8 + b"<a>")
    with pytest.raises(ValueError, match="binary file"):
        scan(str(blob), static_only=True)
    with pytest.raises(ValueError, match="no markup"):
        scan(Creative(name="words", kind="html", source="just some words"), static_only=True)
