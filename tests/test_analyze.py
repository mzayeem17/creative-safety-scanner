"""One test per finding the sandbox can raise, each from a small hand-built recording."""

from creative_safety_scanner.analyze import click_urls, cpu_peak

from .conftest import codes, cpu, event, nav, popup, req, run, trace

CLICK = "https://click.brightpath-ads.example/c?x=1"
LAND = "https://www.contoso-travel.example/offer"
GOOD = popup(CLICK, "click")


def test_quiet_creative_is_safe() -> None:
    r = run(
        trace(requests=[req("https://cdn.contoso-travel.example/a.jpg")], popups=[GOOD], chains={CLICK: [CLICK, LAND]})
    )
    assert r.rating == "safe" and r.ok and r.findings == [] and r.block == {}
    assert r.verdict.startswith("Looks safe: 1 request to 2 domains")
    assert r.landing == [LAND] and r.paths[0].followed and not r.paths[0].forced
    roles = {d.domain: d.roles for d in r.domains}
    assert roles == {"contoso-travel.example": ["call", "landing"], "brightpath-ads.example": ["click tracker"]}
    assert r.threats.checked == 3 and r.threats.hits == 0


def test_auto_redirect_blocks_the_whole_chain() -> None:
    first, second = "https://tds.fabrikam-ads.example/go", "https://bad-landing.example/win"
    r = run(trace(navigations=[nav(first, at_ms=1500)], chains={first: [first, second]}, clicked=False))
    assert {"auto-redirect", "threat-landing"} <= codes(r) and r.rating == "unsafe" and not r.ok
    assert set(r.block) == {"fabrikam-ads.example", "bad-landing.example"}
    assert "forced redirect" in r.block["fabrikam-ads.example"] and "threat list" in r.block["bad-landing.example"]
    assert r.paths[0].forced and "1.5 s after loading" in r.findings[0].message
    assert r.verdict.startswith("Unsafe: 2 errors") and "Block:" in r.verdict


def test_app_redirect_and_blocked_top_navigation() -> None:
    r = run(trace(navigations=[nav("market://details?id=com.fabrikam.game", how="link")], clicked=False))
    assert "app-redirect" in codes(r) and r.rating == "unsafe"
    assert any("no landing or redirect domain" in n for n in r.notes) and r.block == {}
    blocked = run(
        trace(navigations=[nav("https://tds.fabrikam-ads.example/x", how="blocked-by-browser")], clicked=False)
    )
    assert "blocked-top-navigation" in codes(blocked) and "fabrikam-ads.example" in blocked.block


def test_frame_redirect_is_only_info() -> None:
    r = run(trace(navigations=[nav("https://ads.brightpath-ads.example/next", target="frame")], popups=[GOOD]))
    assert "frame-redirect" in codes(r) and r.rating == "safe"


def test_popup_on_load_and_dialogs() -> None:
    r = run(trace(popups=[popup("https://prize.fabrikam-ads.example/spin")], clicked=False))
    assert "popup-on-load" in codes(r) and "fabrikam-ads.example" in r.block
    loud = run(trace(events=[event("dialog", "alert: You won", count=2)], clicked=False))
    f = next(f for f in loud.findings if f.code == "dialog")
    assert f.severity == "error" and "2 browser dialogs" in f.message
    late = run(trace(events=[event("dialog", "confirm: Leave?", phase="click")], popups=[GOOD]))
    assert next(f for f in late.findings if f.code == "dialog").severity == "warning"


def test_click_patterns() -> None:
    two = run(trace(popups=[GOOD, popup("https://other.fabrikam-ads.example/", "click")]))
    assert "multiple-windows-on-click" in codes(two)
    under = run(trace(popups=[GOOD], navigations=[nav("https://under.fabrikam-ads.example/", phase="click")]))
    assert "popunder-pattern" in codes(under)
    none = run(trace())
    assert "no-landing" in codes(none) and none.rating == "safe"
    assert "no-landing" not in codes(run(trace(clicked=False)))
    http = run(trace(popups=[popup("http://www.contoso-travel.example/", "click")]))
    assert "insecure-landing" in codes(http) and http.rating == "review"
    app = run(trace(navigations=[nav("market://details?id=x", phase="click", how="link")]))
    assert app.landing == ["market://details?id=x"] and "no-landing" not in codes(app)


def test_unfollowed_click_url_is_flagged_in_the_block_reason() -> None:
    r = run(trace(popups=[popup("https://prize.fabrikam-ads.example/a"), GOOD]))
    assert "not followed" in r.block["brightpath-ads.example"] and "click tracker" in r.block["brightpath-ads.example"]


def test_heavy_ad_network() -> None:
    big = run(
        trace(requests=[req("https://media.northwind-video.example/v.mp4", bytes=5 * 1024 * 1024)], popups=[GOOD])
    )
    assert "heavy-ad-network" in codes(big) and big.rating == "fails" and not big.ok and big.block == {}
    assert big.verdict.startswith("Fails checks") and "5.0 MB" in big.findings[0].message
    half = run(
        trace(requests=[req("https://media.northwind-video.example/v.mp4", bytes=3 * 1024 * 1024)], popups=[GOOD])
    )
    assert "network-heavy" in codes(half) and half.rating == "review"
    many = run(trace(requests=[req(f"https://t{i}.brightpath-ads.example/p") for i in range(101)], popups=[GOOD]))
    assert "many-requests" in codes(many)


def test_heavy_ad_cpu() -> None:
    peak = run(
        trace(
            duration_ms=40_000,
            cpu=cpu((10_000, 1000), (20_000, 9000), (30_000, 17_500), (40_000, 18_000)),
            popups=[GOOD],
        )
    )
    assert "heavy-ad-cpu-peak" in codes(peak) and peak.totals.cpu_peak_30s_ms == 17_500
    total = run(trace(duration_ms=120_000, cpu=cpu(*[(i * 10_000, i * 5200) for i in range(1, 13)]), popups=[GOOD]))
    assert "heavy-ad-cpu-total" in codes(total)
    pace = run(trace(cpu=cpu((4000, 2500), (8000, 5000)), popups=[GOOD]))
    f = next(f for f in pace.findings if f.code == "heavy-ad-cpu-pace")
    assert f.severity == "warning" and f.assumption and "62%" in f.message
    calm = run(trace(cpu=cpu((4000, 200), (8000, 300)), popups=[GOOD]))
    assert not codes(calm) & {"heavy-ad-cpu-pace", "heavy-ad-cpu-peak", "heavy-ad-cpu-total"}


def test_cpu_peak_window() -> None:
    t = trace(cpu=cpu((1000, 100), (31_000, 400), (61_000, 20_000), (62_000, 20_100)))
    assert cpu_peak(t) == 19_600 and cpu_peak(t, 1000) == 100 and cpu_peak(trace()) is None


def test_insecure_calls() -> None:
    r = run(
        trace(
            requests=[
                req("https://cdn.brightpath-ads.example/a.js"),
                req(
                    "http://pixel.fabrikam-ads.example/i.gif", redirected_from="https://cdn.brightpath-ads.example/a.js"
                ),
                req("ws://live.fabrikam-ads.example/socket"),
            ],
            events=[event("mixed-content", "http://other.fabrikam-ads.example/x.js")],
            popups=[GOOD],
        )
    )
    assert {"insecure-request", "insecure-websocket"} <= codes(r) and r.rating == "fails"
    f = next(f for f in r.findings if f.code == "insecure-request")
    assert "2 calls" in f.message and "through a redirect from" in f.message
    assert next(d for d in r.domains if d.domain == "fabrikam-ads.example").insecure


def test_private_network_tls_download_and_failures() -> None:
    r = run(
        trace(
            requests=[
                req("http://192.168.1.1/admin", failed="blocked: private network", status=None, bytes=0),
                req("https://expired.fabrikam-ads.example/a.js", failed="net::ERR_CERT_DATE_INVALID", status=None),
                req("https://dl.fabrikam-ads.example/setup.exe?x=1"),
                req("https://cdn.brightpath-ads.example/gone.js", status=404),
                req("https://cdn.brightpath-ads.example/reset.js", failed="net::ERR_CONNECTION_RESET", status=None),
            ],
            popups=[GOOD],
        )
    )
    assert {"private-network-call", "tls-error", "download-attempt", "failed-requests"} <= codes(r)
    assert "insecure-request" not in codes(r) and r.rating == "unsafe"
    assert "2 calls failed" in next(f for f in r.findings if f.code == "failed-requests").message
    apk = run(
        trace(
            requests=[req("https://x.fabrikam-ads.example/get", mime="application/vnd.android.package-archive")],
            popups=[GOOD],
        )
    )
    binary = run(
        trace(
            requests=[
                req("https://x.fabrikam-ads.example/f", mime="application/octet-stream", resource_type="document")
            ],
            popups=[GOOD],
        )
    )
    evt = run(trace(events=[event("download", "https://x.fabrikam-ads.example/app.dmg")], popups=[GOOD]))
    assert all("download-attempt" in codes(x) for x in (apk, binary, evt))
    font = run(
        trace(
            requests=[
                req("https://x.brightpath-ads.example/f.woff", mime="application/octet-stream", resource_type="font")
            ],
            popups=[GOOD],
        )
    )
    assert "download-attempt" not in codes(font)


def test_behaviour_events() -> None:
    r = run(
        trace(
            duration_ms=8000,
            cpu=cpu((8000, 6000)),
            events=[
                event("permission", "geolocation"),
                event("permission", "notifications"),
                event("clipboard", "write"),
                event("vibrate", "vibrate"),
                event("audio", "https://cdn.fabrikam-ads.example/jingle.mp3"),
                event("exit-trap", "onbeforeunload"),
                event("history", "pushState", count=5),
                event("wasm", "WebAssembly.instantiate"),
                event("worker", "blob:x"),
                event("document-write", "document.write", count=3),
            ],
            popups=[GOOD],
        )
    )
    assert {
        "permission-request",
        "clipboard-access",
        "vibrate",
        "auto-audio",
        "exit-trap",
        "history-hijack",
        "mining-hint",
        "document-write",
        "heavy-ad-cpu-pace",
    } <= codes(r)
    assert "geolocation, notifications" in next(f for f in r.findings if f.code == "permission-request").message
    quiet = run(
        trace(
            events=[
                event("history", "pushState", count=2),
                event("audio", "x", phase="click"),
                event("wasm"),
                event("worker"),
            ],
            popups=[GOOD],
        )
    )
    assert not codes(quiet) & {"history-hijack", "auto-audio", "mining-hint"}


def test_threat_hit_on_a_call_domain() -> None:
    r = run(
        trace(requests=[req("https://static.evil-cdn.example/lib.js")], popups=[GOOD], chains={CLICK: [CLICK, LAND]})
    )
    f = next(f for f in r.findings if f.code == "threat-call")
    assert f.source == "lists" and "loads content from it" in f.message
    assert r.rating == "unsafe" and "threat list" in r.block["evil-cdn.example"]
    # The advertiser behind a creative that loads from a listed host goes on the list too, with the reason.
    assert r.block["contoso-travel.example"] == "landing page of an unsafe creative (threat call)"
    assert r.domains[0].domain == "evil-cdn.example" and r.domains[0].threats == ["test list"]


def test_no_lists_is_said() -> None:
    r = run(trace(popups=[GOOD]), threats=None)
    assert "threats-not-checked" in codes(r) and r.rating == "safe" and r.threats.lists == []


def test_notes_for_offline_and_recorded_modes() -> None:
    r = run(trace(offline=True, notes=["The test page did not load: x"], popups=[GOOD]), recorded=True)
    assert (
        r.mode == "recorded"
        and any("Offline scan" in n for n in r.notes)
        and "The test page did not load: x" in r.notes
    )
    assert any("not opened" in n for n in r.notes)


def test_click_urls_lists_what_to_follow() -> None:
    t = trace(
        popups=[GOOD, popup("about:blank")],
        navigations=[nav("https://a.example/x"), nav("market://x"), nav("https://f.example/", target="frame")],
    )
    assert click_urls(t) == [CLICK, "https://a.example/x"]


def test_source_url_is_listed_as_a_domain() -> None:
    r = run(trace(kind="url", source_url="https://tags.brightpath-ads.example/t.html", popups=[GOOD]))
    assert "source" in next(d for d in r.domains if d.domain == "brightpath-ads.example").roles


def test_offline_and_unchecked_scans_say_so() -> None:
    t = trace(
        requests=[req("https://cdn.contoso-travel.example/a.js", failed="blocked: offline scan")],
        offline=True,
        clicked=True,
    )
    report = run(t, threats=None)
    assert report.rating == "safe" and "Offline scan: nothing was loaded" in report.verdict
    assert not any("checked against the lists" in n for n in report.notes)
