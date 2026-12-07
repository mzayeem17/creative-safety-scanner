import pytest

from creative_safety_scanner import scan_source

from .conftest import codes, run, trace


def static_codes(source: str) -> set[str]:
    return {f.code for f in scan_source(source).findings}


def test_clean_markup_has_no_findings() -> None:
    res = scan_source(
        '<a href="https://www.contoso-travel.example/offer?a=1&amp;b=2"><img src="https://cdn.contoso-travel.example/a.jpg"></a>'
    )
    assert res.findings == []
    assert res.landing == ["https://www.contoso-travel.example/offer?a=1&b=2"]
    assert "https://cdn.contoso-travel.example/a.jpg" in res.urls


@pytest.mark.parametrize(
    ("source", "code"),
    [
        ('<img src="http://pixel.fabrikam-ads.example/i.gif">', "insecure-url-in-source"),
        ("<script>new WebSocket('ws://live.fabrikam-ads.example/s')</script>", "insecure-url-in-source"),
        ("<script>top.location = 'https://x.example/'</script>", "top-navigation-in-source"),
        ("<script>window.top.location.href='https://x.example/'</script>", "top-navigation-in-source"),
        ("<script>parent.location.replace('https://x.example/')</script>", "top-navigation-in-source"),
        ("<script>location.href = 'https://x.example/'</script>", "navigation-in-source"),
        ("<script>window.location.assign('https://x.example/')</script>", "navigation-in-source"),
        ('<meta http-equiv="refresh" content="0;url=https://x.example/">', "meta-refresh"),
        ("<script>var u='market://details?id=com.fabrikam.game'</script>", "app-link-in-source"),
        ("<script>window.open('https://x.example/')</script>", "window-open-in-source"),
        ("<script>alert('You won')</script>", "dialog-in-source"),
        ("<script>navigator.geolocation.getCurrentPosition(f)</script>", "permission-in-source"),
        ("<script>Notification.requestPermission()</script>", "permission-in-source"),
        ('<a href="https://x.example/setup.exe">get</a>', "download-in-source"),
        ('<a download href="https://x.example/file">get</a>', "download-in-source"),
        ("<script>document.getElementById('a').click()</script>", "synthetic-click"),
        ("<script>window.onbeforeunload = function(){return 'stay'}</script>", "exit-trap-in-source"),
        ("<script src='https://x.example/coinhive.min.js'></script>", "miner-in-source"),
        (
            "<script>eval(atob('YQ==')); eval(unescape('%61')); var _0x1a2b3c=String.fromCharCode(97)</script>",
            "obfuscated-code",
        ),
    ],
)
def test_patterns(source: str, code: str) -> None:
    assert code in static_codes(source)


def test_things_that_must_not_match() -> None:
    assert static_codes("<script>if (top.location == self.location) {}; var x = a.location === b;</script>") == set()
    assert static_codes('<svg xmlns="http://www.w3.org/2000/svg"></svg>') == set()
    assert static_codes('<a href="tel:+15550100">call</a><script>var s="sms://+15550100"</script>') == set()
    assert "obfuscated-code" not in static_codes("<script>eval('1')</script>")
    assert "dialog-in-source" not in static_codes("<script>foo.alert('x'); myprompt('x')</script>")


def test_obfuscation_severity_grows_with_density() -> None:
    light = scan_source("<script>" + "eval(atob('x'));" * 2 + "</script>").findings[0]
    dense = scan_source("<script>" + "eval(atob('x'));" * 5 + "</script>").findings[0]
    assert light.severity == "info" and dense.severity == "warning" and dense.assumption and dense.source == "static"


def test_click_tag_variables_are_landing_urls() -> None:
    res = scan_source(
        "<script>var clickTag = 'https://www.contoso-travel.example/a'; var clickTAG2=\"https://www.contoso-travel.example/b\";</script>"
    )
    assert res.landing == ["https://www.contoso-travel.example/a", "https://www.contoso-travel.example/b"]


def test_static_only_report() -> None:
    src = "<a href='https://bad-landing.example/x'>go</a><script>top.location='https://bad-landing.example/y'</script>"
    r = run(None, static=scan_source(src), name="s.html")
    assert r.mode == "static" and r.rating == "unsafe" and {"top-navigation-in-source", "threat-landing"} <= codes(r)
    assert "bad-landing.example" in r.block and any("Source-only scan" in n for n in r.notes)
    safe = run(None, static=scan_source("<a href='https://www.contoso-travel.example/'>go</a>"))
    assert safe.verdict.startswith("Looks safe: 1 domain named in the source") and "source-only" in safe.verdict


def test_sandbox_findings_replace_or_soften_static_ones() -> None:
    src = (
        "<img src='http://p.fabrikam-ads.example/i.gif'><script>window.open('https://x.example/');"
        "setTimeout(function(){top.location='https://tds.fabrikam-ads.example/'}, 99999)</script>"
    )
    st = scan_source(src)
    assert {"insecure-url-in-source", "window-open-in-source", "top-navigation-in-source"} <= {
        f.code for f in st.findings
    }
    quiet = run(trace(clicked=False), static=st)
    f = next(f for f in quiet.findings if f.code == "top-navigation-in-source")
    assert f.severity == "warning" and "did not run in the 8 s scan" in f.message
    # window.open is settled by the run; the http URL was not requested, so the source finding stays.
    assert "window-open-in-source" not in codes(quiet) and "insecure-url-in-source" in codes(quiet)
    from .conftest import nav, req

    seen = run(
        trace(
            clicked=False,
            navigations=[nav("https://tds.fabrikam-ads.example/")],
            requests=[req("http://p.fabrikam-ads.example/i.gif")],
        ),
        static=st,
    )
    assert "top-navigation-in-source" not in codes(seen) and "insecure-url-in-source" not in codes(seen)
    assert {"auto-redirect", "insecure-request"} <= codes(seen)
