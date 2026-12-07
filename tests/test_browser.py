"""Real renders in headless Chromium, against an in-memory web. Opt-in: uv run pytest -m browser

Needs: uv sync --extra render && uv run playwright install chromium
"""

import pytest

from creative_safety_scanner import ThreatChecker, analyze, scan
from creative_safety_scanner.demo import DEMOS, demo_threats
from creative_safety_scanner.sandbox import render

from .conftest import codes

pytestmark = pytest.mark.browser

JS = (200, "application/javascript", "/* lib */")
GIF = (200, "image/gif", b"GIF89a")


def kinds(trace) -> set[str]:  # type: ignore[no-untyped-def]
    return {e.kind for e in trace.events}


def test_malicious_demo_is_caught_live() -> None:
    report, trace = scan("demo:malicious", live=True)
    assert report.mode == "sandbox" and report.rating == "unsafe" and trace is not None
    assert {
        "auto-redirect",
        "popup-on-load",
        "dialog",
        "insecure-request",
        "private-network-call",
        "permission-request",
        "threat-landing",
    } <= codes(report)
    assert [n.url for n in trace.navigations] == ["https://claim-prize-now.example/win?id=7731"]
    assert [p.phase for p in trace.popups] == ["load", "click"]
    assert all("claim-prize-now" not in r.url for r in trace.requests), "a cancelled navigation is not a request"
    assert set(report.block) == {"claim-prize-now.example", "secure-login-verify.example", "shadyads.example"}


def test_clean_demo_is_clean_live() -> None:
    report, trace = scan("demo:clean", live=True)
    assert report.rating == "safe" and report.findings == [] and trace is not None
    assert len(trace.requests) == 2 and all(r.status == 200 and r.bytes > 0 for r in trace.requests)
    assert report.landing == ["https://www.contoso-travel.example/winter-sun"]


def test_sizes_and_cpu_are_measured() -> None:
    d = DEMOS["heavy"]
    trace = render(d.html, duration_s=3, fake_web=d.web)
    assert sum(r.bytes for r in trace.requests) > 5 * 1024 * 1024
    assert trace.cpu and trace.cpu[-1].task_ms > 1500, "the busy loop shows up as main-thread time"
    report = analyze(trace, threats=ThreatChecker([demo_threats()]))
    assert {"heavy-ad-network", "heavy-ad-cpu-pace"} <= codes(report)


def test_behaviour_hooks() -> None:
    html = """<div id=b style="width:300px;height:250px">ad</div><script>
      Notification.requestPermission(); navigator.clipboard.writeText('x'); navigator.vibrate(100);
      window.onbeforeunload = function () { return 'stay'; };
      history.pushState({}, '', '#1'); history.pushState({}, '', '#2'); history.pushState({}, '', '#3');
      document.write('<span>w</span>');
      confirm('Sure?');
    </script>"""
    trace = render(html, duration_s=1.5, click=False, fake_web={})
    assert {"permission", "clipboard", "vibrate", "exit-trap", "history", "document-write", "dialog"} <= kinds(trace)
    assert next(e for e in trace.events if e.kind == "history").count == 3 and not trace.clicked


def test_click_on_a_plain_link_and_an_app_link() -> None:
    plain = render(
        '<a href="https://www.contoso-travel.example/x" style="display:block;width:300px;height:250px">go</a>',
        duration_s=1,
        fake_web={},
    )
    assert [(n.url, n.phase, n.target) for n in plain.navigations] == [
        ("https://www.contoso-travel.example/x", "click", "frame")
    ]
    store = render(
        '<a href="market://details?id=com.fabrikam.game" style="display:block;width:300px;height:250px">get</a>',
        duration_s=1,
        fake_web={},
    )
    assert [(n.url, n.how) for n in store.navigations if n.phase == "click"] == [
        ("market://details?id=com.fabrikam.game", "link")
    ]
    small = render(
        '<div style="height:20px"></div><a href="https://www.contoso-travel.example/y" target="_blank"><img src="https://cdn.contoso-travel.example/a.gif" width="120" height="40"></a>',
        duration_s=1,
        fake_web={"https://cdn.contoso-travel.example/a.gif": GIF},
    )
    assert [(p.url, p.phase) for p in small.popups] == [("https://www.contoso-travel.example/y", "click")], (
        "the click is aimed at the link"
    )


def test_offline_blocks_everything_and_private_hosts_are_refused() -> None:
    html = '<img src="https://cdn.contoso-travel.example/a.gif"><img src="http://127.0.0.1:9/x.gif"><script src="https://cdn.contoso-travel.example/a.js"></script>'
    trace = render(html, duration_s=1, click=False, offline=True)
    failed = {r.url: r.failed for r in trace.requests}
    assert failed["https://cdn.contoso-travel.example/a.gif"] == "blocked: offline scan"
    assert failed["http://127.0.0.1:9/x.gif"] == "blocked: private network" and trace.offline
    assert all(r.bytes == 0 for r in trace.requests)


def test_url_creative_and_frame_redirect() -> None:
    tag = "https://tags.brightpath-ads.example/t.html"
    web = {
        tag: (
            200,
            "text/html",
            "<script>setTimeout(function(){ location.href='https://tags.brightpath-ads.example/next.html' }, 300)</script>",
        ),
        "https://tags.brightpath-ads.example/next.html": (
            200,
            "text/html",
            "<script src='https://cdn.brightpath-ads.example/a.js'></script>",
        ),
        "https://cdn.brightpath-ads.example/a.js": JS,
    }
    trace = render(tag, kind="url", duration_s=2, click=False, fake_web=web)
    assert trace.source_url == tag and [n.target for n in trace.navigations] == ["frame"]
    assert {r.url for r in trace.requests} == set(web)
    assert "frame-redirect" in codes(analyze(trace))


SOCKETS = """<script>
new WebSocket('wss://feed.tracker.example/live');
new WebSocket('ws://127.0.0.1:9/local');
new WebSocket('ws://printer.local/x');
</script>"""


def test_websockets_do_not_escape_an_offline_scan() -> None:
    trace = render(SOCKETS, fake_web={}, duration_s=1.5, click=False)
    sockets = {r.url: r.failed for r in trace.requests if r.resource_type == "websocket"}
    assert sockets["wss://feed.tracker.example/live"] == "blocked: offline scan"
    assert sockets["ws://127.0.0.1:9/local"] == "blocked: private network"
    assert sockets["ws://printer.local/x"] == "blocked: private network"


def test_websockets_are_reported() -> None:
    report = analyze(render(SOCKETS, fake_web={}, duration_s=1.5, click=False))
    assert {"insecure-websocket", "private-network-call"} <= codes(report)
    assert "tracker.example" in {d.domain for d in report.domains}
