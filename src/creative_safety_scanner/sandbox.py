"""Render a creative in a headless Chromium and record what it does.

The creative runs in a fresh, throw-away browser profile inside a same-origin ("friendly") iframe on a blank
test page, the way an ad server delivers a display creative. Nothing it tries is allowed to leave the box:
navigations of the page are recorded and cancelled, `window.open` is recorded and returns nothing, dialogs are
dismissed, downloads are refused, permission prompts are denied, and calls to private networks are blocked.

Playwright is an optional dependency (the `render` extra), imported only when a render is asked for.
"""

from __future__ import annotations

import asyncio
import contextlib
import time
from collections.abc import Mapping
from typing import Any
from urllib.parse import urlsplit

from creative_safety_scanner.models import CpuSample, Event, InputKind, Navigation, Phase, Popup, Request, Trace
from creative_safety_scanner.netguard import blocked_reason, is_public_ip

#: The pretend publisher page. `.test` never resolves, and every request to it is answered from memory.
ORIGIN = "https://publisher-sandbox.test"
PAGE_URL = f"{ORIGIN}/"
CREATIVE_URL = f"{ORIGIN}/creative.html"
MAX_REQUESTS = 2000
MAX_EVENTS = 500

#: url -> (status, content type, body). Used by the demo and the tests so no real host is contacted.
FakeWeb = Mapping[str, tuple[int, str, bytes | str]]


class SandboxError(RuntimeError):
    """The sandbox could not run (no browser installed, or it would not start)."""


_PAGE = """<!doctype html><html><head><meta charset="utf-8"><title>creative sandbox</title>
<style>html,body{{margin:0;background:#fff}}iframe{{border:0;display:block}}</style></head>
<body><iframe id="ad" src="{src}" width="{w}" height="{h}" scrolling="no"
 allow="autoplay"></iframe></body></html>"""

_WRAP = """<!doctype html><html><head><meta charset="utf-8"><style>html,body{{margin:0}}</style></head>
<body>{body}</body></html>"""

# Runs in every frame before any creative code. It reports through a binding and never throws.
_HOOKS = r"""
(() => {
  if (window.__cssHooked) return; window.__cssHooked = true;
  const say = (kind, detail) => { try { window.__cssReport(kind, String(detail ?? '').slice(0, 500)); } catch (e) {} };
  const wrap = (obj, name, kind, result, describe) => {
    try {
      const orig = obj && obj[name];
      if (typeof orig !== 'function') return;
      obj[name] = function (...args) {
        say(kind, describe ? describe(args) : name);
        return result === undefined ? orig.apply(this, args) : result(args);
      };
    } catch (e) {}
  };
  wrap(window, 'open', 'popup', () => null, (a) => a[0] || 'about:blank');
  const denied = () => Promise.reject(new DOMException('denied by the sandbox', 'NotAllowedError'));
  try { wrap(navigator.geolocation, 'getCurrentPosition', 'permission', () => undefined, () => 'geolocation'); } catch (e) {}
  try { wrap(navigator.geolocation, 'watchPosition', 'permission', () => 0, () => 'geolocation'); } catch (e) {}
  try { wrap(window.Notification, 'requestPermission', 'permission', () => Promise.resolve('denied'), () => 'notifications'); } catch (e) {}
  try { wrap(navigator.mediaDevices, 'getUserMedia', 'permission', denied, (a) => (a[0] && a[0].video ? 'camera' : 'microphone')); } catch (e) {}
  try { wrap(navigator.mediaDevices, 'getDisplayMedia', 'permission', denied, () => 'screen capture'); } catch (e) {}
  try { wrap(navigator.clipboard, 'readText', 'clipboard', denied, () => 'read'); } catch (e) {}
  try { wrap(navigator.clipboard, 'writeText', 'clipboard', () => Promise.resolve(), () => 'write'); } catch (e) {}
  try { wrap(navigator, 'vibrate', 'vibrate', () => false, () => 'vibrate'); } catch (e) {}
  try { wrap(Document.prototype, 'write', 'document-write', undefined, () => 'document.write'); } catch (e) {}
  try { wrap(History.prototype, 'pushState', 'history', undefined, () => 'pushState'); } catch (e) {}
  try { wrap(WebAssembly, 'instantiate', 'wasm', undefined, () => 'WebAssembly.instantiate'); } catch (e) {}
  try { wrap(WebAssembly, 'instantiateStreaming', 'wasm', undefined, () => 'WebAssembly.instantiateStreaming'); } catch (e) {}
  try {
    const W = window.Worker;
    if (W) window.Worker = new Proxy(W, { construct(t, a) { say('worker', a[0]); return new t(...a); } });
  } catch (e) {}
  try {
    const play = HTMLMediaElement.prototype.play;
    HTMLMediaElement.prototype.play = function () {
      if (!this.muted && this.volume > 0) say('audio', this.currentSrc || this.src || this.tagName);
      return play.apply(this, arguments);
    };
  } catch (e) {}
  try {
    const add = window.addEventListener;
    window.addEventListener = function (type, ...rest) {
      if (type === 'beforeunload') say('exit-trap', 'beforeunload listener');
      return add.call(this, type, ...rest);
    };
    Object.defineProperty(window, 'onbeforeunload', { set() { say('exit-trap', 'onbeforeunload'); }, get() { return null; }, configurable: true });
  } catch (e) {}
  // Links that leave by a custom scheme (app stores, phone, SMS) never reach the network layer.
  try {
    document.addEventListener('click', (e) => {
      const a = e.target && e.target.closest && e.target.closest('a[href]');
      if (a) say('link-click', a.href + (a.hasAttribute('download') ? ' [download]' : ''));
    }, true);
  } catch (e) {}
})();
"""


# Where to click inside the creative: the middle of the first visible link, else of the largest visible element.
_CLICK_TARGET = r"""
(() => {
  const vw = window.innerWidth, vh = window.innerHeight;
  const box = (el) => {
    const r = el.getBoundingClientRect();
    const w = Math.min(r.right, vw) - Math.max(r.left, 0), h = Math.min(r.bottom, vh) - Math.max(r.top, 0);
    return w > 4 && h > 4 ? { x: Math.max(r.left, 0) + w / 2, y: Math.max(r.top, 0) + h / 2, area: w * h } : null;
  };
  const best = (list) => list.map(box).filter(Boolean).sort((a, b) => b.area - a.area)[0] || null;
  return best([...document.querySelectorAll('a[href], button, [onclick], [role=button]')])
      || best([...document.querySelectorAll('img, canvas, video, svg, div')]);
})()
"""


def is_private_host(host: str) -> bool:
    """True for localhost, local-network names and private, loopback, link-local or reserved addresses."""
    h = host.strip("[]").lower().rstrip(".")
    return blocked_reason(f"http://[{h}]/" if ":" in h else f"http://{h}/", resolve=None) is not None


def _host(url: str) -> str:
    try:
        return (urlsplit(url).hostname or "").lower()
    except ValueError:
        return ""


def wrap_creative(source: str) -> str:
    """A tag or HTML fragment as a full document. A full document is left alone."""
    head = source.lstrip()[:200].lower()
    return source if head.startswith(("<!doctype", "<html")) else _WRAP.format(body=source)


CHROMIUM_HINT = (
    "Download it once with: playwright install chromium "
    "(with uvx: uvx --from 'creative-safety-scanner[render]' playwright install chromium; "
    "from a clone: uv run playwright install chromium)"
)
DRIVER_HINT = (
    "Rendering needs the browser driver, an optional extra. Install it with: "
    "pip install 'creative-safety-scanner[render]' (or: uv tool install 'creative-safety-scanner[render]'; "
    "from a clone: uv sync --extra render). Then download Chromium. " + CHROMIUM_HINT
)


async def render_async(
    source: str,
    *,
    kind: InputKind = "html",
    name: str = "",
    duration_s: float = 8.0,
    click: bool = True,
    offline: bool = False,
    allow_private: bool = False,
    width: int = 300,
    height: int = 250,
    fake_web: FakeWeb | None = None,
) -> Trace:
    """Run a creative and return what it did.

    source: the creative's HTML or tag, or its URL when kind is "url". duration_s: how long to watch before the
    click. click: click the middle of the creative afterwards, to find the landing page (the navigation is
    recorded and cancelled, so the landing page itself is never loaded). offline: let no request out at all.
    """
    try:
        from playwright.async_api import Error as PlaywrightError
        from playwright.async_api import async_playwright
    except ImportError as exc:  # pragma: no cover - depends on the install
        raise SandboxError(DRIVER_HINT) from exc

    trace = Trace(name=name, kind=kind, offline=offline, source_bytes=len(source.encode("utf-8", "replace")))
    if kind == "url":
        trace.source_url = source
    frame_src = source if kind == "url" else CREATIVE_URL
    page_html = _PAGE.format(src=frame_src.replace('"', "%22"), w=width, h=height)
    creative_html = "" if kind == "url" else wrap_creative(source)
    fake = dict(fake_web or {})
    state: dict[str, Any] = {
        "t0": time.monotonic(),
        "phase": "load",
        "ready": False,
        "cancelled": set(),
        "framed": kind != "url",  # an HTML creative is served by the harness, so its first load never gets here
    }
    by_request: dict[Any, Request] = {}
    real_network = not offline and fake_web is None
    looked_up: dict[str, bool] = {}

    def now() -> float:
        return float(round((time.monotonic() - state["t0"]) * 1000, 1))

    def phase() -> Phase:
        return "click" if state["phase"] == "click" else "load"

    def event(kind_: str, detail: str) -> None:
        for e in trace.events:
            if e.kind == kind_ and e.detail == detail and e.phase == phase():
                e.count += 1
                return
        if len(trace.events) < MAX_EVENTS:
            trace.events.append(Event(kind=kind_, detail=detail, at_ms=now(), phase=phase()))

    async with async_playwright() as pw:
        try:
            # Mixed content is let through so that an http:// call shows up as what the creative asked for.
            # On a real https page Chrome blocks it or rewrites it to https; the report says so.
            browser = await pw.chromium.launch(
                headless=True,
                args=["--allow-running-insecure-content", "--disable-features=AutoupgradeMixedContent,HttpsUpgrades"],
            )
        except PlaywrightError as exc:
            raise SandboxError(f"Chromium would not start ({str(exc).splitlines()[0]}). {CHROMIUM_HINT}") from exc
        try:
            trace.browser = f"Chromium {browser.version} (headless)"
            context = await browser.new_context(
                viewport={"width": max(width, 400), "height": max(height, 300)},
                accept_downloads=False,
                service_workers="block",
                permissions=[],
                ignore_https_errors=False,
            )

            async def report(source_: Any, kind_: str, detail: str) -> None:
                if kind_ == "popup":
                    trace.popups.append(Popup(url=str(detail), at_ms=now(), phase=phase()))
                elif kind_ == "link-click":
                    url = str(detail).split(" [download]")[0]
                    scheme = urlsplit(url).scheme.lower()
                    if str(detail).endswith("[download]"):
                        event("download", url)
                    elif scheme and scheme not in ("http", "https", "about", "javascript", "data", "blob"):
                        trace.navigations.append(
                            Navigation(url=url, at_ms=now(), phase=phase(), target="top", how="link")
                        )
                else:
                    event(str(kind_), str(detail))

            await context.expose_binding("__cssReport", report)
            await context.add_init_script(_HOOKS)

            async def route(route_: Any) -> None:
                req = route_.request
                url = req.url
                if url == PAGE_URL:
                    await route_.fulfill(status=200, content_type="text/html", body=page_html)
                    return
                if url == CREATIVE_URL and kind != "url":
                    await route_.fulfill(status=200, content_type="text/html", body=creative_html)
                    return
                try:
                    main = req.frame == page.main_frame
                    foreign = req.frame.page is not page
                except PlaywrightError:
                    # Playwright has no frame yet for the first navigation of a window that is just opening.
                    main, foreign = False, req.is_navigation_request()
                if foreign:
                    # A window the click opened (a target=_blank link). Record where it was going; load nothing.
                    if req.is_navigation_request():
                        trace.popups.append(Popup(url=url, at_ms=now(), phase=phase()))
                    state["cancelled"].add(req)
                    await route_.abort("aborted")
                    return
                if req.is_navigation_request() and main and state["ready"]:
                    trace.navigations.append(Navigation(url=url, at_ms=now(), phase=phase(), target="top"))
                    state["cancelled"].add(req)
                    await route_.abort("aborted")
                    return
                if req.is_navigation_request() and not main and state["ready"]:
                    if not state["framed"]:
                        # The creative's own first load (a tag URL may be written differently from how it is requested).
                        state["framed"] = True
                    elif url != frame_src:
                        trace.navigations.append(Navigation(url=url, at_ms=now(), phase=phase(), target="frame"))
                if not allow_private and await private_target(url):
                    by_request[req] = _new_request(req, "blocked: private network")
                    await route_.abort("blockedbyclient")
                    return
                hit = fake.get(url) or fake.get(url.split("?", 1)[0])
                if hit is not None:
                    await route_.fulfill(status=hit[0], content_type=hit[1], body=hit[2])
                    return
                if offline or fake_web is not None:
                    by_request[req] = _new_request(req, "blocked: offline scan")
                    await route_.abort("blockedbyclient")
                    return
                await route_.continue_()

            async def private_target(url: str) -> bool:
                """Is this URL on the local machine or network? Host names are looked up, once each."""
                host = _host(url)
                if is_private_host(host):
                    return True
                if not real_network or not host or host in looked_up:
                    return looked_up.get(host, False)
                try:
                    infos = await asyncio.get_running_loop().getaddrinfo(host, None)
                    looked_up[host] = any(not is_public_ip(str(info[4][0])) for info in infos)
                except (OSError, UnicodeError):
                    looked_up[host] = False  # does not resolve, so it reaches nothing
                return looked_up[host]

            async def route_socket(ws: Any) -> None:
                # WebSockets do not pass through `route`, so without this they would slip past the
                # offline switch and the private-network block, and would not be in the report at all.
                url = str(ws.url)
                if len(by_request) >= MAX_REQUESTS:
                    await ws.close(code=1008, reason="blocked")
                    return
                rec = Request(url=url, method="GET", resource_type="websocket", at_ms=now(), phase=phase())
                by_request[ws] = rec
                if not allow_private and await private_target(url):
                    rec.failed = "blocked: private network"
                elif not real_network:
                    rec.failed = "blocked: offline scan"
                if rec.failed:
                    await ws.close(code=1008, reason="blocked")
                    return
                ws.connect_to_server()

            def _new_request(req: Any, failed: str | None = None) -> Request:
                prev = req.redirected_from
                return Request(
                    url=req.url,
                    method=req.method,
                    resource_type=req.resource_type,
                    at_ms=now(),
                    phase=phase(),
                    failed=failed,
                    redirected_from=prev.url if prev is not None else None,
                )

            def on_request(req: Any) -> None:
                if req.url in (PAGE_URL,) or (req.url == CREATIVE_URL and kind != "url"):
                    return
                if req.url.startswith(("data:", "blob:", "about:")) or len(by_request) >= MAX_REQUESTS:
                    return
                by_request.setdefault(req, _new_request(req))

            async def on_finished(req: Any) -> None:
                rec = by_request.get(req)
                if rec is None:
                    return
                try:
                    sizes = await req.sizes()
                    rec.bytes = int(sizes.get("responseBodySize", 0)) + int(sizes.get("responseHeadersSize", 0))
                    res = await req.response()
                    if res is not None:
                        rec.status = res.status
                        rec.mime = (res.headers.get("content-type") or "").split(";")[0].strip() or None
                except PlaywrightError:
                    pass

            def on_failed(req: Any) -> None:
                rec = by_request.get(req)
                if rec is not None and rec.failed is None:
                    rec.failed = req.failure or "failed"

            async def on_dialog(dialog: Any) -> None:
                event("dialog", f"{dialog.type}: {dialog.message[:200]}")
                with contextlib.suppress(PlaywrightError):
                    await dialog.dismiss()

            def on_console(msg: Any) -> None:
                text = msg.text
                if text.startswith("Mixed Content:"):
                    # Kept as a fallback for Chromium builds that ignore the launch flags above.
                    event("mixed-content", _insecure_url(text))
                elif "Unsafe attempt to initiate navigation" in text or "allow-top-navigation" in text:
                    trace.navigations.append(
                        Navigation(url=_blocked_target(text), at_ms=now(), phase=phase(), how="blocked-by-browser")
                    )
                elif msg.type == "error" and "ERR_BLOCKED_BY_CLIENT" not in text and len(trace.console_errors) < 20:
                    trace.console_errors.append(text[:300])

            async def on_popup_page(popup: Any) -> None:
                # A real new window. Its navigation is recorded and cancelled in `route`; give that a moment, then
                # close the window.
                await asyncio.sleep(0.4)
                with contextlib.suppress(PlaywrightError):
                    await popup.close()

            page = await context.new_page()
            await context.route("**/*", route)
            await context.route_web_socket("**/*", route_socket)
            context.on("request", on_request)
            context.on("requestfinished", on_finished)
            context.on("requestfailed", on_failed)
            page.on("dialog", on_dialog)
            page.on("console", on_console)
            page.on("popup", on_popup_page)
            page.on("download", lambda d: event("download", d.url))

            cdp = await context.new_cdp_session(page)
            await cdp.send("Performance.enable")

            async def task_ms() -> float | None:
                try:
                    metrics = (await cdp.send("Performance.getMetrics"))["metrics"]
                except PlaywrightError:
                    return None
                return next((float(m["value"]) * 1000 for m in metrics if m["name"] == "TaskDuration"), None)

            state["t0"] = time.monotonic()
            try:
                await page.goto(PAGE_URL, wait_until="commit", timeout=15_000)
            except PlaywrightError as exc:
                trace.notes.append(f"The test page did not load: {str(exc).splitlines()[0]}")
            state["ready"] = True
            base = await task_ms() or 0.0

            async def watch(seconds: float) -> None:
                end = time.monotonic() + seconds
                while time.monotonic() < end:
                    await asyncio.sleep(min(0.5, max(0.05, end - time.monotonic())))
                    value = await task_ms()
                    if value is not None:
                        trace.cpu.append(CpuSample(at_ms=now(), task_ms=round(max(0.0, value - base), 1)))

            await watch(max(0.5, duration_s))
            if click:
                state["phase"] = "click"
                trace.clicked = True
                try:
                    box = await page.locator("#ad").bounding_box()
                    if box:
                        x, y = box["width"] / 2, box["height"] / 2
                        # Aim at what a person would click: the first visible link, else the biggest element.
                        ad = next((f for f in page.frames if f.parent_frame == page.main_frame), None)
                        with contextlib.suppress(PlaywrightError):
                            spot = await ad.evaluate(_CLICK_TARGET) if ad else None
                            if spot and 0 <= spot["x"] <= box["width"] and 0 <= spot["y"] <= box["height"]:
                                x, y = float(spot["x"]), float(spot["y"])
                        await page.mouse.click(box["x"] + x, box["y"] + y)
                except PlaywrightError as exc:
                    trace.notes.append(f"The click could not be made: {str(exc).splitlines()[0]}")
                await watch(1.5)
            trace.duration_ms = now()
            await context.close()
        finally:
            await browser.close()

    trace.requests = sorted((r for q, r in by_request.items() if q not in state["cancelled"]), key=lambda r: r.at_ms)
    if len(by_request) >= MAX_REQUESTS:
        trace.notes.append(f"Only the first {MAX_REQUESTS} requests were recorded.")
    return trace


def _blocked_target(console_text: str) -> str:
    """The URL Chrome names in its 'Unsafe attempt to initiate navigation' message, when it names one."""
    for word in console_text.replace("'", " ").split():
        if word.startswith(("http://", "https://")) and ORIGIN not in word:
            return word.rstrip(".,")
    return "unknown"


def _insecure_url(console_text: str) -> str:
    return next((w.strip("'.,") for w in console_text.split() if w.strip("'").startswith(("http://", "ws://"))), "")


def render(source: str, **kwargs: Any) -> Trace:
    """Blocking wrapper around `render_async`. Do not call it from inside a running event loop."""
    return asyncio.run(render_async(source, **kwargs))
