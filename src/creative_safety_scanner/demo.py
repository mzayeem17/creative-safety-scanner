"""Synthetic creatives. Nothing here is real: the advertisers, hosts and "threat list" are invented, every host
ends in .example, and the sandbox answers every call from memory, so the demo never touches the network.

The traces in `demo_traces/` were recorded by running these creatives in the sandbox
(`uv run creative-safety-scanner demo --record`), so the demo works without a browser installed.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from importlib import resources

import httpx

from creative_safety_scanner.models import Trace
from creative_safety_scanner.threats import ThreatList, parse_list

_GIF = b"GIF89a\x01\x00\x01\x00\x80\x00\x00\x00\x00\x00\xff\xff\xff!\xf9\x04\x01\x00\x00\x00\x00,\x00\x00\x00\x00\x01\x00\x01\x00\x00\x02\x02D\x01\x00;"

_MALICIOUS = """<!-- Fictional creative: "Fabrikam Prizes". Planted problems: forced redirect, pop-up, dialog,
     permission prompt, local network probe, insecure pixel, obfuscated loader. -->
<a id="cta" href="https://click.brightpath-ads.example/c?to=fabrikam-prizes"
   style="display:block;width:300px;height:250px;background:#fde047;font:700 22px sans-serif;text-align:center;line-height:250px;color:#111;text-decoration:none">
  You are today's winner!
</a>
<img src="http://pixel.shadyads.example/i.gif" width="1" height="1" alt="">
<script src="https://cdn.shadyads.example/loader.js"></script>
<script>
  var _0x4f2a = ['\\x74\\x6f\\x70', atob('bG9jYXRpb24=')];
  window.open('https://claim-prize-now.example/spin?src=banner');
  alert('Congratulations! Your device was selected. Tap OK to claim your prize.');
  navigator.geolocation.getCurrentPosition(function () {});
  fetch('http://192.168.1.1/cgi-bin/status').catch(function () {});
  setTimeout(function () { window[_0x4f2a[0]][_0x4f2a[1]] = 'https://claim-prize-now.example/win?id=7731'; }, 1200);
  document.getElementById('cta').addEventListener('click', function (e) {
    e.preventDefault(); window.open(this.href);
  });
</script>
"""

_HEAVY = """<!-- Fictional creative: "Northwind Video". Planted problems: a 5 MB video loaded without a click,
     and an animation loop that never stops. Nothing malicious. -->
<a id="cta" href="https://click.brightpath-ads.example/c?to=northwind-video" target="_blank"
   style="display:block;width:300px;height:250px;background:#0f172a;color:#fff;font:600 18px sans-serif;text-align:center;line-height:250px;text-decoration:none">
  Northwind Video: watch now
</a>
<script src="https://static.northwind-video.example/player.js"></script>
<script>
  fetch('https://media.northwind-video.example/spot-30s.mp4').then(function (r) { return r.arrayBuffer(); });
  // An animation loop that works the main thread about 85% of the time and never stops.
  setInterval(function () { var t = performance.now(); while (performance.now() - t < 85) {} }, 100);
</script>
"""

_CLEAN = """<!-- Fictional creative: "Contoso Travel". Nothing planted. -->
<a id="cta" href="https://click.brightpath-ads.example/c?to=contoso-travel" target="_blank"
   style="display:block;width:300px;height:250px;text-decoration:none">
  <img src="https://cdn.contoso-travel.example/banner-300x250.jpg" width="300" height="250" alt="Contoso Travel: winter sun from $199">
</a>
<img src="https://track.brightpath-ads.example/imp?c=contoso" width="1" height="1" alt="">
"""


@dataclass(frozen=True)
class Demo:
    title: str
    html: str
    #: url -> (status, content type, body): what the sandbox answers with.
    web: dict[str, tuple[int, str, bytes | str]] = field(default_factory=dict)
    #: click URL -> where it redirects, for following the click chain.
    redirects: dict[str, str] = field(default_factory=dict)
    duration_s: float = 6.0


_TRACKER = "https://click.brightpath-ads.example/c"

DEMOS: dict[str, Demo] = {
    "malicious": Demo(
        "Fabrikam Prizes: a forced redirect, a pop-up, a scare dialog and a call to the local network.",
        _MALICIOUS,
        {
            "http://pixel.shadyads.example/i.gif": (200, "image/gif", _GIF),
            "https://cdn.shadyads.example/loader.js": (200, "application/javascript", "/* loader */" + " " * 18_000),
        },
        {
            f"{_TRACKER}?to=fabrikam-prizes": "https://go.shadyads.example/r?k=fp",
            "https://go.shadyads.example/r?k=fp": "https://claim-prize-now.example/landing",
            "https://claim-prize-now.example/win?id=7731": "https://secure-login-verify.example/account",
        },
    ),
    "heavy": Demo(
        "Northwind Video: 5 MB loaded without a click and an animation loop that never stops.",
        _HEAVY,
        {
            "https://static.northwind-video.example/player.js": (
                200,
                "application/javascript",
                "/* player */" + " " * 240_000,
            ),
            "https://media.northwind-video.example/spot-30s.mp4": (200, "video/mp4", b"\x00" * (5 * 1024 * 1024)),
        },
        {f"{_TRACKER}?to=northwind-video": "https://www.northwind-video.example/watch"},
        duration_s=20.0,
    ),
    "clean": Demo(
        "Contoso Travel: an image banner with one impression pixel and a normal click.",
        _CLEAN,
        {
            "https://cdn.contoso-travel.example/banner-300x250.jpg": (
                200,
                "image/jpeg",
                b"\xff\xd8\xff\xe0" + b"\x00" * 42_000,
            ),
            "https://track.brightpath-ads.example/imp": (200, "image/gif", _GIF),
        },
        {f"{_TRACKER}?to=contoso-travel": "https://www.contoso-travel.example/winter-sun"},
    ),
}

#: A made-up threat list, in the plain one-domain-per-line format real feeds use.
DEMO_THREAT_LIST = """# Synthetic threat list for the demo. Every entry is fictional.
claim-prize-now.example
secure-login-verify.example
shadyads.example
"""


def demo(name: str) -> Demo:
    if name not in DEMOS:
        raise ValueError(f"Unknown demo '{name}'. Choose one of: {', '.join(DEMOS)}.")
    return DEMOS[name]


def demo_threats() -> ThreatList:
    return parse_list(DEMO_THREAT_LIST, "demo threat list (synthetic)")


def demo_trace(name: str) -> Trace:
    """The recording of a demo creative that ships with the package."""
    demo(name)
    text = resources.files("creative_safety_scanner").joinpath("demo_traces", f"{name}.json").read_text("utf-8")
    return Trace.model_validate_json(text)


def demo_http(name: str) -> httpx.Client:
    """An in-memory web for following the demo's click chains."""
    redirects = demo(name).redirects

    def handler(request: httpx.Request) -> httpx.Response:
        target = redirects.get(str(request.url))
        if target:
            return httpx.Response(302, headers={"location": target})
        return httpx.Response(200, text="<html>fictional landing page</html>")

    return httpx.Client(transport=httpx.MockTransport(handler))


def record(names: list[str] | None = None) -> None:  # pragma: no cover - needs a browser; run by hand
    """Re-record the demo traces by running the creatives in the sandbox."""
    from creative_safety_scanner.analyze import click_urls
    from creative_safety_scanner.landing import follow_all
    from creative_safety_scanner.sandbox import render
    from creative_safety_scanner.static import scan_source

    out = resources.files("creative_safety_scanner").joinpath("demo_traces")
    for name in names or list(DEMOS):
        d = DEMOS[name]
        trace = render(d.html, name=f"demo:{name}", duration_s=d.duration_s, fake_web=d.web)
        with demo_http(name) as http:
            trace.chains = follow_all(click_urls(trace, scan_source(d.html)), http)
        # Keep one CPU sample a second: enough for the 30-second window, and a smaller file.
        trace.cpu = [s for i, s in enumerate(trace.cpu) if i % 2 == 1 or i == len(trace.cpu) - 1]
        path = out.joinpath(f"{name}.json")
        with open(str(path), "w", encoding="utf-8") as fh:
            fh.write(json.dumps(trace.model_dump(), indent=1) + "\n")
        print(f"recorded {name}: {len(trace.requests)} requests, {trace.duration_ms / 1000:.1f} s")
