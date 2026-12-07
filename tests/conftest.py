"""Shared helpers. Every creative, host and list in the tests is invented and lives on .example."""

from __future__ import annotations

from typing import Any

import httpx

from creative_safety_scanner import ThreatChecker, analyze, parse_list
from creative_safety_scanner.models import CpuSample, Event, Navigation, Popup, Report, Request, Trace

BAD = parse_list("bad-landing.example\nevil-cdn.example\n", "test list")


def trace(**kw: Any) -> Trace:
    """A quiet 8-second recording; keyword arguments add what happened."""
    base: dict[str, Any] = {"name": "t", "duration_ms": 8000, "clicked": True}
    base.update(kw)
    return Trace(**base)


def req(url: str, **kw: Any) -> Request:
    return Request(url=url, **{"status": 200, "bytes": 1000, **kw})


def nav(url: str, **kw: Any) -> Navigation:
    return Navigation(url=url, **kw)


def popup(url: str, phase: str = "load") -> Popup:
    return Popup(url=url, phase=phase)  # type: ignore[arg-type]


def event(kind: str, detail: str = "", **kw: Any) -> Event:
    return Event(kind=kind, detail=detail, **kw)


def cpu(*points: tuple[float, float]) -> list[CpuSample]:
    return [CpuSample(at_ms=a, task_ms=t) for a, t in points]


def run(t: Trace | None, **kw: Any) -> Report:
    kw.setdefault("threats", ThreatChecker([BAD]))
    return analyze(t, **kw)


def codes(r: Report) -> set[str]:
    return {f.code for f in r.findings}


def web(routes: dict[str, Any]) -> httpx.Client:
    """An in-memory web. A str value is a redirect target; a tuple is (status, body); a callable gets the request."""

    def handler(request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        hit = routes.get(url, routes.get(url.split("?", 1)[0]))
        if hit is None:
            return httpx.Response(404, text="not found")
        if callable(hit):
            return hit(request)  # type: ignore[no-any-return]
        if isinstance(hit, str):
            return httpx.Response(302, headers={"location": hit})
        return httpx.Response(hit[0], text=hit[1])

    return httpx.Client(transport=httpx.MockTransport(handler))
