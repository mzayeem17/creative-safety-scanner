"""Scan one creative: read the input, run it (or read it), follow the click, check the lists."""

from __future__ import annotations

import asyncio
from dataclasses import dataclass
from pathlib import Path

import httpx

from creative_safety_scanner.analyze import analyze, click_urls
from creative_safety_scanner.demo import demo, demo_http, demo_threats, demo_trace
from creative_safety_scanner.domains import host_of
from creative_safety_scanner.landing import follow_all
from creative_safety_scanner.models import InputKind, Report, Trace
from creative_safety_scanner.netguard import Resolver, system_resolver
from creative_safety_scanner.safefetch import stream_public
from creative_safety_scanner.sandbox import SandboxError, render_async
from creative_safety_scanner.static import StaticResult, scan_source
from creative_safety_scanner.threats import ThreatChecker

MAX_SOURCE_BYTES = 5 * 1024 * 1024


@dataclass
class Creative:
    kind: InputKind
    #: HTML or tag text, a URL, or (for kind "trace") the JSON of a saved trace.
    source: str
    name: str = ""
    demo: str | None = None


def load_creative(value: str, *, name: str = "") -> Creative:
    """Work out what was given: demo:<name>, a URL, a file, or the creative's HTML itself."""
    v = value.strip()
    if not v:
        raise ValueError("Nothing to scan: the creative is empty.")
    if v.lower().startswith("demo:"):
        key = v[5:].strip() or "malicious"
        return Creative("html", demo(key).html, name or f"demo:{key}", demo=key)
    if v.lower().startswith(("http://", "https://")) and "\n" not in v and " " not in v and "<" not in v:
        return Creative("url", v, name or host_of(v))
    if "<" in v or "\n" in v:
        return Creative(
            "html" if v.lstrip()[:15].lower().startswith(("<!doctype", "<html")) else "tag", v, name or "pasted"
        )
    path = Path(v).expanduser()
    if not path.is_file():
        raise ValueError(f"No such file: {value}. Pass a file, a URL, the creative's HTML, or demo:<name>.")
    if path.stat().st_size > MAX_SOURCE_BYTES:
        raise ValueError(f"{path.name} is larger than 5 MB, which is not a creative's markup.")
    text = path.read_text("utf-8", "replace")
    label = name or path.name
    if path.suffix.lower() == ".json":
        return Creative("trace", text, label)
    if path.suffix.lower() == ".js" and "<" not in text[:200]:
        return Creative("tag", f"<script>\n{text}\n</script>", label)
    full = text.lstrip()[:15].lower().startswith(("<!doctype", "<html"))
    return Creative("html" if full else "tag", text, label)


def _fetch_source(url: str, http: httpx.Client, allow_private: bool, resolve: Resolver | None = None) -> str | None:
    try:
        with stream_public(http, url, resolve=resolve, allow_private=allow_private) as res:
            if res.status_code >= 400:
                return None
            body = bytearray()
            for chunk in res.iter_bytes():
                body += chunk
                if len(body) > MAX_SOURCE_BYTES:
                    break
        return bytes(body).decode("utf-8", "replace")
    except (httpx.HTTPError, ValueError):
        return None


async def scan_async(
    creative: Creative | str,
    *,
    static_only: bool = False,
    live: bool = False,
    duration_s: float = 8.0,
    click: bool = True,
    offline: bool = False,
    follow: bool = True,
    allow_private: bool = False,
    width: int = 300,
    height: int = 250,
    threats: ThreatChecker | None = None,
    http: httpx.Client | None = None,
) -> tuple[Report, Trace | None]:
    """Scan a creative and return the report and the recording behind it.

    static_only: read the source, do not run it (no browser needed). live: for a demo creative, run it in the
    sandbox instead of using the recording that ships with the package. offline: let no request out of the
    sandbox. follow: follow click URLs through their redirects to the final landing page. threats: the lists
    to check against (a demo creative uses the synthetic demo list when none is given).
    """
    c = load_creative(creative) if isinstance(creative, str) else creative
    if c.kind in ("html", "tag"):
        if not c.source.strip():
            raise ValueError(f"{c.name} is empty, so there is nothing to scan.")
        garbled = c.source.count("\ufffd") + c.source.count("\x00")
        if garbled > len(c.source) / 20:
            raise ValueError(f"{c.name} looks like a binary file, not creative HTML or an ad tag.")
        if "<" not in c.source:
            raise ValueError(f"{c.name} has no markup: expected creative HTML, an ad tag or a URL.")
    own_http = http is None
    client = http or (demo_http(c.demo) if c.demo else httpx.Client(timeout=10))
    # Host names are looked up only on the real network: an injected or demo client serves made-up names.
    resolve = system_resolver if (own_http and not c.demo) else None
    checker = threats
    if checker is None and c.demo:
        checker = ThreatChecker([demo_threats()])
    try:
        if c.kind == "trace":
            try:
                trace: Trace | None = Trace.model_validate_json(c.source)
            except ValueError as exc:
                raise ValueError(f"{c.name} is not a saved trace: {str(exc).splitlines()[0]}") from exc
            assert trace is not None
            return analyze(trace, threats=checker, name=trace.name or c.name, recorded=True), trace

        source = c.source if c.kind != "url" else None
        if c.kind == "url" and not offline:
            source = await asyncio.to_thread(_fetch_source, c.source, client, allow_private, resolve)
        static: StaticResult | None = scan_source(source) if source else None

        trace, recorded = None, False
        if c.demo and not live and not static_only:
            trace, recorded = demo_trace(c.demo), True
        elif not static_only:
            d = demo(c.demo) if c.demo else None
            trace = await render_async(
                c.source,
                kind=c.kind,
                name=c.name,
                duration_s=d.duration_s if d and duration_s == 8.0 else duration_s,
                click=click,
                offline=offline,
                allow_private=allow_private,
                width=width,
                height=height,
                fake_web=d.web if d else None,
            )
            if follow and not offline:
                trace.chains = await asyncio.to_thread(follow_all, click_urls(trace, static), client, resolve=resolve)
        chains = None
        if trace is None and static is not None and follow and not offline:
            chains = await asyncio.to_thread(follow_all, static.landing, client, resolve=resolve)
        if trace is None and static is None:
            raise ValueError(f"The creative at {c.source} could not be fetched, so there is nothing to read.")
        report = analyze(trace, static=static, threats=checker, chains=chains, name=c.name, recorded=recorded)
        if c.demo:
            how = "a recording of the sandbox run" if recorded else "run in the sandbox against an in-memory web"
            report.notes.insert(0, f"Demo mode: a synthetic creative, {how}. No real host was contacted.")
        return report, trace
    finally:
        if own_http:
            client.close()


def scan(creative: Creative | str, **kwargs: object) -> tuple[Report, Trace | None]:
    """Blocking wrapper around `scan_async`. Do not call it from inside a running event loop."""
    return asyncio.run(scan_async(creative, **kwargs))  # type: ignore[arg-type]


__all__ = ["Creative", "SandboxError", "load_creative", "scan", "scan_async"]
