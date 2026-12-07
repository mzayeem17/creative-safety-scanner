"""Turn a recording of a creative into findings, a verdict and the domains worth blocking."""

from __future__ import annotations

from collections import Counter

from creative_safety_scanner.domains import WEB_SCHEMES, host_of, root_domain, scheme_of
from creative_safety_scanner.models import (
    SEVERITY_ORDER,
    ClickPath,
    DomainSeen,
    Event,
    Finding,
    Rating,
    Report,
    ThreatCheck,
    Totals,
    Trace,
)
from creative_safety_scanner.sandbox import ORIGIN, is_private_host
from creative_safety_scanner.static import StaticResult
from creative_safety_scanner.threats import ThreatChecker

# Chrome's heavy ad intervention: an ad frame is unloaded when it passes any of these without a click.
HEAVY_NETWORK_BYTES = 4 * 1024 * 1024
HEAVY_CPU_WINDOW_MS = 30_000
HEAVY_CPU_PEAK_MS = 15_000
HEAVY_CPU_TOTAL_MS = 60_000
# Judgement calls, reported as such.
MANY_REQUESTS = 100
BUSY_RATIO = 0.5
BUSY_MIN_MS = 2_000

DOWNLOAD_MIME = (
    "application/x-msdownload",
    "application/x-msdos-program",
    "application/vnd.android.package-archive",
    "application/x-apple-diskimage",
    "application/x-msi",
    "application/octet-stream",
)
DOWNLOAD_EXT = (".exe", ".apk", ".dmg", ".msi", ".scr", ".bat", ".pkg", ".jar")
#: Areas where an error means the advertiser, not just this file, should be blocked.
BLOCK_AREAS = ("redirect", "popup", "behaviour", "threat")
# A static finding is dropped when the sandbox already saw the real thing (or saw that it is harmless).
_STATIC_COVERED = {
    "insecure-url-in-source": ("insecure-request", "insecure-websocket"),
    "top-navigation-in-source": ("auto-redirect", "blocked-top-navigation", "app-redirect"),
    "meta-refresh": ("auto-redirect", "frame-redirect"),
    "app-link-in-source": ("app-redirect",),
    "dialog-in-source": ("dialog",),
    "permission-in-source": ("permission-request",),
    "download-in-source": ("download-attempt",),
    "exit-trap-in-source": ("exit-trap",),
}
# Things the sandbox settles one way or the other, so the source-only guess adds nothing.
_STATIC_SETTLED = ("window-open-in-source", "navigation-in-source", "synthetic-click")

_LANDING_NOTE = "The landing page was recorded but not opened."


def _kb(n: float) -> str:
    return f"{n / 1024 / 1024:.1f} MB" if n >= 1024 * 1024 else f"{n / 1024:.0f} KB"


def _n(count: int, noun: str) -> str:
    return f"{count} {noun}{'' if count == 1 else 's'}"


def _short(url: str, limit: int = 110) -> str:
    return url if len(url) <= limit else url[: limit - 1] + "…"


def cpu_peak(trace: Trace, window_ms: float = HEAVY_CPU_WINDOW_MS) -> float | None:
    """The most main-thread time used in any window of the given length."""
    if not trace.cpu:
        return None
    pts = [(0.0, 0.0)] + [(s.at_ms, s.task_ms) for s in trace.cpu]
    best, i = 0.0, 0
    for j in range(len(pts)):
        while pts[j][0] - pts[i][0] > window_ms:
            i += 1
        best = max(best, pts[j][1] - pts[i][1])
    return round(best, 1)


def _is_web(url: str) -> bool:
    return scheme_of(url) in WEB_SCHEMES


def _events(trace: Trace, kind: str, phase: str | None = None) -> list[Event]:
    return [e for e in trace.events if e.kind == kind and (phase is None or e.phase == phase)]


def analyze(
    trace: Trace | None,
    *,
    static: StaticResult | None = None,
    threats: ThreatChecker | None = None,
    chains: dict[str, list[str]] | None = None,
    name: str = "",
    recorded: bool = False,
) -> Report:
    """Findings for one creative.

    trace: what the sandbox recorded, or None for a source-only scan. static: what reading the source found.
    threats: the lists to check domains against; None skips that check. chains: click URL -> redirect chain,
    from `landing.follow_all`; defaults to the ones stored in the trace.
    """
    findings: list[Finding] = []
    notes: list[str] = []
    landing: list[str] = []
    redirect_targets: list[str] = []
    domains: dict[str, DomainSeen] = {}
    paths: list[ClickPath] = []
    known = {**(trace.chains if trace else {}), **(chains or {})}

    def path(url: str, *, forced: bool = False, role: str = "landing") -> ClickPath:
        """Record where a click or redirect URL ends up, and the hops on the way."""
        chain = known.get(url) or [url]
        p = ClickPath(url=url, chain=chain, final=chain[-1], followed=url in known, forced=forced)
        for hop in chain[:-1]:
            seen(hop, "redirect" if forced else "click tracker")
        seen(p.final, "redirect" if forced else role)
        if not any(x.url == url and x.forced == forced for x in paths):
            paths.append(p)
        return p

    def seen(url: str, role: str) -> DomainSeen | None:
        host = host_of(url)
        if not host or host == host_of(ORIGIN) or ("://" in url and not _is_web(url)):
            return None
        d = domains.setdefault(root_domain(host), DomainSeen(domain=root_domain(host)))
        if role not in d.roles:
            d.roles.append(role)
        if host not in d.hosts:
            d.hosts.append(host)
        return d

    def add(severity: str, area: str, code: str, message: str, **kw: object) -> None:
        findings.append(Finding(severity=severity, area=area, code=code, message=message, **kw))

    totals = Totals()
    if trace is not None:
        totals = _check_trace(trace, add, seen, path, landing, redirect_targets, notes)
    if static is not None:
        sandbox_codes = {f.code for f in findings}
        for f in static.findings:
            if trace is not None and (
                f.code in _STATIC_SETTLED or sandbox_codes.intersection(_STATIC_COVERED.get(f.code, ()))
            ):
                continue
            if trace is not None and f.code in ("top-navigation-in-source", "meta-refresh", "app-link-in-source"):
                # In the source but it did not fire while we watched: delayed, conditional or cloaked.
                f = f.model_copy(
                    update={
                        "severity": "warning",
                        "message": f.message
                        + f" It did not run in the {trace.duration_ms / 1000:.0f} s scan, so it may be delayed or "
                        "only run for some visitors.",
                    }
                )
            findings.append(f)
        for url in static.landing:
            if host_of(url) and not any(p.url == url for p in paths):
                final = path(url, role="landing (in source)").final
                if final not in landing:
                    landing.append(final)
        if trace is None:
            for url in static.urls:
                seen(url, "call (in source)")
            notes.append(
                "Source-only scan: the creative was read, not run. Redirects, pop-ups and resource use that only "
                "show at run time are not covered."
            )

    check = ThreatCheck()
    if threats is not None and (threats.sources or threats.errors):
        hosts = [h for d in domains.values() for h in d.hosts]
        hits, check = threats.check(hosts, priority=landing + redirect_targets)
        for host, lists in hits.items():
            d = domains[root_domain(host)]
            d.threats = list(dict.fromkeys(d.threats + lists))
        for d in domains.values():
            if not d.threats:
                continue
            is_landing = any(r.startswith("landing") or r in ("redirect", "click tracker") for r in d.roles)
            add(
                "error",
                "threat",
                "threat-landing" if is_landing else "threat-call",
                f"{d.domain} is on a threat list ({'; '.join(d.threats)}). "
                + ("The creative sends visitors there." if is_landing else "The creative loads content from it."),
                subject=d.domain,
                fix="Block the advertiser and report the creative to the demand partner that served it.",
                source="lists",
            )
        for err in check.errors:
            notes.append(err)
    if not check.lists:
        add(
            "info",
            "threat",
            "threats-not-checked",
            "Domains were not checked against any malware or phishing list.",
            fix="Pass --lists with a list file or feed, or set SAFE_BROWSING_API_KEY or URLHAUS_AUTH_KEY.",
            source="lists",
        )

    findings.sort(key=lambda f: SEVERITY_ORDER[f.severity])
    block = _block(findings, domains, paths, redirect_targets, notes)
    listed = check is not None and bool(check.lists)
    tail = " Its domain was checked against the lists; the page itself was not looked at."
    notes = [
        n + (tail if listed else " The page itself was not looked at.") if n == _LANDING_NOTE else n for n in notes
    ]
    report = Report(
        verdict="",
        ok=True,
        name=name or (trace.name if trace else ""),
        kind=trace.kind if trace else "html",
        mode="static" if trace is None else "recorded" if recorded else "sandbox",
        totals=totals.model_copy(update={"domains": len(domains)}),
        findings=findings,
        domains=sorted(domains.values(), key=lambda d: (-len(d.threats), -d.bytes, d.domain)),
        landing=landing,
        paths=paths,
        threats=check,
        block=block,
        notes=notes,
    )
    report.verdict, report.rating = _verdict(report)
    report.ok = report.rating in ("safe", "review")
    return report


def click_urls(trace: Trace, static: StaticResult | None = None) -> list[str]:
    """The URLs worth following: where the click went, where a forced redirect went, and links in the source."""
    urls = [p.url for p in trace.popups] + [n.url for n in trace.navigations if n.target == "top"]
    urls += static.landing if static else []
    return [u for u in dict.fromkeys(urls) if scheme_of(u) in ("http", "https")]


def _check_trace(trace, add, seen, path, landing, redirect_targets, notes) -> Totals:  # type: ignore[no-untyped-def]
    notes.extend(trace.notes)
    if trace.source_url:
        seen(trace.source_url, "source")
    requests = trace.requests
    for r in requests:
        d = seen(r.url, "call")
        if d is not None:
            d.requests += 1
            d.bytes += r.bytes
            d.insecure = d.insecure or scheme_of(r.url) in ("http", "ws")

    total_bytes = sum(r.bytes for r in requests)
    cpu_ms = trace.cpu[-1].task_ms if trace.cpu else None
    peak = cpu_peak(trace)
    totals = Totals(
        requests=len(requests), bytes=total_bytes, cpu_ms=cpu_ms, cpu_peak_30s_ms=peak, duration_ms=trace.duration_ms
    )
    watched = f"{trace.duration_ms / 1000:.0f} s"

    # --- redirects ---------------------------------------------------------------------------------------------
    auto = [n for n in trace.navigations if n.phase == "load" and n.target == "top"]
    for nav in auto:
        if nav.how == "blocked-by-browser":
            add(
                "error",
                "redirect",
                "blocked-top-navigation",
                f"The creative tried to redirect the page from a nested frame to {_short(nav.url)}. Chrome stopped "
                "it; other browsers and in-app web views may not.",
                subject=nav.url,
                fix="Block the advertiser and report the creative to the demand partner that served it.",
            )
        elif not _is_web(nav.url):
            add(
                "error",
                "redirect",
                "app-redirect",
                f"Without a click, the creative opened an app link ({_short(nav.url)}) {nav.at_ms / 1000:.1f} s in. "
                "On a phone that throws the visitor into the app store or another app.",
                subject=nav.url,
                fix="Block the advertiser and report the creative to the demand partner that served it.",
            )
        else:
            add(
                "error",
                "redirect",
                "auto-redirect",
                f"Without a click, the creative redirected the whole page to {_short(nav.url)} "
                f"{nav.at_ms / 1000:.1f} s after loading.",
                subject=nav.url,
                fix="Block the advertiser and report the creative to the demand partner that served it.",
            )
        if host_of(nav.url) and _is_web(nav.url):
            redirect_targets.extend(path(nav.url, forced=True).chain)
    frame_nav = [n for n in trace.navigations if n.phase == "load" and n.target == "frame"]
    if frame_nav:
        add(
            "info",
            "redirect",
            "frame-redirect",
            f"The creative replaced its own frame {_n(len(frame_nav), 'time')} (first to "
            f"{_short(frame_nav[0].url)}). That is how some ad tags hand over to the next one; the page itself "
            "stayed put.",
            subject=frame_nav[0].url,
        )
        for nav in frame_nav:
            seen(nav.url, "call")

    # --- pop-ups and dialogs -----------------------------------------------------------------------------------
    load_popups = [p for p in trace.popups if p.phase == "load"]
    if load_popups:
        add(
            "error",
            "popup",
            "popup-on-load",
            f"Without a click, the creative tried to open {_n(len(load_popups), 'new window')} "
            f"(first: {_short(load_popups[0].url)}).",
            subject=load_popups[0].url,
            fix="Block the advertiser and report the creative to the demand partner that served it.",
        )
        for p in load_popups:
            if host_of(p.url) and _is_web(p.url):
                redirect_targets.extend(path(p.url, forced=True).chain)
    dialogs = _events(trace, "dialog")
    if dialogs:
        add(
            "error" if any(d.phase == "load" for d in dialogs) else "warning",
            "popup",
            "dialog",
            f"The creative opened {_n(sum(d.count for d in dialogs), 'browser dialog')} "
            f"({dialogs[0].detail[:120]}). Dialogs lock the page until dismissed and are the mark of scareware.",
            fix="Block the advertiser and report the creative to the demand partner that served it.",
        )

    # --- the click ---------------------------------------------------------------------------------------------
    click_navs = [n for n in trace.navigations if n.phase == "click"]
    click_popups = [p for p in trace.popups if p.phase == "click"]
    for url in [p.url for p in click_popups] + [n.url for n in click_navs]:
        if host_of(url) and _is_web(url):
            final = path(url).final
            if final not in landing:
                landing.append(final)
        elif url and url not in ("about:blank", "unknown") and url not in landing:
            landing.append(url)
    if trace.clicked:
        if len(click_popups) > 1:
            add(
                "warning",
                "popup",
                "multiple-windows-on-click",
                f"One click opened {len(click_popups)} windows.",
                assumption=True,
            )
        if click_popups and any(n.target == "top" for n in click_navs):
            add(
                "warning",
                "popup",
                "popunder-pattern",
                "One click opened a new window and also redirected the page behind it. That is the pop-under pattern.",
                assumption=True,
            )
        if not landing:
            add(
                "info",
                "render",
                "no-landing",
                "A click in the middle of the creative went nowhere. The landing page is not known, so it could "
                "not be checked.",
                fix="If the click is filled in by an ad server macro, scan the tag as the ad server delivers it.",
            )
    insecure_landing = [u for u in landing if scheme_of(u) == "http"]
    if insecure_landing:
        add(
            "warning",
            "secure",
            "insecure-landing",
            f"The landing page is not https ({_short(insecure_landing[0])}).",
            subject=insecure_landing[0],
        )

    # --- heavy ads ---------------------------------------------------------------------------------------------
    if total_bytes > HEAVY_NETWORK_BYTES:
        biggest = max(requests, key=lambda r: r.bytes)
        add(
            "error",
            "heavy-ad",
            "heavy-ad-network",
            f"The creative loaded {_kb(total_bytes)} in {watched}, over Chrome's 4 MB heavy-ad limit. Chrome "
            f"removes such an ad from the page. Largest file: {_short(biggest.url, 80)} ({_kb(biggest.bytes)}).",
            subject=biggest.url,
            fix="Compress the assets, or load video only after a click.",
        )
    elif total_bytes > HEAVY_NETWORK_BYTES / 2:
        add(
            "warning",
            "heavy-ad",
            "network-heavy",
            f"The creative loaded {_kb(total_bytes)} in {watched}, more than half of Chrome's 4 MB heavy-ad limit.",
            assumption=True,
        )
    if cpu_ms is not None and peak is not None:
        if cpu_ms > HEAVY_CPU_TOTAL_MS:
            add(
                "error",
                "heavy-ad",
                "heavy-ad-cpu-total",
                f"The creative used {cpu_ms / 1000:.0f} s of main-thread time, over Chrome's 60 s heavy-ad limit.",
                fix="Find the animation or script loop that keeps running and stop it after a few seconds.",
            )
        elif peak > HEAVY_CPU_PEAK_MS:
            add(
                "error",
                "heavy-ad",
                "heavy-ad-cpu-peak",
                f"The creative used {peak / 1000:.1f} s of main-thread time within 30 s, over Chrome's limit of "
                "15 s in any 30 s. Chrome removes such an ad from the page.",
                fix="Find the animation or script loop that keeps running and stop it after a few seconds.",
            )
        elif trace.duration_ms and cpu_ms >= BUSY_MIN_MS and cpu_ms / trace.duration_ms >= BUSY_RATIO:
            add(
                "warning",
                "heavy-ad",
                "heavy-ad-cpu-pace",
                f"The creative kept the main thread busy for {cpu_ms / 1000:.1f} s of the {watched} scan "
                f"({cpu_ms / trace.duration_ms:.0%}). At that pace it passes Chrome's limit of 15 s in any 30 s.",
                fix="Scan again with --duration 35 to confirm.",
                assumption=True,
            )
    if len(requests) > MANY_REQUESTS:
        add(
            "warning",
            "heavy-ad",
            "many-requests",
            f"The creative made {len(requests)} requests to {len({root_domain(r.url) for r in requests})} domains "
            f"in {watched}.",
            assumption=True,
        )

    # --- insecure and odd calls --------------------------------------------------------------------------------
    insecure = list(dict.fromkeys(r.url for r in requests if scheme_of(r.url) == "http"))
    insecure += [e.detail for e in _events(trace, "mixed-content") if e.detail and e.detail not in insecure]
    insecure = [u for u in insecure if not is_private_host(host_of(u))]  # reported on its own, below
    if insecure:
        hosts = list(dict.fromkeys(host_of(u) for u in insecure))
        via = next((r.redirected_from for r in requests if r.url == insecure[0] and r.redirected_from), None)
        add(
            "error",
            "secure",
            "insecure-request",
            f"{_n(len(insecure), 'call')} went over plain http, to {', '.join(hosts[:4])}"
            f"{' and others' if len(hosts) > 4 else ''}"
            + (f" (the first through a redirect from {_short(via, 70)})" if via else "")
            + ". On an https page Chrome blocks these or rewrites them to https, so the creative may break or "
            "lose its tracking.",
            subject=insecure[0],
            fix="Use https:// for every call.",
        )
    sockets = [r.url for r in requests if scheme_of(r.url) == "ws"]
    if sockets:
        add(
            "error",
            "secure",
            "insecure-websocket",
            f"The creative opened an unencrypted WebSocket ({_short(sockets[0])}).",
            subject=sockets[0],
        )
    private = [
        r for r in requests if (r.failed or "").startswith("blocked: private") or is_private_host(host_of(r.url))
    ]
    if private:
        add(
            "error",
            "behaviour",
            "private-network-call",
            f"The creative called {_n(len(private), 'address')} on the local network or this machine "
            f"({_short(private[0].url, 80)}). Ads do this to scan home routers and local services.",
            subject=private[0].url,
            fix="Block the advertiser and report the creative to the demand partner that served it.",
        )
    tls = [r for r in requests if "ERR_CERT" in (r.failed or "") or "ERR_SSL" in (r.failed or "")]
    if tls:
        add(
            "warning",
            "secure",
            "tls-error",
            f"{_n(len(tls), 'call')} failed on a certificate or TLS error (first: {host_of(tls[0].url)}).",
            subject=tls[0].url,
        )
    files = [
        r
        for r in requests
        if (r.mime or "") in DOWNLOAD_MIME[:-1]
        or root_and_path(r.url).endswith(DOWNLOAD_EXT)
        or ((r.mime or "") == "application/octet-stream" and r.resource_type == "document")
    ]
    downloads = _events(trace, "download")
    if files or downloads:
        what = files[0].url if files else downloads[0].detail
        add(
            "error",
            "behaviour",
            "download-attempt",
            f"The creative tried to download a file ({_short(what)}).",
            subject=what,
            fix="Block the advertiser and report the creative to the demand partner that served it.",
        )
    failed = [
        r
        for r in requests
        if r not in tls
        and r not in private
        and ((r.failed and not r.failed.startswith("blocked:")) or (r.status or 0) >= 400)
    ]
    if failed:
        add(
            "info",
            "render",
            "failed-requests",
            f"{_n(len(failed), 'call')} failed (first: {_short(failed[0].url, 80)}, "
            f"{failed[0].failed or failed[0].status}).",
            subject=failed[0].url,
        )

    # --- other behaviour ---------------------------------------------------------------------------------------
    perms = _events(trace, "permission")
    if perms:
        add(
            "error",
            "behaviour",
            "permission-request",
            f"The creative asked for a browser permission: {', '.join(dict.fromkeys(p.detail for p in perms))}. "
            "An ad has no reason to.",
            fix="Block the advertiser and report the creative to the demand partner that served it.",
        )
    if clip := _events(trace, "clipboard"):
        add(
            "warning",
            "behaviour",
            "clipboard-access",
            f"The creative used the clipboard ({', '.join(dict.fromkeys(c.detail for c in clip))}).",
        )
    if _events(trace, "vibrate"):
        add("warning", "behaviour", "vibrate", "The creative tried to vibrate the device.")
    if audio := _events(trace, "audio", "load"):
        add(
            "warning",
            "behaviour",
            "auto-audio",
            "The creative started playing sound without a click. Browsers block this in most cases, and ad "
            "policies do not allow it.",
            subject=audio[0].detail or None,
        )
    if _events(trace, "exit-trap"):
        add(
            "warning",
            "behaviour",
            "exit-trap",
            "The creative set a beforeunload handler, which is used to stop the visitor leaving the page.",
        )
    pushes = sum(e.count for e in _events(trace, "history"))
    if pushes >= 3:
        add(
            "warning",
            "behaviour",
            "history-hijack",
            f"The creative added {pushes} entries to the browser history, which is used to trap the back button.",
            assumption=True,
        )
    mining = _events(trace, "wasm") and _events(trace, "worker") and cpu_ms and trace.duration_ms
    if mining and (cpu_ms / trace.duration_ms >= BUSY_RATIO or len(_events(trace, "worker")) >= 2):
        add(
            "warning",
            "behaviour",
            "mining-hint",
            "The creative runs WebAssembly in background workers and keeps the processor busy. That is how an "
            "in-browser crypto-miner looks.",
            assumption=True,
        )
    if writes := _events(trace, "document-write"):
        add(
            "info",
            "behaviour",
            "document-write",
            f"The creative uses document.write ({_n(sum(w.count for w in writes), 'call')}). Chrome can block "
            "scripts added that way on slow connections.",
        )
    if trace.offline:
        notes.append(
            "Offline scan: no request was let out, so file sizes and anything loaded by a remote script are unknown."
        )
    if trace.clicked:
        notes.append(_LANDING_NOTE)
    return totals


def root_and_path(url: str) -> str:
    return url.split("?", 1)[0].split("#", 1)[0].lower()


def _block(
    findings: list[Finding],
    domains: dict[str, DomainSeen],
    paths: list[ClickPath],
    redirect_targets: list[str],
    notes: list[str],
) -> dict[str, str]:
    """Domains to block and why. Only where a click or a forced redirect leads, and anything on a threat list."""
    reasons: dict[str, list[str]] = {}

    def want(domain: str, why: str) -> None:
        if why not in reasons.setdefault(domain, []):
            reasons[domain].append(why)

    for d in domains.values():
        if d.threats:
            want(d.domain, f"on a threat list ({'; '.join(d.threats)})")
    bad = [f for f in findings if f.severity == "error" and f.area in BLOCK_AREAS]
    if bad:
        own = [f for f in bad if f.source != "lists"] or bad
        reason = Counter(f.code for f in own).most_common(1)[0][0].replace("-", " ")
        for url in redirect_targets:
            if _is_web(url) and not is_private_host(host_of(url)):
                want(root_domain(url), "target of a forced redirect or pop-up")
        for p in paths:
            if p.forced or not _is_web(p.final) or is_private_host(host_of(p.final)):
                continue
            if p.followed:
                want(root_domain(p.final), f"landing page of an unsafe creative ({reason})")
            else:
                want(
                    root_domain(p.final),
                    f"click URL of an unsafe creative ({reason}); not followed, so check it is not an ad "
                    "server's click tracker",
                )
        if not reasons:
            notes.append(
                "The creative is unsafe but no landing or redirect domain was found to block. Block the creative "
                "or the buyer in the ad server instead."
            )
    return {d: "; ".join(why) for d, why in reasons.items()}


def _verdict(r: Report) -> tuple[str, Rating]:
    errors, warnings = r.count("error"), r.count("warning")
    t = r.totals
    size = f"{_n(t.requests, 'request')} to {_n(t.domains, 'domain')}, {_kb(t.bytes)}"
    if r.mode == "static":
        size = f"{_n(t.domains, 'domain')} named in the source"
    first = next((f for f in r.findings if f.severity != "info"), None)
    if errors and first:
        tail = f" Block: {', '.join(list(r.block)[:3])}." if r.block else ""
        harmful = any(f.severity == "error" and f.area in BLOCK_AREAS for f in r.findings)
        label = "Unsafe" if harmful else "Fails checks"
        return (
            f"{label}: {_n(errors, 'error')}, {_n(warnings, 'warning')}. Start here: {first.message}{tail}",
            "unsafe" if harmful else "fails",
        )
    if warnings and first:
        return f"Needs review: {_n(warnings, 'warning')}. First: {first.message}", "review"
    extra = "" if r.mode != "static" else " This was a source-only scan."
    if any(n.startswith("Offline scan") for n in r.notes):
        extra += " Offline scan: nothing was loaded, so this covers the creative's own code only."
    return f"Looks safe: {size}, no forced redirects, pop-ups, heavy-ad or insecure-call problems.{extra}", "safe"
