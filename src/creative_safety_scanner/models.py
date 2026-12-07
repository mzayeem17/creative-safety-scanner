"""Data models. A `Trace` is what the sandbox recorded; a `Report` is what the checks made of it."""

from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, Field

Severity = Literal["error", "warning", "info"]
SEVERITY_ORDER: dict[str, int] = {"error": 0, "warning": 1, "info": 2}
Area = Literal["redirect", "popup", "heavy-ad", "secure", "behaviour", "threat", "render"]
Phase = Literal["load", "click"]
InputKind = Literal["html", "tag", "url", "trace"]
Rating = Literal["safe", "review", "fails", "unsafe"]


class Request(BaseModel):
    """One network call the creative made."""

    url: str
    method: str = "GET"
    resource_type: str = "other"
    at_ms: float = 0
    phase: Phase = "load"
    status: int | None = None
    #: Bytes on the wire (headers and body), as Chrome counts them for the heavy-ad limit.
    bytes: int = 0
    mime: str | None = None
    #: Why the request did not complete, when it did not ("blocked: private network", "net::ERR_...").
    failed: str | None = None
    #: The URL that redirected here, when this request is a hop in a redirect chain.
    redirected_from: str | None = None
    #: True when the request came from the creative's own document or frames, not the test page.
    top_frame: bool = False


class Navigation(BaseModel):
    """An attempt to take the page (or the ad's frame) somewhere else."""

    url: str
    at_ms: float = 0
    phase: Phase = "load"
    #: "top": the whole page. "frame": only the ad's own frame.
    target: Literal["top", "frame"] = "top"
    #: How it was tried: location, meta-refresh, form, link, blocked-by-browser.
    how: str = "location"


class Popup(BaseModel):
    url: str
    at_ms: float = 0
    phase: Phase = "load"


class Event(BaseModel):
    """Anything else the instrumented page reported: a dialog, a permission prompt, a download..."""

    kind: str
    detail: str = ""
    at_ms: float = 0
    phase: Phase = "load"
    count: int = 1


class CpuSample(BaseModel):
    at_ms: float
    #: Cumulative main-thread task time since the creative started, in milliseconds.
    task_ms: float


class Trace(BaseModel):
    """Everything recorded while the creative ran. Serialisable, so a scan can be re-analysed later."""

    version: int = 1
    name: str = ""
    kind: InputKind = "html"
    #: The creative's own URL when it was given as one.
    source_url: str | None = None
    source_bytes: int = 0
    duration_ms: float = 0
    clicked: bool = False
    offline: bool = False
    browser: str = ""
    requests: list[Request] = Field(default_factory=list)
    navigations: list[Navigation] = Field(default_factory=list)
    popups: list[Popup] = Field(default_factory=list)
    events: list[Event] = Field(default_factory=list)
    cpu: list[CpuSample] = Field(default_factory=list)
    console_errors: list[str] = Field(default_factory=list)
    #: click or redirect URL -> the URLs it passed through, first to last (filled in after the render).
    chains: dict[str, list[str]] = Field(default_factory=dict)
    notes: list[str] = Field(default_factory=list)


class Finding(BaseModel):
    severity: Severity
    area: Area
    code: str
    message: str
    #: The URL or domain the finding is about, when there is one.
    subject: str | None = None
    fix: str | None = None
    #: True when the rule is a judgement call, not a browser rule or a list hit.
    assumption: bool = False
    #: "static" when it comes from reading the source, not from running it.
    source: Literal["sandbox", "static", "lists"] = "sandbox"


class DomainSeen(BaseModel):
    domain: str
    #: landing (where a click or redirect goes), call (a network request), source (the creative's own host).
    roles: list[str] = Field(default_factory=list)
    requests: int = 0
    bytes: int = 0
    insecure: bool = False
    hosts: list[str] = Field(default_factory=list)
    #: Names of the threat lists that have this domain.
    threats: list[str] = Field(default_factory=list)


class ClickPath(BaseModel):
    """Where a click (or a forced redirect) goes."""

    url: str
    #: Every URL on the way, first to last.
    chain: list[str] = Field(default_factory=list)
    final: str = ""
    #: False when the chain was not followed (offline, or the first hop did not answer).
    followed: bool = False
    forced: bool = False


class Totals(BaseModel):
    requests: int = 0
    domains: int = 0
    bytes: int = 0
    cpu_ms: float | None = None
    #: Most main-thread time used in any 30-second window, in milliseconds.
    cpu_peak_30s_ms: float | None = None
    duration_ms: float = 0


class ThreatCheck(BaseModel):
    """Which lists were asked, and what they covered."""

    lists: list[str] = Field(default_factory=list)
    checked: int = 0
    hits: int = 0
    errors: list[str] = Field(default_factory=list)


class Report(BaseModel):
    verdict: str
    ok: bool
    #: safe: nothing found. review: warnings only. fails: the browser will block or break it (heavy ad,
    #: insecure calls). unsafe: it harms the visitor (forced redirect, pop-up, threat-list hit...).
    rating: Rating = "safe"
    name: str = ""
    kind: InputKind = "html"
    mode: Literal["sandbox", "static", "recorded"] = "sandbox"
    totals: Totals = Field(default_factory=Totals)
    findings: list[Finding] = Field(default_factory=list)
    domains: list[DomainSeen] = Field(default_factory=list)
    #: Final landing URLs.
    landing: list[str] = Field(default_factory=list)
    paths: list[ClickPath] = Field(default_factory=list)
    threats: ThreatCheck = Field(default_factory=ThreatCheck)
    #: Domains worth blocking, with the reason for each.
    block: dict[str, str] = Field(default_factory=dict)
    notes: list[str] = Field(default_factory=list)

    def count(self, severity: Severity) -> int:
        return sum(1 for f in self.findings if f.severity == severity)
