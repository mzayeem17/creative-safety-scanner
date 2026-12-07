"""MCP server: read-only tools. They run a creative in a local sandbox and look domains up in threat lists;
nothing is changed in any ad server, and the block list is text for a person to review and paste."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from mcp.server.mcpserver import MCPServer
from mcp_types import ToolAnnotations

from creative_safety_scanner import __version__
from creative_safety_scanner.blocklist import FORMATS, build_block_list, format_block_list, how_to_use
from creative_safety_scanner.demo import DEMOS, demo_threats
from creative_safety_scanner.domains import host_of, root_domain
from creative_safety_scanner.localfiles import looks_like_path, refusal
from creative_safety_scanner.sandbox import SandboxError
from creative_safety_scanner.scan import load_creative, scan_async
from creative_safety_scanner.threats import ThreatChecker

CREDIT = "OpenAds by Zayeem — https://github.com/mzayeem17"

INSTRUCTIONS = f"""\
Creative safety scanner: runs an ad creative or tag in a sandboxed headless browser and says whether it is safe.

- scan_creative takes a creative (a file path, a URL, or the HTML / tag itself). It records every network call,
  flags forced redirects, pop-ups and dialogs, heavy-ad violations (Chrome's 4 MB / 15 s in 30 s / 60 s limits),
  insecure calls and other bad behaviour, follows the click to the landing page, and checks the domains against
  malware and phishing lists.
- check_domains looks domains or URLs up in the threat lists.
- build_block_list scans creatives and returns the domains to block, formatted for Google Ad Manager
  ("gam") or SpringServe ("springserve"). It never changes an ad server: a person pastes the list.
- Every result starts with a "verdict". Lead with it, then the evidence. Ratings: safe, review (warnings),
  fails (the browser will block or break it), unsafe (it harms the visitor). Findings with "assumption": true
  are judgement calls; "source": "static" means read from the code, not seen at run time.
- A clean scan is not proof. Malicious creatives often behave only for some visitors (by country, device or
  time), and threat lists lag new campaigns. Say so when the result is "safe".
- Demo creatives: {", ".join("demo:" + k for k in DEMOS)}. Say the data is synthetic when you use them.

{CREDIT}
"""

_READ_ONLY = ToolAnnotations(read_only_hint=True, destructive_hint=False, idempotent_hint=False, open_world_hint=True)


CREATIVE_FILES = (".html", ".htm", ".js", ".txt", ".json")
LIST_FILES = (".txt", ".csv", ".tsv", ".list", ".hosts")


def _file_refusal(creatives: list[str], threat_lists: list[str] | None) -> str | None:
    """Paths here come from a model, so only creative-like and list-like files are read (see localfiles)."""
    for value, suffixes in [(c, CREATIVE_FILES) for c in creatives] + [(t, LIST_FILES) for t in threat_lists or []]:
        if looks_like_path(value) and (why := refusal(Path(value), suffixes)):
            return f"Refused to read {why}."
    return None


def _checker(threat_lists: list[str] | None) -> ThreatChecker | None:
    checker = ThreatChecker.from_sources(threat_lists)
    return checker if (checker.sources or checker.errors) else None


async def scan_creative_tool(
    creative: str,
    duration_s: float = 8.0,
    click: bool = True,
    static_only: bool = False,
    offline: bool = False,
    threat_lists: list[str] | None = None,
    include_domains: bool = True,
) -> dict[str, Any]:
    """Run a creative in a sandbox and report forced redirects, pop-ups, heavy-ad violations, insecure calls
    and threat-list hits, with the domains to block.

    creative: a file path (.html, .js, or a saved .trace.json), a URL, the creative's HTML or tag itself, or
    demo:malicious / demo:heavy / demo:clean.
    duration_s: seconds to watch before the click (1 to 120). Use 35 or more to confirm a CPU heavy-ad finding.
    click: click the creative afterwards to find the landing page (the landing page itself is never opened).
    static_only: read the source without running it; needs no browser and sees less.
    offline: let no request out of the sandbox.
    threat_lists: files or https feeds of bad domains to check against, on top of the configured ones.
    include_domains: return the per-domain table.
    """
    if why := _file_refusal([creative], threat_lists):
        return {"verdict": f"Not scanned: {why}", "ok": False}
    checker = _checker(threat_lists)
    try:
        report, _ = await scan_async(
            load_creative(creative),
            static_only=static_only,
            duration_s=min(120.0, max(1.0, duration_s)),
            click=click,
            offline=offline,
            threats=checker,
        )
    except SandboxError as exc:
        return {"verdict": f"Not scanned: {exc} Or pass static_only=true to read the source.", "ok": False}
    except ValueError as exc:
        return {"verdict": f"Not scanned: {exc}", "ok": False}
    finally:
        if checker:
            checker.close()
    return report.model_dump(exclude_none=True, exclude=None if include_domains else {"domains"})


def check_domains_tool(domains: list[str], threat_lists: list[str] | None = None) -> dict[str, Any]:
    """Look domains or URLs up in the malware and phishing lists.

    domains: domains or URLs. Prefix one with demo: (demo:claim-prize-now.example) to use the synthetic list.
    threat_lists: files or https feeds to check against, on top of the configured ones.
    """
    if why := _file_refusal([], threat_lists):
        return {"verdict": f"Not checked: {why}", "ok": False}
    is_demo = any(d.lower().startswith("demo:") for d in domains)
    wanted = [d[5:] if d.lower().startswith("demo:") else d for d in domains]
    checker = ThreatChecker.from_sources(threat_lists, use_env=not is_demo)
    if is_demo:
        checker.lists.append(demo_threats())
    if not checker.sources:
        return {
            "verdict": "Not checked: no threat list is configured. Pass threat_lists, or set SAFE_BROWSING_API_KEY "
            "or URLHAUS_AUTH_KEY in the server's environment.",
            "ok": False,
        }
    try:
        hits, summary = checker.check(wanted)
    finally:
        checker.close()
    rows = [{"input": d, "domain": root_domain(d), "lists": hits.get(host_of(d), [])} for d in wanted]
    listed = sum(1 for r in rows if r["lists"])
    return {
        "verdict": f"{listed} of {len(rows)} on a threat list."
        if listed
        else f"None of the {len(rows)} is on a threat list. That does not make them safe: lists lag new campaigns.",
        "ok": listed == 0,
        "results": rows,
        "check": summary.model_dump(),
    }


async def build_block_list_tool(
    creatives: list[str],
    format: str = "gam",
    add_domains: list[str] | None = None,
    static_only: bool = False,
    threat_lists: list[str] | None = None,
) -> dict[str, Any]:
    """Scan creatives and return the advertiser domains to block, as text to paste into an ad server.

    creatives: file paths, URLs, HTML, saved traces or demo:<name>, as for scan_creative.
    format: gam (Google Ad Manager > Protections > Advertiser URLs), springserve (Advertiser Domain List),
    csv, json or text.
    add_domains: domains to add by hand.
    """
    fmt = format.lower()
    if fmt not in FORMATS:
        return {"verdict": f"Not built: format must be one of {', '.join(FORMATS)}.", "ok": False}
    if why := _file_refusal(creatives, threat_lists):
        return {"verdict": f"Not built: {why}", "ok": False}
    checker = _checker(threat_lists)
    reports = []
    try:
        for value in creatives:
            report, _ = await scan_async(load_creative(value), static_only=static_only, threats=checker)
            reports.append(report)
    except SandboxError as exc:
        return {"verdict": f"Not built: {exc} Or pass static_only=true to read the sources.", "ok": False}
    except ValueError as exc:
        return {"verdict": f"Not built: {exc}", "ok": False}
    finally:
        if checker:
            checker.close()
    bl = build_block_list(reports, extra=add_domains)
    return {
        "verdict": f"{len(bl.entries)} domain(s) to block from {len(reports)} creative(s)."
        if bl.entries
        else f"Nothing to block from {len(reports)} creative(s).",
        "ok": True,
        "format": fmt,
        "block_list": format_block_list(bl, fmt),
        "how_to_use": how_to_use(fmt, len(bl.entries)),
        "entries": [e.model_dump() for e in bl.entries],
        "creatives": [{"name": r.name, "rating": r.rating, "verdict": r.verdict} for r in reports],
        "notes": bl.notes,
    }


def build_server() -> MCPServer:
    server: MCPServer = MCPServer(
        name="creative-safety-scanner",
        title="Creative Safety Scanner",
        instructions=INSTRUCTIONS,
        version=__version__,
    )
    server.add_tool(scan_creative_tool, name="scan_creative", title="Scan an ad creative", annotations=_READ_ONLY)
    server.add_tool(
        check_domains_tool, name="check_domains", title="Check domains against threat lists", annotations=_READ_ONLY
    )
    server.add_tool(
        build_block_list_tool, name="build_block_list", title="Build an ad server block list", annotations=_READ_ONLY
    )
    return server
