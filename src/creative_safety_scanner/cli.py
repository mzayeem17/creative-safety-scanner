"""Command line: `creative-safety-scanner scan creative.html` and friends."""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Annotated

import typer

from creative_safety_scanner import __version__
from creative_safety_scanner.blocklist import FORMATS, Format, build_block_list, format_block_list, how_to_use
from creative_safety_scanner.demo import DEMOS, demo_threats
from creative_safety_scanner.domains import host_of, root_domain
from creative_safety_scanner.models import Report, Trace
from creative_safety_scanner.sandbox import SandboxError
from creative_safety_scanner.scan import Creative, load_creative, scan
from creative_safety_scanner.text import render_report
from creative_safety_scanner.threats import ThreatChecker

app = typer.Typer(help="Creative safety scanner. OpenAds by Zayeem.", no_args_is_help=True, add_completion=False)

Lists = Annotated[
    list[str] | None,
    typer.Option("--lists", "-l", help="A threat list: a file or an https feed of domains or URLs. Repeatable."),
]


def _version(value: bool) -> None:
    if value:
        typer.echo(f"creative-safety-scanner {__version__}")
        raise typer.Exit()


@app.callback()
def main(
    version: Annotated[
        bool, typer.Option("--version", callback=_version, is_eager=True, help="Show the version.")
    ] = False,
) -> None:
    """Run an ad creative in a sandbox and say whether it is safe to serve."""


def _format(value: str | None) -> Format | None:
    if value is None:
        return None
    if value.lower() not in FORMATS:
        raise typer.BadParameter(f"choose one of: {', '.join(FORMATS)}", param_hint="--format / --block-list")
    return value.lower()  # type: ignore[return-value]


def _size(value: str) -> tuple[int, int]:
    try:
        w, h = (int(x) for x in value.lower().split("x"))
    except ValueError as exc:
        raise typer.BadParameter("use WIDTHxHEIGHT, for example 300x250", param_hint="--size") from exc
    if not (1 <= w <= 4000 and 1 <= h <= 4000):
        raise typer.BadParameter("width and height must be between 1 and 4000", param_hint="--size")
    return w, h


def _checker(lists: list[str] | None, no_env: bool = False) -> ThreatChecker | None:
    checker = ThreatChecker.from_sources(lists, use_env=not no_env)
    return checker if (checker.sources or checker.errors) else None


def _read(value: str) -> Creative:
    if value == "-":
        return load_creative(sys.stdin.read(), name="stdin")
    return load_creative(value)


def _scan_all(
    creatives: list[str], checker: ThreatChecker | None, **options: object
) -> list[tuple[Report, Trace | None]]:
    out = []
    for value in creatives:
        try:
            c = _read(value)
            # Demo creatives use the synthetic list unless the user brought their own.
            out.append(scan(c, threats=checker, **options))
        except SandboxError as exc:
            typer.echo(f"{exc}\nOr read the source without running it: add --static.", err=True)
            raise typer.Exit(2) from exc
        except ValueError as exc:
            raise typer.BadParameter(str(exc), param_hint="creative") from exc
    return out


@app.command("scan")
def scan_cmd(
    creatives: Annotated[
        list[str],
        typer.Argument(
            help="A creative: an .html / .js file, a URL, a saved trace (.json), '-' for stdin, or demo:<name>"
        ),
    ],
    static: Annotated[
        bool, typer.Option("--static", help="Read the source only; do not run it (no browser needed)")
    ] = False,
    live: Annotated[
        bool, typer.Option("--live", help="Run a demo creative in the sandbox instead of its recording")
    ] = False,
    duration: Annotated[
        float, typer.Option("--duration", "-d", min=1, max=120, help="Seconds to watch before the click")
    ] = 8.0,
    no_click: Annotated[bool, typer.Option("--no-click", help="Do not click the creative")] = False,
    offline: Annotated[bool, typer.Option("--offline", help="Let no request out of the sandbox")] = False,
    no_follow: Annotated[
        bool, typer.Option("--no-follow", help="Do not follow the click URL to the landing page")
    ] = False,
    size: Annotated[str, typer.Option("--size", help="Ad slot size")] = "300x250",
    lists: Lists = None,
    block_list: Annotated[
        str | None, typer.Option("--block-list", "-b", help=f"Also print a block list: {', '.join(FORMATS)}")
    ] = None,
    save_trace: Annotated[
        Path | None, typer.Option("--save-trace", help="Folder to save each recording in, to re-analyse later")
    ] = None,
    allow_private: Annotated[
        bool, typer.Option("--allow-private", help="Allow calls to localhost and private IPs")
    ] = False,
    no_domains: Annotated[bool, typer.Option("--no-domains", help="Leave out the per-domain table")] = False,
    as_json: Annotated[bool, typer.Option("--json", help="Print JSON")] = False,
) -> None:
    """Scan one or more creatives: forced redirects, pop-ups, heavy ads, insecure calls and threat-list hits."""
    fmt = _format(block_list)
    w, h = _size(size)
    checker = _checker(lists)
    try:
        results = _scan_all(
            creatives,
            checker,
            static_only=static,
            live=live,
            duration_s=duration,
            click=not no_click,
            offline=offline,
            follow=not no_follow,
            allow_private=allow_private,
            width=w,
            height=h,
        )
    finally:
        if checker:
            checker.close()
    reports = [r for r, _ in results]
    if save_trace:
        save_trace.mkdir(parents=True, exist_ok=True)
        for n, (r, trace) in enumerate(results, 1):
            if trace is not None:
                safe = "".join(ch if ch.isalnum() or ch in "-_." else "-" for ch in (r.name or "creative"))[:60]
                (save_trace / f"{n:02d}-{safe}.trace.json").write_text(trace.model_dump_json(indent=1), "utf-8")
    bl = build_block_list(reports)
    if as_json:
        docs = [r.model_dump(exclude_none=True) for r in reports]
        payload: object = (
            docs[0] if len(docs) == 1 and fmt is None else {"reports": docs, "block_list": bl.model_dump()}
        )
        typer.echo(json.dumps(payload, indent=2))
    else:
        for n, r in enumerate(reports):
            if n:
                typer.echo("\n" + "=" * 78 + "\n")
            typer.echo(render_report(r, domains=not no_domains))
        if len(reports) > 1:
            counts = {k: sum(1 for r in reports if r.rating == k) for k in ("unsafe", "fails", "review", "safe")}
            typer.echo("\n" + "=" * 78)
            typer.echo(
                f"\n{len(reports)} creatives: {counts['unsafe']} unsafe, {counts['fails']} failing checks, "
                f"{counts['review']} to review, {counts['safe']} safe."
            )
        if fmt:
            typer.echo(f"\nBlock list ({fmt}, {len(bl.entries)} domains)")
            if bl.entries and how_to_use(fmt, len(bl.entries)):
                typer.echo(how_to_use(fmt, len(bl.entries)))
            typer.echo("")
            typer.echo(format_block_list(bl, fmt) or "Nothing to block.")
            for note in bl.notes:
                typer.echo(f"Note: {note}")
    raise typer.Exit(0 if all(r.ok for r in reports) else 1)


@app.command()
def blocklist(
    sources: Annotated[
        list[str],
        typer.Argument(help="Creatives to scan, saved traces (.json), or demo:<name>"),
    ],
    fmt: Annotated[str, typer.Option("--format", "-f", help=f"One of: {', '.join(FORMATS)}")] = "gam",
    add: Annotated[list[str] | None, typer.Option("--add", help="A domain to add by hand. Repeatable.")] = None,
    static: Annotated[bool, typer.Option("--static", help="Read the sources only; do not run them")] = False,
    duration: Annotated[float, typer.Option("--duration", "-d", min=1, max=120)] = 8.0,
    lists: Lists = None,
    output: Annotated[Path | None, typer.Option("--output", "-o", help="Write the list to this file")] = None,
) -> None:
    """Scan creatives and print only the block list, ready to paste into Google Ad Manager or SpringServe."""
    chosen = _format(fmt) or "gam"
    checker = _checker(lists)
    try:
        results = _scan_all(sources, checker, static_only=static, duration_s=duration)
    finally:
        if checker:
            checker.close()
    bl = build_block_list([r for r, _ in results], extra=add)
    text = format_block_list(bl, chosen)
    if output:
        output.write_text(text + "\n", "utf-8")
        typer.echo(f"Wrote {len(bl.entries)} domains to {output}.", err=True)
    else:
        typer.echo(text)
    if bl.entries and how_to_use(chosen, len(bl.entries)):
        typer.echo(how_to_use(chosen, len(bl.entries)), err=True)
    for note in bl.notes:
        typer.echo(f"Note: {note}", err=True)
    if not bl.entries and chosen in ("gam", "springserve"):
        typer.echo("Nothing to block.", err=True)


@app.command()
def domains(
    names: Annotated[
        list[str], typer.Argument(help="Domains or URLs to look up, or demo:<domain> for the synthetic list")
    ],
    lists: Lists = None,
    as_json: Annotated[bool, typer.Option("--json", help="Print JSON")] = False,
) -> None:
    """Check domains or URLs against the threat lists."""
    is_demo = any(n.lower().startswith("demo:") for n in names)
    wanted = [n[5:] if n.lower().startswith("demo:") else n for n in names]
    checker = ThreatChecker.from_sources(lists, use_env=not is_demo)
    if is_demo:
        checker.lists.append(demo_threats())
    if not checker.sources:
        typer.echo(
            "No threat list to check against. Pass --lists with a file or an https feed, or set "
            "SAFE_BROWSING_API_KEY or URLHAUS_AUTH_KEY.",
            err=True,
        )
        raise typer.Exit(2)
    try:
        hits, summary = checker.check(wanted)
    finally:
        checker.close()
    rows = [
        {"input": n, "host": host_of(n), "domain": root_domain(n), "lists": hits.get(host_of(n), [])} for n in wanted
    ]
    if as_json:
        typer.echo(json.dumps({"results": rows, "check": summary.model_dump()}, indent=2))
    else:
        listed = [r for r in rows if r["lists"]]
        typer.echo(
            f"{len(listed)} of {len(rows)} on a threat list."
            if listed
            else f"None of the {len(rows)} is on a threat list."
        )
        typer.echo(f"Checked against: {', '.join(summary.lists)}")
        for r in rows:
            mark = "✗" if r["lists"] else "✓"
            typer.echo(f"  {mark} {r['host'] or r['input']}" + (f"  —  {'; '.join(r['lists'])}" if r["lists"] else ""))
        for err in summary.errors:
            typer.echo(f"Note: {err}")
        typer.echo("Note: not being on a list does not make a domain safe; lists lag new campaigns by hours or days.")
    raise typer.Exit(1 if any(r["lists"] for r in rows) else 0)


@app.command()
def demo(
    save: Annotated[str | None, typer.Option("--save", help="Write a demo creative's HTML to this file")] = None,
    name: Annotated[str, typer.Option("--name", help="Which creative to save")] = "malicious",
    record: Annotated[
        bool, typer.Option("--record", hidden=True, help="Re-record the demo traces (needs a browser)")
    ] = False,
) -> None:
    """List the synthetic creatives, or save one as an HTML file."""
    if record:  # pragma: no cover - needs a browser; run by hand
        from creative_safety_scanner.demo import record as record_demos

        record_demos()
        return
    if save:
        if name not in DEMOS:
            raise typer.BadParameter(f"choose one of: {', '.join(DEMOS)}", param_hint="--name")
        Path(save).write_text(DEMOS[name].html, "utf-8")
        typer.echo(f"Wrote {save} (synthetic creative '{name}').")
        return
    typer.echo("Synthetic creatives from fictional advertisers. No network, no credentials, no browser needed.\n")
    for key, d in DEMOS.items():
        typer.echo(f"  creative-safety-scanner scan demo:{key:<10} {d.title}")
    typer.echo("\n  creative-safety-scanner blocklist demo:malicious demo:heavy demo:clean --format gam")


@app.command()
def serve() -> None:
    """Run the MCP server on stdio."""
    from creative_safety_scanner.server import build_server

    build_server().run()
