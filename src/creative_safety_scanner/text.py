"""Plain-text report: verdict first, then the evidence."""

from __future__ import annotations

from creative_safety_scanner.models import Report

ICON = {"error": "✗", "warning": "!", "info": "·"}
AREA = {
    "redirect": "Redirect",
    "popup": "Pop-up",
    "heavy-ad": "Heavy ad",
    "secure": "Insecure",
    "behaviour": "Behaviour",
    "threat": "Threat list",
    "render": "Render",
}
MODE = {
    "sandbox": "run in the sandbox",
    "recorded": "from a saved sandbox recording",
    "static": "source read only, not run",
}


def _size(n: float) -> str:
    return f"{n / 1024 / 1024:.1f} MB" if n >= 1024 * 1024 else f"{n / 1024:.0f} KB"


def _table(head: list[str], rows: list[list[str]]) -> list[str]:
    widths = [max(len(r[i]) for r in [head, *rows]) for i in range(len(head))]

    def line(cells: list[str]) -> str:
        return "  " + "  ".join(c.ljust(w) for c, w in zip(cells, widths, strict=True)).rstrip()

    return [line(head), line(["-" * w for w in widths]), *(line(r) for r in rows)]


def render_report(r: Report, *, domains: bool = True) -> str:
    out = [r.verdict, ""]
    t = r.totals
    line = f"Creative: {r.name or 'unnamed'} · {MODE[r.mode]}"
    if r.mode != "static":
        line += f" · watched {t.duration_ms / 1000:.0f} s · {t.requests} requests · {_size(t.bytes)}"
        if t.cpu_ms is not None:
            line += f" · {t.cpu_ms / 1000:.1f} s of main-thread time"
    out.append(line)

    if r.findings:
        out += ["", f"Findings ({r.count('error')} errors, {r.count('warning')} warnings)"]
        for f in r.findings:
            tags = (" [read from the source]" if f.source == "static" else "") + (
                " [judgement call]" if f.assumption else ""
            )
            out.append(f"  {ICON[f.severity]} {f.severity.upper()} [{AREA[f.area]}] {f.message}{tags}")
            if f.fix:
                out.append(f"      Fix: {f.fix}")

    if r.paths:
        out += ["", "Where it sends people"]
        for p in r.paths:
            how = "forced, no click" if p.forced else "on click"
            tail = "" if p.followed else "  (not followed)"
            out.append(f"  {how}: " + "  →  ".join(_trim(u) for u in p.chain) + tail)

    if domains and r.domains:
        out += ["", f"Domains ({len(r.domains)})"]
        out += _table(
            ["Domain", "Role", "Requests", "Size", "Threat lists"],
            [
                [
                    d.domain + (" (http)" if d.insecure else ""),
                    ", ".join(d.roles),
                    str(d.requests) if d.requests else "–",
                    _size(d.bytes) if d.bytes else "–",
                    "; ".join(d.threats) or "–",
                ]
                for d in r.domains
            ],
        )

    if r.threats.lists:
        out += [
            "",
            f"Checked {r.threats.checked} hosts against: {', '.join(r.threats.lists)} · {r.threats.hits} hit(s)",
        ]

    if r.block:
        out += ["", f"Block list ({len(r.block)})"]
        width = max(len(d) for d in r.block)
        out += [f"  {d.ljust(width)}  {why}" for d, why in r.block.items()]

    if r.notes:
        out += ["", *(f"Note: {n}" for n in r.notes)]
    return "\n".join(out)


def _trim(url: str, limit: int = 70) -> str:
    return url if len(url) <= limit else url[: limit - 1] + "…"
