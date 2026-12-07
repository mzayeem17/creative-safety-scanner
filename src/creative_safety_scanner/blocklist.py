"""Block lists ready to paste into an ad server.

Nothing here talks to an ad server: the output is text for a person to review and paste.
"""

from __future__ import annotations

import csv
import io
from typing import Literal

from pydantic import BaseModel, Field

from creative_safety_scanner.domains import host_of, is_ip, to_ascii
from creative_safety_scanner.models import Report

Format = Literal["gam", "springserve", "csv", "json", "text"]
FORMATS: tuple[Format, ...] = ("gam", "springserve", "csv", "json", "text")
#: Google Ad Manager takes at most this many advertiser URLs per paste (and 25,000 per protection).
GAM_CHUNK = 2000
GAM_MAX = 25_000


class BlockEntry(BaseModel):
    domain: str
    reasons: list[str] = Field(default_factory=list)
    creatives: list[str] = Field(default_factory=list)


class BlockList(BaseModel):
    entries: list[BlockEntry] = Field(default_factory=list)
    #: Creatives that were unsafe but gave no domain to block.
    unresolved: list[str] = Field(default_factory=list)
    notes: list[str] = Field(default_factory=list)

    @property
    def domains(self) -> list[str]:
        return [e.domain for e in self.entries]


def build_block_list(reports: list[Report], *, extra: list[str] | None = None) -> BlockList:
    """One de-duplicated list from any number of scan reports, plus domains you add by hand."""
    by_domain: dict[str, BlockEntry] = {}
    out = BlockList()
    for r in reports:
        for domain, reason in r.block.items():
            key = to_ascii(domain)
            if not key or is_ip(key):
                out.notes.append(f"{domain} is an IP address; ad servers block by domain, so it was left out.")
                continue
            e = by_domain.setdefault(key, BlockEntry(domain=key))
            if reason not in e.reasons:
                e.reasons.append(reason)
            if r.name and r.name not in e.creatives:
                e.creatives.append(r.name)
        if r.rating == "unsafe" and not r.block:
            out.unresolved.append(r.name or "creative")
    for raw in extra or []:
        key = to_ascii(host_of(raw))
        if key and "." in key and not is_ip(key):
            e = by_domain.setdefault(key, BlockEntry(domain=key))
            if "added by hand" not in e.reasons:
                e.reasons.append("added by hand")
    out.entries = sorted(by_domain.values(), key=lambda e: e.domain)
    if out.unresolved:
        out.notes.append(
            f"{len(out.unresolved)} unsafe creative(s) gave no domain to block ({', '.join(out.unresolved[:5])}). "
            "Block those by creative or buyer in the ad server."
        )
    return out


def format_block_list(bl: BlockList, fmt: Format = "gam") -> str:
    """The list in the shape the target takes.

    gam: one domain per line, for Protections > Ad content > Advertiser URLs (blocks the domain and all its
    subdomains and paths). Lists over 2,000 lines are split into blocks separated by a blank line, because
    that is the most GAM takes in one paste.
    springserve: one domain per line, for an Advertiser Domain List used as a blocklist.
    csv: domain, reasons and creatives, for review. json: the same, structured. text: for reading.
    """
    domains = bl.domains
    if fmt == "gam":
        chunks = [domains[i : i + GAM_CHUNK] for i in range(0, len(domains[:GAM_MAX]), GAM_CHUNK)]
        return "\n\n".join("\n".join(c) for c in chunks)
    if fmt == "springserve":
        return "\n".join(domains)
    if fmt == "csv":
        buf = io.StringIO()
        w = csv.writer(buf, lineterminator="\n")
        w.writerow(["domain", "reasons", "creatives"])
        for e in bl.entries:
            w.writerow([e.domain, "; ".join(e.reasons), "; ".join(e.creatives)])
        return buf.getvalue().rstrip("\n")
    if fmt == "json":
        return bl.model_dump_json(indent=2)
    if not bl.entries:
        return "Nothing to block."
    width = max(len(d) for d in domains)
    return "\n".join(f"{e.domain.ljust(width)}  {'; '.join(e.reasons)}" for e in bl.entries)


def how_to_use(fmt: Format, count: int) -> str:
    """One line on where the list goes."""
    if fmt == "gam":
        more = f" Paste one block at a time ({GAM_CHUNK} per paste)." if count > GAM_CHUNK else ""
        cut = f" Only the first {GAM_MAX} fit in one protection." if count > GAM_MAX else ""
        return (
            "Google Ad Manager: Brand safety > Protections > New protection > Ad content > Advertiser URLs > Add, "
            f"then paste.{more}{cut} It blocks ads that click through to these domains in Open Auction, Private "
            "Auction and First Look, and can take up to 4 hours."
        )
    if fmt == "springserve":
        return (
            "SpringServe: Targeting > Advertiser Domain Lists > new list, paste or upload, then select it as a "
            "blocklist under Advertiser Domain on the supply tag or supply partner."
        )
    return ""
