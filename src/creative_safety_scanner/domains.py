"""URL and domain helpers."""

from __future__ import annotations

from functools import lru_cache
from urllib.parse import urlsplit

from publicsuffixlist import PublicSuffixList

WEB_SCHEMES = ("http", "https", "ws", "wss")


@lru_cache(maxsize=1)
def _psl() -> PublicSuffixList:
    return PublicSuffixList()


def host_of(url: str) -> str:
    """The lower-case host of a URL, or of a bare domain. Empty when there is none."""
    value = url.strip()
    if not value:
        return ""
    if "://" not in value and not value.startswith("//"):
        value = "//" + value
    try:
        return (urlsplit(value).hostname or "").lower().rstrip(".")
    except ValueError:
        return ""


def scheme_of(url: str) -> str:
    try:
        return urlsplit(url.strip()).scheme.lower()
    except ValueError:
        return ""


def is_ip(host: str) -> bool:
    h = host.strip("[]")
    return ":" in h or (h.replace(".", "").isdigit() and h.count(".") == 3)


def root_domain(url_or_host: str) -> str:
    """The registrable domain (example.co.uk for ads.example.co.uk). IPs and unknown suffixes come back whole."""
    host = host_of(url_or_host)
    if not host or is_ip(host):
        return host
    return _psl().privatesuffix(host) or host


def to_ascii(domain: str) -> str:
    """Punycode form, which is what ad servers accept for internationalised names."""
    try:
        return domain.encode("idna").decode("ascii").lower()
    except UnicodeError:
        return domain.lower()


def parents(host: str) -> list[str]:
    """The host and each parent down to the registrable domain: a.b.example.com, b.example.com, example.com."""
    root = root_domain(host)
    out = [host]
    while out[-1] != root and "." in out[-1]:
        out.append(out[-1].split(".", 1)[1])
    return out
