"""Follow a click URL to where it ends up.

A click on an ad usually goes through one or more click trackers before it reaches the advertiser. Blocking the
first hop would block the ad server, so the chain is followed with plain HTTP requests (no JavaScript, headers
only) to find the last one. Private addresses are never contacted.
"""

from __future__ import annotations

from urllib.parse import urljoin

import httpx

from creative_safety_scanner.domains import host_of, scheme_of
from creative_safety_scanner.sandbox import is_private_host

MAX_HOPS = 10
USER_AGENT = "Mozilla/5.0 (compatible; creative-safety-scanner)"


def follow(url: str, client: httpx.Client, *, max_hops: int = MAX_HOPS) -> list[str]:
    """The URLs a click passes through, first to last. A chain of one means it could not be followed."""
    chain = [url]
    current = url
    for _ in range(max_hops):
        if scheme_of(current) not in ("http", "https") or is_private_host(host_of(current)):
            break
        try:
            with client.stream("GET", current, follow_redirects=False, headers={"User-Agent": USER_AGENT}) as res:
                location = res.headers.get("location") if res.is_redirect else None
        except (httpx.HTTPError, ValueError):
            break
        if not location:
            break
        current = urljoin(current, location)
        if current in chain:
            break
        chain.append(current)
    return chain


def follow_all(urls: list[str], client: httpx.Client | None = None, *, limit: int = 8) -> dict[str, list[str]]:
    """Chains for the first few distinct URLs. With no client, one is made and closed."""
    own = client is None
    http = client or httpx.Client(timeout=10)
    try:
        return {u: follow(u, http) for u in list(dict.fromkeys(urls))[:limit]}
    finally:
        if own:
            http.close()
