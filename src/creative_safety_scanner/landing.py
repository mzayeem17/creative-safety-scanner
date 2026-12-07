"""Follow a click URL to where it ends up.

A click on an ad usually goes through one or more click trackers before it reaches the advertiser. Blocking the
first hop would block the ad server, so the chain is followed with plain HTTP requests (no JavaScript, headers
only) to find the last one. Private addresses are never contacted.
"""

from __future__ import annotations

from urllib.parse import urljoin

import httpx

from creative_safety_scanner.domains import scheme_of
from creative_safety_scanner.netguard import Resolver, blocked_reason, peer_blocked, system_resolver

MAX_HOPS = 10
USER_AGENT = "Mozilla/5.0 (compatible; creative-safety-scanner)"


def follow(url: str, client: httpx.Client, *, max_hops: int = MAX_HOPS, resolve: Resolver | None = None) -> list[str]:
    """The URLs a click passes through, first to last. A chain of one means it could not be followed."""
    chain = [url]
    current = url
    for _ in range(max_hops):
        if scheme_of(current) not in ("http", "https") or blocked_reason(current, resolve=resolve):
            break
        try:
            with client.stream("GET", current, follow_redirects=False, headers={"User-Agent": USER_AGENT}) as res:
                if peer_blocked(res):
                    break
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


def follow_all(
    urls: list[str], client: httpx.Client | None = None, *, limit: int = 8, resolve: Resolver | None = None
) -> dict[str, list[str]]:
    """Chains for the first few distinct URLs. With no client, one is made and closed."""
    own = client is None
    http = client or httpx.Client(timeout=10)
    if own and resolve is None:
        resolve = system_resolver
    try:
        return {u: follow(u, http, resolve=resolve) for u in list(dict.fromkeys(urls))[:limit]}
    finally:
        if own:
            http.close()
