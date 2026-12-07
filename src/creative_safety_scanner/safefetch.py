"""GET a URL from the public internet only, checking every redirect hop (see netguard)."""

from __future__ import annotations

from collections.abc import Iterator
from contextlib import contextmanager
from urllib.parse import urljoin

import httpx

from creative_safety_scanner.netguard import Resolver, blocked_reason, peer_blocked

MAX_HOPS = 5


class Refused(ValueError):
    """The URL, or a redirect on the way, points somewhere a scan must not go."""


@contextmanager
def stream_public(
    client: httpx.Client,
    url: str,
    *,
    resolve: Resolver | None,
    allow_private: bool = False,
    headers: dict[str, str] | None = None,
    max_hops: int = MAX_HOPS,
) -> Iterator[httpx.Response]:
    """The final response for `url`, body not yet read. Raises Refused or httpx.HTTPError."""
    current = url
    for _ in range(max_hops + 1):
        if not current.lower().startswith(("http://", "https://")):
            raise Refused("only http(s) URLs are fetched")
        if not allow_private and (why := blocked_reason(current, resolve=resolve)):
            raise Refused(why)
        with client.stream("GET", current, follow_redirects=False, headers=headers) as res:
            if not allow_private and (why := peer_blocked(res)):
                raise Refused(why)
            location = res.headers.get("location") if res.is_redirect else None
            if not location:
                yield res
                return
        current = urljoin(current, location)
    raise Refused(f"more than {max_hops} redirects")
