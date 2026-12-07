"""Keep fetches on the public internet (SSRF guard).

A URL from a tag, a redirect or a model is untrusted. Without a check it could point this machine at
its own services or its local network: a cloud metadata endpoint, a router, a database on localhost.
Three checks, used together:

1. ``blocked_reason(url)`` before each request: the host must not be a local name or a non-public
   address, and when it is a name, every address it resolves to must be public.
2. The same check again on every redirect hop (callers follow redirects themselves).
3. ``peer_blocked(response)`` after connecting: the address actually connected to must be public.
   This catches a name that resolved to a public address during check 1 and to a private one a
   moment later (DNS rebinding). The request has gone out by then, but the answer is not read.
"""

from __future__ import annotations

import ipaddress
import os
import socket
from collections.abc import Callable
from typing import Any
from urllib.parse import urlsplit

Resolver = Callable[[str], list[str]]

LOCAL_NAMES = ("localhost", "localhost.localdomain", "ip6-localhost", "ip6-loopback")
LOCAL_SUFFIXES = (".localhost", ".local", ".internal", ".lan", ".home.arpa", ".intranet", ".corp")
_PROXY_VARS = ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY")
REFUSED = "Refused: {why} (allow_private to override)."


def is_public_ip(value: str) -> bool:
    """True only for an address on the public internet."""
    try:
        ip = ipaddress.ip_address(value.strip("[]").split("%", 1)[0])
    except ValueError:
        return False
    if isinstance(ip, ipaddress.IPv6Address):
        inner = ip.ipv4_mapped or ip.sixtofour or (ip.teredo[1] if ip.teredo else None)
        if inner is not None:
            ip = inner
    return bool(ip.is_global) and not ip.is_multicast


def system_resolver(host: str) -> list[str]:
    """Every address the operating system resolves ``host`` to."""
    infos = socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)
    return sorted({str(info[4][0]) for info in infos})


def blocked_reason(url: str, *, resolve: Resolver | None = system_resolver) -> str | None:
    """Why ``url`` must not be fetched, or None when it points at the public internet.

    resolve: how to look a host name up; None skips the lookup (tests and demos that use made-up names).
    """
    try:
        host = (urlsplit(url).hostname or "").lower().rstrip(".")
    except ValueError:
        return "the URL is not valid"
    if not host or host in LOCAL_NAMES or host.endswith(LOCAL_SUFFIXES):
        return "localhost or a local-network name"
    try:
        ipaddress.ip_address(host.split("%", 1)[0])
    except ValueError:
        pass
    else:
        return None if is_public_ip(host) else "a private, loopback, link-local or reserved address"
    if resolve is None:
        return None
    try:
        addresses = resolve(host)
    except (OSError, UnicodeError):
        return None  # does not resolve: the request itself will say so
    for address in addresses:
        if not is_public_ip(address):
            return f"{host} resolves to {address}, which is not a public address"
    return None


def peer_blocked(response: Any) -> str | None:
    """Why the server this response came from is off limits, or None. See check 3 above."""
    if any(os.environ.get(v) or os.environ.get(v.lower()) for v in _PROXY_VARS):
        return None  # the peer is the proxy, which may well be on the local network
    stream = getattr(response, "extensions", {}).get("network_stream")
    if stream is None:
        return None
    try:
        address = stream.get_extra_info("server_addr")
    except Exception:  # a transport without this detail is not a reason to fail
        return None
    if not address:
        return None
    peer = str(address[0])
    return None if is_public_ip(peer) else f"connected to {peer}, which is not a public address"
