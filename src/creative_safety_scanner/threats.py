"""Check domains against malware and phishing lists.

Three kinds of source, all optional:

- **List files and feeds**: any plain-text list of domains or URLs, or a hosts file, from disk or over https.
- **Google Safe Browsing** (v5 `urls:search`), when `SAFE_BROWSING_API_KEY` is set. Non-commercial use only.
- **URLhaus** (abuse.ch host lookup), when `URLHAUS_AUTH_KEY` is set.

Only domains and landing URLs are sent to the two APIs, never the creative.
"""

from __future__ import annotations

import hashlib
import os
import time
from dataclasses import dataclass, field
from pathlib import Path

import httpx

from creative_safety_scanner.domains import host_of, parents
from creative_safety_scanner.models import ThreatCheck
from creative_safety_scanner.netguard import system_resolver
from creative_safety_scanner.safefetch import stream_public

SAFE_BROWSING_URL = "https://safebrowsing.googleapis.com/v5/urls:search"
URLHAUS_URL = "https://urlhaus-api.abuse.ch/v1/host/"
MAX_FEED_BYTES = 50 * 1024 * 1024
FEED_TTL_S = 6 * 3600
#: URLhaus is asked one host at a time, so only this many are sent, landing domains first.
URLHAUS_MAX_HOSTS = 40
USER_AGENT = "creative-safety-scanner"


@dataclass
class ThreatList:
    name: str
    hosts: set[str] = field(default_factory=set)

    def match(self, host: str) -> bool:
        """True when the host, or a parent of it down to the registrable domain, is on the list."""
        return any(p in self.hosts for p in parents(host.lower()))


def parse_list(text: str, name: str) -> ThreatList:
    """Read a domain list, a URL list or a hosts file. Comments (#, !, ;) and blank lines are skipped."""
    out = ThreatList(name)
    for raw in text.splitlines():
        line = raw.split("#", 1)[0].strip()
        if not line or line[0] in "!;[":
            continue
        parts = line.replace(",", " ").split()
        token = parts[1] if len(parts) > 1 and parts[0] in ("0.0.0.0", "127.0.0.1", "::", "::1") else parts[0]
        token = token.strip("\"'").removeprefix("||").split("^", 1)[0]
        host = host_of(token)
        if host and "." in host and host not in ("localhost", "0.0.0.0"):
            out.hosts.add(host)
    return out


def _cache_dir() -> Path | None:
    value = os.environ.get("CSS_CACHE_DIR", "").strip()
    if value.lower() in ("off", "none", "0"):
        return None
    return Path(value).expanduser() if value else Path.home() / ".cache" / "creative-safety-scanner"


class ThreatChecker:
    """Holds the lists and API keys for one run."""

    def __init__(
        self,
        lists: list[ThreatList] | None = None,
        *,
        safe_browsing_key: str | None = None,
        urlhaus_key: str | None = None,
        client: httpx.Client | None = None,
    ) -> None:
        self.lists = list(lists or [])
        self.safe_browsing_key = safe_browsing_key or None
        self.urlhaus_key = urlhaus_key or None
        self._client = client
        self._own_client = client is None
        self.errors: list[str] = []

    @classmethod
    def from_sources(
        cls,
        sources: list[str] | None = None,
        *,
        use_env: bool = True,
        client: httpx.Client | None = None,
        cache_dir: Path | bool | None = True,
    ) -> ThreatChecker:
        """Lists from file paths and https URLs, plus `CSS_THREAT_LISTS` and the API keys from the environment."""
        wanted = list(sources or [])
        if use_env:
            wanted += [s.strip() for s in os.environ.get("CSS_THREAT_LISTS", "").split(",") if s.strip()]
        checker = cls(
            safe_browsing_key=os.environ.get("SAFE_BROWSING_API_KEY", "").strip() if use_env else None,
            urlhaus_key=os.environ.get("URLHAUS_AUTH_KEY", "").strip() if use_env else None,
            client=client,
        )
        cache = _cache_dir() if cache_dir is True else (cache_dir or None)
        for src in dict.fromkeys(wanted):
            try:
                checker.lists.append(checker._load(src, cache))
            except httpx.HTTPError as exc:
                # httpx puts the full URL in its messages, and feed URLs often carry a key.
                checker.errors.append(f"List {_label(src)} could not be read: {_short(exc)}")
            except OSError as exc:
                checker.errors.append(f"List {_label(src)} could not be read: {exc.strerror or type(exc).__name__}")
            except ValueError as exc:
                checker.errors.append(f"List {_label(src)} could not be read: {exc}")
        return checker

    @property
    def client(self) -> httpx.Client:
        if self._client is None:
            self._client = httpx.Client(timeout=20, follow_redirects=False, headers={"User-Agent": USER_AGENT})
        return self._client

    def close(self) -> None:
        if self._own_client and self._client is not None:
            self._client.close()
            self._client = None

    @property
    def sources(self) -> list[str]:
        names = [f"{t.name} ({len(t.hosts)} hosts)" for t in self.lists]
        if self.safe_browsing_key:
            names.append("Google Safe Browsing")
        if self.urlhaus_key:
            names.append("URLhaus")
        return names

    def _load(self, src: str, cache: Path | None) -> ThreatList:
        if not src.lower().startswith(("http://", "https://")):
            path = Path(src).expanduser()
            return parse_list(path.read_text("utf-8", "replace"), path.name)
        if src.lower().startswith("http://"):
            raise ValueError("feeds must be fetched over https")
        name = _label(src)
        cached = cache / f"feed-{hashlib.sha256(src.encode()).hexdigest()[:24]}.txt" if cache else None
        if cached and cached.is_file() and time.time() - cached.stat().st_mtime < FEED_TTL_S:
            return parse_list(cached.read_text("utf-8", "replace"), name)
        resolve = system_resolver if self._own_client else None
        with stream_public(self.client, src, resolve=resolve) as res:
            res.raise_for_status()
            body = bytearray()
            for chunk in res.iter_bytes():
                body += chunk
                if len(body) > MAX_FEED_BYTES:
                    raise ValueError("the feed is larger than 50 MB")
        text = bytes(body).decode("utf-8", "replace")
        if cached:
            try:
                cached.parent.mkdir(parents=True, exist_ok=True)
                cached.write_text(text, "utf-8")
            except OSError:
                pass
        return parse_list(text, name)

    def check(self, urls: list[str], *, priority: list[str] | None = None) -> tuple[dict[str, list[str]], ThreatCheck]:
        """Which hosts are on which lists.

        urls: URLs or domains. priority: the ones that matter most (landing pages); they are sent first where
        an API limits how many can be asked. Returns {host: [list names]} and a summary of what was asked.
        """
        hosts = list(dict.fromkeys(h for h in (host_of(u) for u in urls) if h and "." in h))
        first = [h for h in dict.fromkeys(host_of(u) for u in (priority or [])) if h in hosts]
        ordered = first + [h for h in hosts if h not in first]
        hits: dict[str, list[str]] = {}
        errors = list(self.errors)

        for host in ordered:
            for lst in self.lists:
                if lst.match(host):
                    hits.setdefault(host, []).append(lst.name)
        if self.safe_browsing_key and ordered:
            try:
                for host, kinds in self._safe_browsing(ordered).items():
                    hits.setdefault(host, []).append(f"Google Safe Browsing ({', '.join(kinds)})")
            except (httpx.HTTPError, ValueError) as exc:
                errors.append(f"Google Safe Browsing could not be asked: {_short(exc)}")
        if self.urlhaus_key and ordered:
            try:
                for host in self._urlhaus(ordered[:URLHAUS_MAX_HOSTS]):
                    hits.setdefault(host, []).append("URLhaus (malware distribution)")
            except (httpx.HTTPError, ValueError) as exc:
                errors.append(f"URLhaus could not be asked: {_short(exc)}")
            if len(ordered) > URLHAUS_MAX_HOSTS:
                errors.append(f"URLhaus was asked about the first {URLHAUS_MAX_HOSTS} of {len(ordered)} hosts only.")
        return hits, ThreatCheck(lists=self.sources, checked=len(ordered), hits=len(hits), errors=errors)

    def _safe_browsing(self, hosts: list[str]) -> dict[str, list[str]]:
        found: dict[str, list[str]] = {}
        for i in range(0, len(hosts), 50):
            batch = hosts[i : i + 50]
            res = self.client.get(
                SAFE_BROWSING_URL,
                params=[("urls", f"{h}/") for h in batch],
                headers={"X-Goog-Api-Key": self.safe_browsing_key or ""},
            )
            res.raise_for_status()
            for threat in res.json().get("threats") or []:
                hit = host_of(str(threat.get("url", "")))
                kinds = [str(k).replace("_", " ").lower() for k in threat.get("threatTypes") or []] or ["listed"]
                for host in batch:
                    if hit and hit in parents(host):
                        found.setdefault(host, [])
                        found[host] += [k for k in kinds if k not in found[host]]
        return found

    def _urlhaus(self, hosts: list[str]) -> list[str]:
        found = []
        for host in hosts:
            res = self.client.post(URLHAUS_URL, data={"host": host}, headers={"Auth-Key": self.urlhaus_key or ""})
            res.raise_for_status()
            doc = res.json()
            if doc.get("query_status") == "ok" and any(
                u.get("url_status") == "online" for u in doc.get("urls") or [{"url_status": "online"}]
            ):
                found.append(host)
        return found


def _label(src: str) -> str:
    """A name for a list that never shows a key or token that may be part of a feed URL."""
    if src.lower().startswith(("http://", "https://")):
        return host_of(src) or "feed"
    return Path(src).name


def _short(exc: Exception) -> str:
    if isinstance(exc, httpx.HTTPStatusError):
        return f"HTTP {exc.response.status_code}"
    return type(exc).__name__
