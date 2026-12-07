"""Read a creative's source without running it.

This is the fallback when no browser is installed, and a second opinion when one is: code that waits longer
than the scan, or that only runs for some visitors, does not show up in the sandbox but is still in the source.
It reads text with patterns, so it is easy to fool with obfuscation, which is itself reported.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from html import unescape

from creative_safety_scanner.models import Finding

URL = re.compile(r"""(?:https?|wss?):\/\/[^\s"'<>`\\)]+""", re.I)
_TOP_NAV = re.compile(
    r"""\b(?:window\.)?(?:top|parent)(?:\.window)?\.location(?:\.href)?\s*=(?!=)"""
    r"""|\b(?:top|parent)\.location\.(?:replace|assign)\s*\("""
    r"""|\bwindow\.top\.location""",
    re.I,
)
_SELF_NAV = re.compile(
    r"""(?<![.\w])(?:window\.|document\.|self\.)?location(?:\.href)?\s*=(?!=)|\blocation\.(?:replace|assign)\s*\(""",
    re.I,
)
_META_REFRESH = re.compile(r"""<meta[^>]+http-equiv\s*=\s*["']?refresh["']?[^>]*>""", re.I)
_WINDOW_OPEN = re.compile(r"""\bwindow\.open\s*\(|(?<![.\w])open\s*\(\s*["'`]https?:""", re.I)
_DIALOG = re.compile(r"""(?<![.\w])(?:window\.)?(?:alert|confirm|prompt)\s*\(""")
_APP_SCHEME = re.compile(
    r"""["'`]((?:itms-apps|itms-appss|itms|market|intent|tel|sms|whatsapp|tg)://?[^"'`\s]*)""", re.I
)
_PERMISSION = re.compile(
    r"""geolocation\.(?:getCurrentPosition|watchPosition)|Notification\.requestPermission|getUserMedia|getDisplayMedia""",
    re.I,
)
_SYNTHETIC_CLICK = re.compile(r"""\.click\s*\(\s*\)|dispatchEvent\s*\(\s*new\s+MouseEvent""", re.I)
_EXIT_TRAP = re.compile(r"""onbeforeunload|["']beforeunload["']""", re.I)
_MINER = re.compile(r"""coinhive|cryptonight|crypto-?loot|coinimp|minero\.cc|webminepool|stratum\+tcp""", re.I)
_OBFUSCATION = (
    re.compile(r"""\beval\s*\("""),
    re.compile(r"""\batob\s*\("""),
    re.compile(r"""\bunescape\s*\("""),
    re.compile(r"""String\.fromCharCode\s*\("""),
    re.compile(r"""new\s+Function\s*\("""),
    re.compile(r"""(?:\\x[0-9a-f]{2}){12,}""", re.I),
    re.compile(r"""_0x[0-9a-f]{4,}""", re.I),
)
_HREF = re.compile(r"""<a\b[^>]*?\bhref\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+))""", re.I)
_CLICK_TAG = re.compile(r"""\bclick(?:Tag|TAG|_tag|Url|URL|through|Through)\d*\s*[=:]\s*["'`]([^"'`]+)""")
_DOWNLOAD = re.compile(r"""<a\b[^>]*\bdownload\b|\.(?:exe|apk|dmg|msi|scr|bat|pkg)(?:["'?#]|$)""", re.I)


@dataclass
class StaticResult:
    findings: list[Finding] = field(default_factory=list)
    #: URLs a click is meant to reach, as far as the source says.
    landing: list[str] = field(default_factory=list)
    #: Every web URL in the source.
    urls: list[str] = field(default_factory=list)


def _add(out: list[Finding], severity: str, area: str, code: str, message: str, **kw: object) -> None:
    out.append(Finding(severity=severity, area=area, code=code, message=message, source="static", **kw))


def _unique(items: list[str]) -> list[str]:
    return list(dict.fromkeys(i for i in items if i))


def scan_source(source: str) -> StaticResult:
    """Findings and URLs from the creative's HTML or JavaScript."""
    res = StaticResult()
    text = source
    out = res.findings
    res.urls = _unique([unescape(u).rstrip(".,;") for u in URL.findall(text)])
    hrefs = [unescape(a or b or c) for a, b, c in _HREF.findall(text)]
    res.landing = _unique(
        [h for h in hrefs if h.lower().startswith(("http://", "https://"))]
        + [unescape(u) for u in _CLICK_TAG.findall(text) if u.lower().startswith(("http://", "https://"))]
    )

    insecure = _unique(
        [u for u in res.urls if u.lower().startswith(("http://", "ws://")) and "w3.org" not in u.lower()]
    )
    if insecure:
        _add(
            out,
            "error",
            "secure",
            "insecure-url-in-source",
            f"The source names {len(insecure)} insecure URL{'s' if len(insecure) != 1 else ''} (http:// or ws://), "
            f"for example {insecure[0][:120]}. On an https page the browser blocks or rewrites these.",
            subject=insecure[0],
            fix="Use https:// (or wss://) for every call.",
        )
    if _TOP_NAV.search(text):
        _add(
            out,
            "error",
            "redirect",
            "top-navigation-in-source",
            "The code sets the location of the top or parent window. That takes the visitor off the page, with or "
            "without a click.",
            fix="A creative must only navigate through a user click on its own link. Remove the top/parent navigation.",
        )
    elif _SELF_NAV.search(text):
        _add(
            out,
            "warning",
            "redirect",
            "navigation-in-source",
            "The code sets `location`. Inside an ad's frame that replaces the ad; in a tag written straight into the "
            "page it redirects the whole page.",
            assumption=True,
        )
    if m := _META_REFRESH.search(text):
        _add(
            out,
            "warning",
            "redirect",
            "meta-refresh",
            f"The markup has a meta refresh ({m.group(0)[:100]}), which reloads or redirects without a click.",
        )
    if schemes := _unique([s for s in _APP_SCHEME.findall(text) if not s.lower().startswith(("tel", "sms"))]):
        _add(
            out,
            "warning",
            "redirect",
            "app-link-in-source",
            f"The source has an app or app-store link ({schemes[0][:80]}). Opened without a click, it throws the "
            "visitor into the store.",
            subject=schemes[0],
            assumption=True,
        )
    if _WINDOW_OPEN.search(text):
        _add(
            out,
            "warning",
            "popup",
            "window-open-in-source",
            "The code calls window.open. That is normal inside a click handler and a pop-up anywhere else; reading "
            "the source cannot tell which.",
            assumption=True,
        )
    if _DIALOG.search(text):
        _add(
            out,
            "warning",
            "popup",
            "dialog-in-source",
            "The code calls alert, confirm or prompt. Dialogs from an ad are the mark of scareware and are not "
            "allowed by ad policies.",
        )
    if m := _PERMISSION.search(text):
        _add(
            out,
            "error",
            "behaviour",
            "permission-in-source",
            f"The code asks for a browser permission ({m.group(0)}). An ad has no reason to.",
        )
    if _DOWNLOAD.search(text):
        _add(
            out,
            "error",
            "behaviour",
            "download-in-source",
            "The source links to a file download (a `download` link, or an .exe / .apk / .dmg / .msi file).",
        )
    if _SYNTHETIC_CLICK.search(text):
        _add(
            out,
            "warning",
            "redirect",
            "synthetic-click",
            "The code clicks an element by script. That is how a forced redirect is made to look like a user click.",
            assumption=True,
        )
    if _EXIT_TRAP.search(text):
        _add(
            out,
            "warning",
            "behaviour",
            "exit-trap-in-source",
            "The code listens for beforeunload, which is used to stop the visitor leaving the page.",
        )
    if m := _MINER.search(text):
        _add(
            out,
            "error",
            "behaviour",
            "miner-in-source",
            f"The source names a browser crypto-miner ({m.group(0)}).",
        )
    hits = sum(len(p.findall(text)) for p in _OBFUSCATION)
    if hits >= 3:
        _add(
            out,
            "warning" if hits >= 8 else "info",
            "behaviour",
            "obfuscated-code",
            f"The code looks obfuscated ({hits} uses of eval, atob, fromCharCode, hex strings or similar). Minified "
            "ad libraries do some of this; malicious creatives do a lot of it to hide a redirect.",
            assumption=True,
        )
    return res
