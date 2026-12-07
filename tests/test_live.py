"""Opt-in checks against the real network: uv run pytest -m live

Needs Chromium (uv run playwright install chromium). Keys and CSS_LIVE_URL come from the environment or .env.
"""

import os

import pytest

from creative_safety_scanner import ThreatChecker, scan

pytestmark = pytest.mark.live


def test_renders_a_public_page() -> None:
    url = os.environ.get("CSS_LIVE_URL") or "https://example.com/"
    report, trace = scan(url, live=True, duration_s=4, follow=False)
    assert report.mode == "sandbox" and trace is not None and trace.requests
    assert trace.requests[0].status == 200 and report.verdict


@pytest.mark.skipif(not os.environ.get("SAFE_BROWSING_API_KEY"), reason="SAFE_BROWSING_API_KEY is not set")
def test_safe_browsing_answers() -> None:
    checker = ThreatChecker.from_sources([])
    try:
        hits, check = checker.check(["https://example.com/"])
    finally:
        checker.close()
    assert hits == {} and check.errors == [] and "Google Safe Browsing" in " ".join(check.lists)


@pytest.mark.skipif(not os.environ.get("URLHAUS_AUTH_KEY"), reason="URLHAUS_AUTH_KEY is not set")
def test_urlhaus_answers() -> None:
    checker = ThreatChecker.from_sources([])
    try:
        hits, check = checker.check(["https://example.com/"])
    finally:
        checker.close()
    assert hits == {} and check.errors == []
