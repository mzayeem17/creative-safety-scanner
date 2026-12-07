# Plan: creative-safety-scanner (P1.6)

## Scope (from docs/01-brainstorm.md, P1.6)

| Sub-feature in the doc | Where it lives |
| --- | --- |
| Renders a creative or tag in a sandbox and records network calls | `sandbox.py` (headless Chromium through Playwright) writes a `Trace`: requests, navigations, new windows, events, CPU samples |
| Flags auto-redirects, heavy-ad violations, unsecure calls and pop-ups | `analyze.py` (areas `redirect`, `heavy-ad`, `secure`, `popup`, plus `behaviour`), backed by `static.py` for what the run did not show |
| Checks landing domains against known malware/phishing lists | `landing.py` (click chain to the landing page), `threats.py` (list files, https feeds, Google Safe Browsing v5, URLhaus) |
| Produces a block list ready to paste into GAM or SpringServe | `blocklist.py`; CLI `blocklist`, `scan --block-list`; MCP `build_block_list` |

Added because they came cheap with the sandbox: local-network calls, permission / clipboard / download attempts, exit traps, history hijacking, mining hints, saved traces that can be re-analysed.

## Modules

```
src/creative_safety_scanner/
  models.py     pydantic models: Trace, Finding, Report, ClickPath, ThreatCheck
  sandbox.py    render in Chromium, record, cancel navigations and new windows
  static.py     read the source without running it
  landing.py    follow a click URL to its landing page (headers only)
  threats.py    threat lists and lookup services
  analyze.py    Trace + source findings + list hits -> Report with a verdict and a rating
  blocklist.py  reports -> domains to block, in GAM / SpringServe / CSV / JSON / text
  scan.py       load a creative (file, URL, text, trace, demo) and run the steps
  text.py       text report
  demo.py       three synthetic creatives, their in-memory web and recorded traces
  cli.py        typer CLI
  server.py     MCP server (read-only)
```

## Decisions

- **The analysis works on a `Trace`, not on the browser.** Every check can be tested without Chromium, demo mode ships recordings and needs no browser, and a saved trace can be checked again later.
- **Nothing the creative navigates to is loaded.** Top navigations and new windows are recorded and cancelled. The click chain is followed with plain HTTP requests so a click tracker is not mistaken for the landing page.
- **Two kinds of failure.** `unsafe` (harms the visitor: block the advertiser) and `fails` (the browser will block or break it: fix the creative). Only the first feeds the block list.
- **Read-only.** The block list is text. Pushing it to an ad server would be a write and belongs behind the write guard in `openads`, not here.
- **Playwright is an optional extra** (`render`), so the package installs and the demo runs without a browser download.

## Test plan

- One test per finding code from a hand-built `Trace`, plus clean cases and the dropped / softened source findings.
- Source reading: one case per pattern and the false-positive guards.
- Threat lists: every line format, parent-domain match, feeds over a mock transport, cache, Safe Browsing and URLhaus answers and errors, no key or feed URL in errors.
- Click chains over a mock transport: redirects, loops, hop limit, private hosts refused.
- Block list: reasons, merge across creatives, every format, the 2,000-line GAM split.
- CLI and MCP server end to end on the demo creatives.
- Real-browser tests (`-m browser`) on an in-memory web: redirect, pop-up, dialog, hooks, click, offline, private hosts, URL creatives. They run in CI.
- Opt-in live tests (`-m live`): render a public page; ask the list services when keys are set.
- Target: at least 80% coverage (currently 95%).

## Open questions

- The exact SpringServe upload layout for an advertiser domain list (one domain per line is assumed).
- A pass with a mobile user agent and a second geography would catch more cloaked creatives. Not in v0.1.0.
