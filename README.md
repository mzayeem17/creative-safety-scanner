# creative-safety-scanner

[![CI](https://github.com/mzayeem17/creative-safety-scanner/actions/workflows/ci.yml/badge.svg)](https://github.com/mzayeem17/creative-safety-scanner/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-blue.svg)
![MCP server](https://img.shields.io/badge/MCP-server-teal.svg)

**Run an ad creative or tag in a sandboxed browser, see everything it does, and get a block list you can paste into Google Ad Manager or SpringServe. An open-source malvertising and ad quality scanner for the command line, Python and Claude (MCP).**

![Report for the "malicious" demo creative](docs/demo.svg)

Part of **OpenAds by Zayeem**, open-source tools for ad ops, yield and ad troubleshooting: [OpenAds GAM](https://github.com/mzayeem17/openads-gam) · [OpenAds SpringServe](https://github.com/mzayeem17/openads-springserve) · [OpenAds Buy Side](https://github.com/mzayeem17/openads-buyside) · [vast-inspector](https://github.com/mzayeem17/vast-inspector) · [adstxt-manager](https://github.com/mzayeem17/adstxt-manager) · [schain-validator](https://github.com/mzayeem17/schain-validator) · [ad-debugger-extension](https://github.com/mzayeem17/ad-debugger-extension) · [inapp-ad-debugger](https://github.com/mzayeem17/inapp-ad-debugger) · [creative-safety-scanner](https://github.com/mzayeem17/creative-safety-scanner)

> v0.1.3 · Demo mode needs no credentials, no network and no browser

## Why this exists

One bad creative can redirect your readers to a scam page, open pop-ups, or drain a phone's battery. The complaint reaches the publisher, not the advertiser, and by then the creative is one of thousands in rotation. Reviewing tags by eye does not work, because bad creatives hide their behaviour in obfuscated code and often wait before they act.

`creative-safety-scanner` runs the creative where it can do no harm and watches. It loads it in headless Chromium inside an ad slot on a blank page, records every network call, and reports forced redirects, pop-ups, heavy-ad violations, insecure calls and other bad behaviour. It follows the click to the landing page, checks every domain against malware and phishing lists, and writes the domains to block. Every result starts with a verdict, followed by the evidence.

## What it answers

- **"Is this creative safe to run?"** A rating with every behaviour that led to it.
- **"Which ad is redirecting my users?"** Forced redirects, pop-ups and pop-unders, with the domain behind each.
- **"Will Chrome remove this as a heavy ad?"** Network weight and CPU time measured against Chrome's limits.
- **"Where does the click go?"** The full chain of click trackers to the landing page.
- **"What should I block?"** A block list formatted for Google Ad Manager or SpringServe, with a reason per domain.

## Who it is for

- **Publisher ad ops and ad quality teams** checking third-party tags before or after a complaint.
- **SSPs and ad networks** reviewing creatives from demand partners.
- **Agencies and advertisers** who want to check a tag before sending it to a publisher.

It runs three ways: as a command-line tool, as a Python library, and as an MCP server so you can ask Claude.

## 60-second quick start (demo mode: no credentials, no network, no browser)

It is on [PyPI](https://pypi.org/project/creative-safety-scanner/), so there is nothing to clone. `uvx` comes with [uv](https://docs.astral.sh/uv/) and runs the tool in its own environment. If you prefer pip: `pip install creative-safety-scanner`, then run the same commands without `uvx`.

```bash
uvx creative-safety-scanner scan demo:malicious
uvx creative-safety-scanner scan demo:heavy demo:clean
uvx creative-safety-scanner blocklist demo:malicious demo:heavy demo:clean --format gam
```

Demo mode reads three synthetic creatives from fictional advertisers on `*.example` hosts, with a recording of their sandbox run, so it needs no browser. The first command starts with:

```text
Unsafe: 9 errors, 0 warnings. Start here: Without a click, the creative redirected the whole page to
https://claim-prize-now.example/win?id=7731 1.2 s after loading. Block: shadyads.example,
claim-prize-now.example, secure-login-verify.example.

Findings (9 errors, 0 warnings)
  ✗ ERROR [Redirect] Without a click, the creative redirected the whole page to
    https://claim-prize-now.example/win?id=7731 1.2 s after loading.
      Fix: Block the advertiser and report the creative to the demand partner that served it.
  ✗ ERROR [Pop-up] Without a click, the creative tried to open 1 new window (first:
    https://claim-prize-now.example/spin?src=banner).
  ...

Where it sends people
  forced, no click: https://claim-prize-now.example/win?id=7731  →  https://secure-login-verify.example/account
  on click: https://click.brightpath-ads.example/c?to=fabrikam-prizes  →  https://go.shadyads.example/r?k=fp
            →  https://claim-prize-now.example/landing
```

The last command prints only the block list, one domain per line:

```text
claim-prize-now.example
secure-login-verify.example
shadyads.example
```

## Scanning your own creatives

Rendering needs Chromium, which is a separate one-time download (about 150 MB):

```bash
uv tool install 'creative-safety-scanner[render]'      # the scanner plus its browser driver
uvx --from 'creative-safety-scanner[render]' playwright install chromium
```

With pip: `pip install 'creative-safety-scanner[render]'`, then `playwright install chromium`.

Then:

```bash
creative-safety-scanner scan creative.html                     # an HTML creative or a tag saved to a file
creative-safety-scanner scan "https://ads.example/tag?id=1"    # a tag URL
pbpaste | creative-safety-scanner scan -                       # a tag from the clipboard
creative-safety-scanner scan *.html --block-list gam           # many at once, with a block list
creative-safety-scanner scan creative.html --static            # read the code only, run nothing
```

The exit code is 0 when every creative is safe or only needs a review, 1 when one is unsafe or fails a check, and 2 for a bad argument.

To see a demo creative run in the real sandbox instead of its recording: `creative-safety-scanner scan demo:malicious --live`.

**Scanning a live tag counts.** The creative's requests go out from your IP address, so the ad server records an impression, and following the click can record a click. Use `--offline` to let nothing out, `--no-follow` to leave the click URL alone, or `--static` to run nothing. For a sample you already believe is malicious, read [SECURITY.md](SECURITY.md) first.

## Features

| | |
| --- | --- |
| **Sandbox** | Headless Chromium, a fresh profile for every scan, the creative in an iframe on a blank https page (as on a publisher site). It records every request with status and size, each navigation, new window, dialog and permission request, and main-thread time. Navigations of the whole page and new windows are recorded and cancelled, so no landing page is ever opened. Calls to localhost and private addresses are refused and reported. |
| **Redirects and pop-ups** | Forced redirects of the page or the ad frame, redirects to an app store or a custom scheme, redirects the browser itself blocked, windows opened without a click, more than one window on a click (pop-under), `alert` / `confirm` / `prompt` dialogs. |
| **Heavy ads** | Chrome's heavy-ad limits: 4 MB of network, 15 s of main-thread time in any 30 s, 60 s in total. The scan measures before the click, as Chrome does, and warns when a short scan is already on pace to cross a limit. Also flags very large request counts. |
| **Insecure calls** | Plain-http requests, insecure WebSockets, TLS errors and an http landing page. |
| **Other behaviour** | Local-network calls, downloads, permission, clipboard and vibration requests, auto-playing audio, exit traps (`beforeunload`), history hijacking, mining hints (WebAssembly with workers and high CPU), failed requests. |
| **Click chain** | After watching, it clicks the creative, records where the click goes, and follows that URL through its redirects with plain HTTP requests (headers only, no scripts). The last hop is the landing page; the hops before it are click trackers and are not blocked. |
| **Threat lists** | Every domain the creative called or sends people to is checked against your own list files and https feeds (one domain or URL per line, hosts-file and adblock lines are read too), and, with a key, Google Safe Browsing v5 and URLhaus. A parent domain on a list matches its subdomains. |
| **Source reading** | `--static` answers the same questions from the code alone: `top.location`, meta refresh, `window.open`, dialogs, permission calls, synthetic clicks, http URLs, miners, heavy obfuscation. In a sandbox scan, source findings the run did not confirm are kept as warnings, because bad creatives often wait or pick their victims. |
| **Block list** | Registrable domains with a reason for each: on a threat list, the target of a forced redirect or pop-up, or the landing page of an unsafe creative. Formats: `gam` (Advertiser URLs in a Protection, split into blocks of 2,000), `springserve` (an advertiser domain list), `csv`, `json`, `text`. Heavy or insecure creatives are reported but their advertiser is not put on the list. |
| **Saved traces** | `--save-trace` keeps the recording of a run. Scan the `.json` file again later to re-analyse it against newer threat lists without running the creative again. |

## Ratings

| Rating | Meaning | Exit code |
| --- | --- | --- |
| **safe** | Nothing found. | 0 |
| **review** | Warnings only: something a person should look at. | 0 |
| **fails** | The browser will block or break it (heavy ad, insecure call, did not render). Fix the creative. | 1 |
| **unsafe** | It harms the visitor: forced redirect, pop-up, bad behaviour or a threat-list hit. Block it. | 1 |

Every finding has a stable `code` (for example `auto-redirect`, `popup-on-load`, `heavy-ad-network`, `heavy-ad-cpu-peak`, `insecure-request`, `private-network-call`, `threat-landing`), an `area`, and a `fix` where there is one. Findings marked `[judgement call]` are this tool's own rules and not a browser rule or policy. Findings marked `[read from the source]` were found in the code and not seen at run time.

## CLI

```text
creative-safety-scanner scan CREATIVE...    scan and report
    --static            read the source only; do not run it
    --duration, -d      seconds to watch before the click (default 8, up to 120)
    --no-click          do not click the creative
    --offline           let no request out of the sandbox
    --no-follow         do not follow the click URL to the landing page
    --size              ad slot size (default 300x250)
    --lists, -l         a threat list: a file or an https feed (repeatable)
    --block-list, -b    also print a block list: gam, springserve, csv, json, text
    --save-trace DIR    save each recording, to re-analyse later
    --allow-private     allow calls to localhost and private IPs (for creatives you serve locally)
    --no-domains        leave out the per-domain table
    --json              print JSON

creative-safety-scanner blocklist CREATIVE...   print only the block list (--format, --add, --output)
creative-safety-scanner domains DOMAIN...       check domains or URLs against the threat lists
creative-safety-scanner demo                    list the synthetic creatives (--save FILE to get the HTML)
creative-safety-scanner serve                   run the MCP server on stdio
```

A `CREATIVE` is an `.html` or `.js` file, a URL, the tag itself, `-` for stdin, a saved trace (`.json`) or `demo:<name>`.

A heavy-ad check needs time: use `--duration 30` or more when the creative is video or animated.

### Using the block list

- **Google Ad Manager**: Brand safety > Protections > New protection > Ad content > Advertiser URLs > Add, then paste. One domain per line, up to 2,000 per paste (the `gam` format splits longer lists into blocks) and 25,000 per protection. A domain also blocks its subdomains. It applies to Open Auction, Private Auction and First Look, and can take up to 4 hours.
- **SpringServe**: Targeting > Advertiser Domain Lists > create a list, paste the domains, and apply it as a blocklist on the supply or demand tags you want to protect.

The scanner never changes an ad server. Read the list before you paste it: each entry comes with its reason (`--format text` or `csv`).

## Python

```python
from creative_safety_scanner import ThreatChecker, build_block_list, format_block_list, scan

threats = ThreatChecker.from_sources(["my-blocked-domains.txt"])
report, trace = scan("creative.html", duration_s=15, threats=threats)

print(report.verdict)
for f in report.findings:
    print(f.severity, f.area, f.code, f.message)
for path in report.paths:
    print("forced" if path.forced else "click", path.chain)

print(format_block_list(build_block_list([report]), "gam"))
```

`scan_async` is the same for async code. `scan(..., static_only=True)` runs nothing. `Report` and `Trace` are pydantic models: `report.model_dump()` gives the same structure as `--json`.

## MCP server (Claude Desktop, Claude Code)

Three read-only tools: `scan_creative`, `check_domains` and `build_block_list`.

Claude Code:

```bash
claude mcp add creative-safety-scanner -- uvx --from 'creative-safety-scanner[render]' creative-safety-scanner serve
```

The `[render]` part adds the browser driver, so Claude can run a creative and not only read its code. Download Chromium once, as shown above.

Claude Desktop (`claude_desktop_config.json`):

```json
{
  "mcpServers": {
    "creative-safety-scanner": {
      "command": "uvx",
      "args": ["--from", "creative-safety-scanner[render]", "creative-safety-scanner", "serve"]
    }
  }
}
```

Then ask: *"Scan demo:malicious and tell me what to block"* or *"Scan the tags in ~/creatives and build a block list for Google Ad Manager"*.

## Configuration (all optional)

| Variable | What it does |
| --- | --- |
| `CSS_THREAT_LISTS` | Threat lists used on every scan: files or https feed URLs, comma separated. Feeds are cached for 6 hours. |
| `SAFE_BROWSING_API_KEY` | Also ask [Google Safe Browsing v5](https://developers.google.com/safe-browsing/reference). Non-commercial use only; Google's terms apply. |
| `URLHAUS_AUTH_KEY` | Also ask [URLhaus](https://urlhaus-api.abuse.ch/) (abuse.ch) about each host. |
| `CSS_CACHE_DIR` | Where feeds are cached. |

Set them in your shell, or put them in a `.env` file (template: [`.env.example`](.env.example)) and run `uvx --env-file .env creative-safety-scanner ...`. With no list and no key, the scan still runs and says that domains were not checked. Keys are sent in headers and never appear in output.

## Development

```bash
git clone https://github.com/mzayeem17/creative-safety-scanner.git
cd creative-safety-scanner
uv sync
uv run playwright install chromium
uv run pytest                    # fast tests, no browser
uv run pytest -m "not live"      # adds the real-browser tests (in-memory web, no network)
uv run pytest -m live            # opt-in: renders a public page, asks the list services if keys are set
uv run ruff check . && uv run mypy src
```

See [CONTRIBUTING.md](CONTRIBUTING.md).

## Limitations

- **A clean scan is not proof.** Malicious creatives often behave only for some visitors (by country, device, time of day or a real phone), or wait longer than the scan. The scanner sees one run, from your network, in desktop Chromium. Source findings the run did not confirm are kept as warnings for this reason.
- **It is a sandbox, not a malware lab.** It cancels navigations and refuses private addresses, but a browser exploit would run as the user who started the scan. Use a disposable VM for samples you believe are malicious.
- **The landing page is not opened.** Its domain is checked against the lists, and the click chain is followed with header-only requests. A redirect done by script on a tracker page is not followed, and what the landing page itself does is not looked at.
- **CPU time is measured for the page the creative runs in.** Work done in a cross-site frame that Chromium puts in another process can be under-counted, and the scan does not replicate Chrome's exact heavy-ad accounting. Treat a result close to a limit as a warning.
- **Threat lists lag.** A new campaign's domain is usually not on any list yet. The behaviour checks do not depend on lists.
- **VAST and video tags are not played.** Give it the HTML or script creative. For VAST, use [vast-inspector](https://github.com/mzayeem17/vast-inspector).
- **The SpringServe format is one domain per line**, based on its Advertiser Domain Lists. The upload dialog was not tested against a live account; if yours wants a different layout, use `--format csv` and please open an issue.
- **Google Safe Browsing and URLhaus lookups were built from their public documentation** and tested with recorded answers. They were not run against the live services with a key.
- **Chromium only.** Safari and Firefox block some things differently.

## Feedback

If a creative is rated wrongly or a behaviour is missed, please [open an issue](https://github.com/mzayeem17/creative-safety-scanner/issues). A star helps other ad ops teams find the project.

## License

MIT © Mohttashim Zayeem Chekan. OpenAds by Zayeem.
