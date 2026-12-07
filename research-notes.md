# Research notes

Checked on 2026-12-07. Versions this tool is built against.

| Topic | Source | Version / note |
| --- | --- | --- |
| Heavy ads | [Chrome: Handling heavy ad interventions](https://developer.chrome.com/blog/heavy-ad-interventions) | An ad the user has not interacted with is unloaded when it uses more than 4 MB of network data, 15 s of main-thread CPU in any 30 s window, or 60 s of CPU in total. |
| Mixed content | [MDN: Mixed content](https://developer.mozilla.org/en-US/docs/Web/Security/Mixed_content) | On an https page, http scripts and frames are blocked and http images, audio and video are upgraded to https. The sandbox turns the upgrade off so the http request shows as it was written. |
| Framed navigation | [HTML: iframe sandbox and top-level navigation](https://html.spec.whatwg.org/multipage/browsing-the-web.html) | Chromium blocks a cross-origin frame from navigating the top page without a user gesture. The sandbox serves the creative same-origin so the attempt is seen, and also reads the browser's own "blocked" console message. |
| Browser automation | [Playwright for Python](https://playwright.dev/python/docs/intro) | `playwright==1.65.3`, bundled Chromium. Request routing (`context.route`), init scripts, `expose_binding`, CDP `Performance.getMetrics` (`TaskDuration`) for main-thread time. |
| GAM block list | [Ad Manager Help: Block advertiser URLs](https://support.google.com/admanager/answer/2913553) | Protections > Ad content > Advertiser URLs. One per line or comma separated, up to 2,000 per paste and 25,000 per protection. A domain also blocks its subdomains. Punycode for international domains. Applies to Open Auction, Private Auction and First Look; up to 4 hours to take effect. |
| SpringServe block list | [SpringServe documentation](https://springserve.atlassian.net/wiki/spaces/SSD/overview) | Targeting > Advertiser Domain Lists, applied to a tag as a blocklist. The upload layout is not documented in detail; one domain per line is assumed. |
| Google Safe Browsing | [Safe Browsing API v5](https://developers.google.com/safe-browsing/reference) | `GET https://safebrowsing.googleapis.com/v5/urls:search?urls=...`, up to 50 URLs per call, key in the `X-Goog-Api-Key` header. Non-commercial use only; commercial use needs Web Risk. |
| URLhaus | [URLhaus API](https://urlhaus-api.abuse.ch/) | `POST https://urlhaus-api.abuse.ch/v1/host/` with form field `host` and the `Auth-Key` header (required). `query_status: ok` with an online URL counts as a hit. |
| Registrable domains | [Public Suffix List](https://publicsuffix.org/) | Through `publicsuffixlist==1.1.2.20261206` (bundled copy, no download). |
| MCP | [MCP Python SDK](https://github.com/modelcontextprotocol/python-sdk) | `mcp==2.3.0`, `MCPServer`, tools annotated read-only |

## Rules this tool derives (not in a spec)

These are marked `assumption: true` or described as judgement calls in the output.

- **Pace warnings**: a scan under the CPU limits that spent at least 2 s and more than half its time on the main thread is flagged as likely to cross them.
- **Network-heavy**: over 2 MB without a click is a warning, below Chrome's 4 MB limit.
- **Many requests**: more than 100 requests without a click.
- **Pop-under**: a click that opens more than one window, or opens a window and also navigates the page.
- **Mining hint**: WebAssembly together with sustained CPU or two or more workers, or a known miner name in the source.
- **Obfuscation**: three or more uses of `eval`, `atob`, `fromCharCode` or long hex strings. Information; a warning from eight.
- **Block list**: the landing domain of a creative with a forced redirect, pop-up or bad behaviour is listed; the click trackers before it are not.

## Not tested against

- A live Google Safe Browsing or URLhaus key (recorded answers only).
- A SpringServe account (the list is not uploaded by this tool).
- Real malicious creatives. All test creatives are synthetic and harmless.
