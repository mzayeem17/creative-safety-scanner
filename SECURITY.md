# Security policy

## Reporting a vulnerability

Please do not open a public issue. Use GitHub's private vulnerability reporting ("Report a vulnerability" on the Security tab). You should get a reply within 7 days. A way for a creative to get out of the sandbox, reach a private address, or make the scanner load a page it should have cancelled is a vulnerability.

## What the sandbox does and does not protect

The scanner runs untrusted ad code in headless Chromium. It limits what that code can reach:

- A fresh browser context for every scan: no cookies, storage or sign-ins, and it is thrown away afterwards.
- Chromium's own sandbox stays on.
- A navigation of the whole page and every new window is recorded and cancelled. The landing page is never opened.
- Requests to `localhost` and private, loopback, link-local and reserved IP addresses are refused and reported, unless you pass `--allow-private`. A public hostname that resolves to an internal address is not caught.
- Downloads, permission prompts, clipboard access and dialogs are recorded and denied or dismissed.
- `--offline` blocks every request the creative makes.

It is not a malware lab. A browser exploit would run with the permissions of the user who started the scan. **For a sample you already believe is malicious, run the scanner in a disposable VM or container, as an unprivileged user**, or use `--static`, which reads the source and runs nothing.

## What the scanner sends to the network

- **Rendering** sends the creative's own requests from your IP address, as a browser would. Ad servers will count them as impressions and can see the address. Use `--offline` or `--static` to send nothing.
- **Click chains** (on unless `--no-follow`): the click URL is followed with plain HTTP requests, headers only, at most 10 hops, never to a private address. This can count as a click for the advertiser.
- **Threat lists**: list files are read locally. Feed URLs are downloaded over https only. With a key set, the hosts a creative contacted are sent to Google Safe Browsing and URLhaus.
- There is no telemetry.

## Keys and output

- Keys are read from environment variables or `.env` only, sent in request headers, and never written to output, traces or error messages.
- A report or saved trace lists every URL the creative called. From a live account that includes advertiser and partner domains. `reports/` and `*.trace.json` are git-ignored; do not attach them to public issues.

## The MCP server

All three tools are read-only. `scan_creative` and `build_block_list` read the file paths they are given with the permissions of the user running the server, and render what they are given. Do not expose the server to people who should not read files or start a browser on that machine.
