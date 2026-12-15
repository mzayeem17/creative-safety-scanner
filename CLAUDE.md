# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## What this is

`creative-safety-scanner` runs an ad creative in a sandboxed headless Chromium, records what it does (redirects, pop-ups, network, CPU), follows the click URL, checks the domains against threat lists, and produces a verdict and block lists for ad servers. Python package, CLI and MCP server.

## Commands

```bash
uv sync                                              # Python 3.11+, everything pinned in uv.lock
uv run ruff check . && uv run ruff format --check .
uv run mypy src                                      # strict
uv run pytest                                        # live tests are skipped by default (addopts)
uv run pytest tests/test_cli.py::test_name -q        # one test
uv run pytest --cov --cov-fail-under=80              # what CI runs
uv run pytest -m live                                # opt-in: real network or APIs
uv run creative-safety-scanner --help
```

Rendering needs the optional `render` extra (Playwright):

```bash
uv sync --extra render
uv run playwright install chromium     # once
uv run pytest -m "not live"            # adds the real-browser tests (marked `browser`, in-memory web, no network)
```

The default `uv run pytest` skips both `live` and `browser` tests. CI installs Chromium and runs `-m "not live"`.

Try it: `uv run creative-safety-scanner scan demo:malicious`, or `uv run creative-safety-scanner blocklist demo:malicious demo:heavy demo:clean --format gam`.

CI (`.github/workflows/ci.yml`) runs ruff, mypy and pytest with coverage on Python 3.11 to 3.13, plus a `secrets` job that runs the gitleaks CLI over the full history.

## How the package is laid out

Every OpenAds single-purpose tool has the same shape, and the same module names mean the same thing:

- `models.py`: pydantic models for the input and for the report (findings, severity, verdict).
- The engine modules build a report from parsed input; `render.py` / `text.py` turn it into terminal text, verdict first.
- `cli.py` (typer) and `server.py` (MCP, `mcp==2.3.0`) are thin layers over the same functions, so the CLI, the MCP tools and the Python API always agree. MCP tools carry `readOnlyHint` annotations; `tests/test_server.py` checks them with an in-process `mcp.Client`.
- `demo.py` holds a synthetic world with planted problems. Any target written `demo:<name>` resolves there instead of the network, which is how the quick start and most tests run with no network. When you add a check, add a demo case that triggers it.
- `netguard.py` / `fetch.py` (where present) keep every fetch on the public internet (an SSRF guard, re-checked on each redirect) with size caps and timeouts. Route new fetches through them.
- `localfiles.py` limits which local files an MCP tool called by a model may read. Tools that take a path go through it.

## Pipeline

`scan.py` scans one creative: `static.py` reads the source without running it, `sandbox.py` renders it and records a `Trace`, `landing.py` follows the click URL through `safefetch.py`, and `threats.py` looks the domains up. `analyze.py` turns the trace into findings and a verdict; `blocklist.py` formats block lists. Without the `render` extra, `sandbox.py` raises `SandboxError` with install instructions instead of failing on import.

Browser tests must use the `fake_web` fixture, never the real network. A test for a bad behaviour is a harmless synthetic page that behaves the same way: never add real malicious samples or links to them.

## Rules that shape the code

- All data in code, tests, fixtures and docs is synthetic, with fictional names on `*.example` hosts. Never add a real tag, file, capture, domain or company name.
- Tests that touch the network are marked `@pytest.mark.live`; CI never touches the network.
- The tool is read-only: it fetches public files and reads local ones, and never changes anything remotely.
- Output leads with a verdict, then the evidence. Rates are fractions.

## Releasing

The version lives in `pyproject.toml`, `src/creative_safety_scanner/__init__.py` (`__version__`) and `uv.lock`, plus `README.md` and `CHANGELOG.md`; bump all of them together. Releases are tagged `vX.Y.Z` with a GitHub release, then published to PyPI as `creative-safety-scanner`. Publishing needs the owner's approval.
