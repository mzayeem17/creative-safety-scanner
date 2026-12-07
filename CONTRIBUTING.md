# Contributing

Thanks for helping. These rules keep the project safe to use.

## Setup

```bash
uv sync
uv run playwright install chromium     # once, for the sandbox tests
uv run pytest                          # fast tests, no browser
uv run pytest -m "not live"            # adds the real-browser tests (in-memory web, no network)
uv run ruff check . && uv run ruff format --check .
uv run mypy src
```

## Rules

1. **No real data.** Never commit a live creative, a tag from a real account, a saved trace, or the name, ID or domain of a real advertiser, publisher or partner. Tests build their creatives in memory from fictional companies ("Fabrikam Prizes", "Contoso Travel") on `*.example` hosts. `reports/` and `*.trace.json` are git-ignored on purpose.
2. **No live malware in the repo.** A test for a bad behaviour is a harmless synthetic page that shows the same behaviour. Do not add real malicious samples or links to them.
3. **No secrets.** API keys come only from environment variables or `.env`, which is git-ignored. Never print a key or a feed URL in output or errors (a feed URL can hold a token).
4. **Read-only.** The scanner never changes an ad server. It writes a block list as text for a person to paste. Do not add anything that pushes it.
5. **The sandbox loads nothing it was not asked to.** Top navigations and new windows are recorded and cancelled, landing pages are never opened, private addresses are refused. Keep new code to that.
6. **Live tests are opt-in.** Mark them `@pytest.mark.live`. Browser tests are marked `browser` and must use `fake_web`. CI never touches the network.
7. **Findings lead with a verdict.** Give every new rule a stable `code`, an `area`, and a `fix` where there is one. Set `assumption=True` if the rule is a judgement call and not a browser rule or a policy, and add a test.
8. Use conventional commits (`feat:`, `fix:`, `test:`, `docs:`) and one branch per feature.
