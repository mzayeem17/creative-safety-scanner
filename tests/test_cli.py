import json
from pathlib import Path

import pytest
from typer.testing import CliRunner

from creative_safety_scanner import __version__
from creative_safety_scanner.cli import app
from creative_safety_scanner.demo import demo_trace

runner = CliRunner()


@pytest.fixture(autouse=True)
def no_env(monkeypatch: pytest.MonkeyPatch) -> None:
    for name in ("SAFE_BROWSING_API_KEY", "URLHAUS_AUTH_KEY", "CSS_THREAT_LISTS"):
        monkeypatch.delenv(name, raising=False)


def test_version_and_demo_list() -> None:
    assert __version__ in runner.invoke(app, ["--version"]).output
    out = runner.invoke(app, ["demo"]).output
    assert all(f"demo:{n}" in out for n in ("malicious", "heavy", "clean"))


def test_scan_demo_malicious_text() -> None:
    res = runner.invoke(app, ["scan", "demo:malicious"])
    out = res.output
    assert res.exit_code == 1 and out.startswith("Unsafe: 9 errors")
    assert all(f"[{a}]" in out for a in ("Redirect", "Pop-up", "Insecure", "Behaviour", "Threat list"))
    assert (
        "forced, no click: https://claim-prize-now.example/win?id=7731  →  https://secure-login-verify.example/account"
        in out
    )
    assert "Block list (3)" in out and "Demo mode" in out and "[read from the source] [judgement call]" in out
    assert "shadyads.example (http)" in out and "Checked 7 hosts against: demo threat list (synthetic)" in out


def test_scan_several_with_a_block_list() -> None:
    res = runner.invoke(
        app, ["scan", "demo:malicious", "demo:heavy", "demo:clean", "--block-list", "gam", "--no-domains"]
    )
    out = res.output
    assert res.exit_code == 1 and "3 creatives: 1 unsafe, 1 failing checks, 0 to review, 1 safe." in out
    assert "Block list (gam, 3 domains)" in out and "Brand safety > Protections" in out
    assert out.rstrip().endswith("claim-prize-now.example\nsecure-login-verify.example\nshadyads.example")
    assert "Domains (" not in out and "Fails checks: 2 errors" in out
    clean = runner.invoke(app, ["scan", "demo:clean", "--block-list", "springserve"])
    assert clean.exit_code == 0 and "Nothing to block." in clean.output


def test_scan_json() -> None:
    one = json.loads(runner.invoke(app, ["scan", "demo:heavy", "--json"]).output)
    assert one["rating"] == "fails" and one["totals"]["bytes"] > 4 * 1024 * 1024
    many = json.loads(runner.invoke(app, ["scan", "demo:malicious", "demo:clean", "--json"]).output)
    assert [r["rating"] for r in many["reports"]] == ["unsafe", "safe"] and len(many["block_list"]["entries"]) == 3
    with_list = json.loads(runner.invoke(app, ["scan", "demo:clean", "--json", "-b", "csv"]).output)
    assert with_list["block_list"]["entries"] == []


def test_scan_static_file_stdin_and_own_list(tmp_path: Path) -> None:
    ad = tmp_path / "ad.html"
    ad.write_text(
        "<a href='https://www.fabrikam-shoes.example/sale'>Sale</a><script>top.location='https://www.fabrikam-shoes.example/'</script>"
    )
    mine = tmp_path / "mine.txt"
    mine.write_text("fabrikam-shoes.example\n")
    res = runner.invoke(app, ["scan", str(ad), "--static", "--no-follow", "--lists", str(mine)])
    assert res.exit_code == 1 and "source read only, not run" in res.output and "mine.txt (1 hosts)" in res.output
    assert "Block list (1)" in res.output and "fabrikam-shoes.example" in res.output
    piped = runner.invoke(app, ["scan", "-", "--static", "--no-follow"], input="<div>hello</div>")
    assert piped.exit_code == 0 and "Creative: stdin" in piped.output and "not checked against any" in piped.output


def test_scan_saves_and_rereads_traces(tmp_path: Path) -> None:
    out = tmp_path / "traces"
    assert runner.invoke(app, ["scan", "demo:malicious", "demo:clean", "--save-trace", str(out)]).exit_code == 1
    files = sorted(p.name for p in out.iterdir())
    assert files == ["01-demo-malicious.trace.json", "02-demo-clean.trace.json"]
    again = runner.invoke(app, ["scan", str(out / files[1])])
    assert again.exit_code == 0 and "from a saved sandbox recording" in again.output


def test_scan_argument_errors(tmp_path: Path) -> None:
    assert runner.invoke(app, ["scan", "missing.html"]).exit_code == 2
    assert runner.invoke(app, ["scan", "demo:nope"]).exit_code == 2
    assert runner.invoke(app, ["scan", "demo:clean", "--block-list", "xml"]).exit_code == 2
    for size in ("big", "0x250", "300x9999"):
        assert runner.invoke(app, ["scan", "demo:clean", "--size", size]).exit_code == 2
    assert runner.invoke(app, ["scan", "demo:clean", "--duration", "500"]).exit_code == 2


def test_blocklist_command(tmp_path: Path) -> None:
    saved = tmp_path / "m.trace.json"
    saved.write_text(demo_trace("malicious").model_dump_json())
    res = runner.invoke(
        app, ["blocklist", "demo:malicious", "demo:clean", "--format", "springserve", "--add", "extra.example"]
    )
    assert res.exit_code == 0 and res.stdout.split() == [
        "claim-prize-now.example",
        "extra.example",
        "secure-login-verify.example",
        "shadyads.example",
    ]
    out = tmp_path / "block.csv"
    res = runner.invoke(app, ["blocklist", "demo:malicious", "-f", "csv", "-o", str(out)])
    assert (
        out.read_text().startswith("domain,reasons,creatives\nclaim-prize-now.example,")
        and "Wrote 3 domains" in res.output
    )
    nothing = runner.invoke(app, ["blocklist", "demo:clean", "demo:heavy"])
    assert nothing.exit_code == 0 and nothing.stdout.strip() == "" and "Nothing to block." in nothing.output
    # A saved trace has no demo list attached, so only what the run itself showed is blocked.
    own = runner.invoke(app, ["blocklist", str(saved), "--format", "text"])
    assert "claim-prize-now.example" in own.stdout and "shadyads.example" not in own.stdout


def test_domains_command(tmp_path: Path) -> None:
    res = runner.invoke(app, ["domains", "demo:https://go.shadyads.example/r", "demo:www.contoso-travel.example"])
    assert res.exit_code == 1 and "1 of 2 on a threat list." in res.output and "✗ go.shadyads.example" in res.output
    assert "does not make a domain safe" in res.output
    mine = tmp_path / "mine.txt"
    mine.write_text("fabrikam-shoes.example\n")
    ok = runner.invoke(app, ["domains", "contoso-travel.example", "--lists", str(mine), "--json"])
    doc = json.loads(ok.output)
    assert ok.exit_code == 0 and doc["results"][0]["lists"] == [] and doc["check"]["checked"] == 1
    assert "None of the 1" in runner.invoke(app, ["domains", "contoso-travel.example", "-l", str(mine)]).output
    none = runner.invoke(app, ["domains", "contoso-travel.example"])
    assert none.exit_code == 2 and "No threat list" in none.output


def test_demo_save(tmp_path: Path) -> None:
    out = tmp_path / "heavy.html"
    assert runner.invoke(app, ["demo", "--save", str(out), "--name", "heavy"]).exit_code == 0
    assert "Northwind Video" in out.read_text()
    assert runner.invoke(app, ["demo", "--save", str(out), "--name", "nope"]).exit_code == 2
    res = runner.invoke(app, ["scan", str(out), "--static", "--no-follow"])
    assert res.exit_code == 0 and "northwind-video.example" in res.output
