import shutil
from pathlib import Path

import pytest
from conftest import FIXTURES
from typer.testing import CliRunner

from logsentry import __version__
from logsentry.cli import app

runner = CliRunner(env={"COLUMNS": "200"})


@pytest.fixture
def config(tmp_path: Path, write_config) -> Path:
    log_dir = tmp_path / "logs"
    log_dir.mkdir()
    for name in ("app.log", "access.log"):
        shutil.copy(FIXTURES / name, log_dir / name)
    return write_config(
        f"""
[[profiles.test.sources]]
name = "app"
type = "file"
path = "{log_dir / "app.log"}"
parser = "json"
container = "api"

[[profiles.test.sources]]
name = "nginx"
type = "file"
path = "{log_dir / "access.log"}"
parser = "nginx"
container = "nginx"
"""
    )


def invoke(config: Path, *args: str):
    return runner.invoke(app, ["--config", str(config), *args])


def test_version() -> None:
    result = runner.invoke(app, ["--version"])

    assert result.exit_code == 0
    assert __version__ in result.stdout


def test_fetch_search_and_stats(config: Path) -> None:
    result = invoke(config, "fetch")
    assert result.exit_code == 0, result.output
    assert "app" in result.output and "nginx" in result.output

    result = invoke(config, "search", "--level", "error")
    assert result.exit_code == 0
    assert "Unhandled error on GET /reports/average" in result.output
    assert "GET /orders?limit=25 -> 502" in result.output
    assert "User 3230 not found" not in result.output

    result = invoke(config, "search", "config.php", "--raw")
    assert result.output.strip().endswith('"python-requests/2.32" rt=0.003 urt="0.003"')

    result = invoke(config, "search", "-s", "app", "-l", "critical", "-d")
    assert "Database unavailable at startup" in result.output

    result = invoke(config, "stats")
    assert result.exit_code == 0
    assert "ERROR" in result.output

    result = invoke(config, "stats", "--by", "status", "-s", "nginx")
    assert "404" in result.output and "502" in result.output


def test_search_on_empty_database(config: Path) -> None:
    result = invoke(config, "search", "anything")
    assert result.exit_code == 0
    assert "logsentry fetch" in result.output


def test_bad_options_are_explained(config: Path) -> None:
    result = invoke(config, "search", "--level", "loud")
    assert result.exit_code == 1
    assert "nepoznata razina" in result.output

    result = invoke(config, "stats", "--by", "planet")
    assert result.exit_code == 1


def test_init_writes_loadable_config(tmp_path: Path) -> None:
    path = tmp_path / "config.toml"
    result = runner.invoke(app, ["--config", str(path), "init", "-y"])
    assert result.exit_code == 0, result.output
    assert "[profiles.local]" in path.read_text()

    result = runner.invoke(app, ["--config", str(path), "init", "-y"])
    assert result.exit_code == 1

    result = runner.invoke(
        app, ["--config", str(path), "init", "-y", "--append", "--profile", "vps", "--port", "22"]
    )
    assert result.exit_code == 0, result.output
    text = path.read_text()
    assert text.count("default_profile") == 1
    assert "[profiles.vps]" in text
