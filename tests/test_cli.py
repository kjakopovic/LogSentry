import shutil
import threading
from pathlib import Path

import pytest
from conftest import FIXTURES
from typer.testing import CliRunner

from logsentry import __version__
from logsentry.cli import app
from logsentry.config import load_config
from logsentry.storage import Database, EventFilter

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

# Testni logovi su stari, pa bi ih detektor tišine uživo odmah prijavio.
[detectors]
silence = 1e12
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


def test_errors_analyze_and_report(config: Path, tmp_path: Path) -> None:
    assert invoke(config, "fetch").exit_code == 0

    result = invoke(config, "errors", "top")
    assert result.exit_code == 0, result.output
    assert "Unhandled error on GET /reports/average | ZeroDivisionError" in result.output
    assert "HTTP 502 GET /orders" in result.output

    with Database(load_config(config).profile().database) as db:
        fp = next(g.fp for g in db.error_groups(EventFilter()) if "ZeroDivision" in g.example.raw)
    result = invoke(config, "errors", "show", fp[:5])
    assert result.exit_code == 0, result.output
    assert fp in result.output and "Traceback (most recent call last)" in result.output
    assert invoke(config, "errors", "show", "ffffffffff").exit_code == 1

    result = invoke(config, "analyze")
    assert result.exit_code == 0, result.output
    assert "Obrađeno 16 zapisa" in result.output
    assert invoke(config, "analyze", "--detector", "magic").exit_code == 1

    output = tmp_path / "out" / "report.html"
    result = invoke(config, "report", "--since", "2026-11-19T17:00", "-o", str(output))
    assert result.exit_code == 0, result.output
    html = output.read_text(encoding="utf-8")
    assert "Zapisi po razini" in html and "HTTP odgovori po statusu" in html
    assert "ZeroDivisionError" in html and "data:image/svg+xml;base64," in html
    assert "203.0.113.218" in html


def test_watch_stores_new_lines_and_alerts(config: Path, tmp_path: Path) -> None:
    access = tmp_path / "logs" / "access.log"
    attack = "".join(
        f'203.0.113.9 - - [19/Nov/2026:18:00:{i:02d} +0000] "POST /login HTTP/1.1" 401 30 '
        f'"-" "python-requests/2.32" rt=0.004 urt="0.004"\n'
        for i in range(12)
    )
    # Prvo pokretanje dočita postojeće retke, a napad stiže dok praćenje traje.
    writer = threading.Timer(0.6, lambda: access.open("a").write(attack))
    writer.start()
    result = invoke(config, "watch", "--duration", "2.5", "--interval", "0.2", "-l", "error")
    writer.join()

    assert result.exit_code == 0, result.output
    assert "Dočitano 16 zapisa" in result.output
    assert "ALERT brute-force" in result.output and "203.0.113.9" in result.output
    assert "POST /login -> 401" not in result.output  # filtar razine skriva upozorenja
    assert "12 novih zapisa, 1 alerta" in result.output

    with Database(load_config(config).profile().database) as db:
        assert [a.detector for a in db.alerts()] == ["bruteforce"]
        assert db.count(EventFilter(sources=["nginx"])) == 20


def test_evaluate_reports_precision_and_recall(config: Path, tmp_path: Path) -> None:
    access = tmp_path / "logs" / "access.log"
    with access.open("a") as file:
        for i in range(12):
            file.write(
                f'203.0.113.9 - - [19/Nov/2026:18:00:{i:02d} +0000] "POST /login HTTP/1.1" '
                f'401 30 "-" "x" rt=0.004 urt="0.004"\n'
            )
    assert invoke(config, "fetch").exit_code == 0
    incidents = tmp_path / "incidents.jsonl"
    incidents.write_text(
        '{"scenario": "bruteforce", "start": "2026-11-19T18:00:00+00:00", '
        '"end": "2026-11-19T18:00:12+00:00", "ip": "203.0.113.9"}\n'
    )

    result = invoke(config, "evaluate", "--incidents", str(incidents))
    assert result.exit_code == 0, result.output
    assert "Odziv: 100%" in result.output and "Preciznost: 100%" in result.output

    incidents.write_text(
        '{"scenario": "scan", "start": "2026-11-19T18:00:00+00:00", '
        '"end": "2026-11-19T18:00:12+00:00", "ip": "203.0.113.200"}\n'
    )
    result = invoke(config, "evaluate", "--incidents", str(incidents))
    assert result.exit_code == 1
    assert "Odziv: 0%" in result.output
