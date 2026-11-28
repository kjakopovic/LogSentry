import shutil
from pathlib import Path

from conftest import FIXTURES

from logsentry.config import load_config
from logsentry.fetch import fetch_sources
from logsentry.storage import Database, EventFilter
from logsentry.transport import LocalTransport


def sources(log_dir: Path) -> str:
    return f"""
docker_command = "logsentry-test-no-such-docker"

[[profiles.test.sources]]
name = "app"
type = "file"
path = "{log_dir / "app.log"}"
parser = "json"
container = "api"

[[profiles.test.sources]]
name = "api-stdout"
type = "docker"
docker_name = "demo-api"
parser = "python_text"
"""


def test_fetch_is_incremental_and_failures_are_isolated(tmp_path: Path, write_config) -> None:
    log_dir = tmp_path / "logs"
    log_dir.mkdir()
    shutil.copy(FIXTURES / "app.log", log_dir / "app.log")
    profile = load_config(write_config(sources(log_dir))).profile()

    with Database(profile.database) as db:
        reports = fetch_sources(profile, LocalTransport(), db)
        assert reports[0].events == 8 and reports[0].error is None
        # Docker izvor ne uspije, ali to ne utječe na datoteku i ništa od njega se ne sprema.
        assert reports[1].error and "logsentry-test-no-such-docker" in reports[1].error
        assert db.get_cursor("api-stdout") is None

        again = fetch_sources(profile, LocalTransport(), db, names=["app"])
        assert again[0].events == 0

        full = fetch_sources(profile, LocalTransport(), db, names=["app"], full=True)
        assert (full[0].deleted, full[0].events) == (8, 8)
        assert db.count(EventFilter()) == 8
