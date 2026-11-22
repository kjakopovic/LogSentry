from collections.abc import Callable, Iterable
from pathlib import Path

import pytest

from logsentry.model import LogEvent
from logsentry.parsers import Parser

FIXTURES = Path(__file__).parent / "fixtures"


def fixture_lines(name: str) -> list[str]:
    return (FIXTURES / name).read_text(encoding="utf-8").splitlines()


def feed_all(parser: Parser, lines: Iterable[str]) -> list[LogEvent]:
    events: list[LogEvent] = []
    for line in lines:
        events.extend(parser.feed(line))
    return events + parser.flush()


@pytest.fixture
def write_config(tmp_path: Path) -> Callable[[str], Path]:
    """Piše config.toml s lokalnim profilom ("test") i vraća putanju."""

    def write(sources: str, extra: str = "") -> Path:
        path = tmp_path / "config.toml"
        path.write_text(
            f"""
default_profile = "test"

[profiles.test]
transport = "local"
database = "{tmp_path / "test.db"}"
{extra}
{sources}
""",
            encoding="utf-8",
        )
        return path

    return write
