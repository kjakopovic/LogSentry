from collections.abc import Iterator, Sequence
from typing import BinaryIO

import pytest

from logsentry.config import SourceConfig
from logsentry.model import Level
from logsentry.parsers import create_parser
from logsentry.sources import DockerSource, SourceError
from logsentry.sources.docker import normalize_docker_ts
from logsentry.transport import FileStat, RemoteProcess, Transport

LINES = [
    "2026-11-19T17:37:40.430123456Z 2026-11-19 17:37:40,430 WARNING  demoapp.api: User 1 not found",
    "2026-11-19T17:37:49.1Z 2026-11-19 17:37:49,108 ERROR    demoapp.api: boom",
    "2026-11-19T17:37:49.118832770Z Traceback (most recent call last):",
    "2026-11-19T17:37:49.118900000Z ValueError: x",
]


class FakeProcess(RemoteProcess):
    def __init__(self, lines: list[str], exit_code: int) -> None:
        self._lines = lines
        self._exit_code = exit_code

    def lines(self) -> Iterator[str]:
        yield from self._lines

    def wait(self) -> int:
        return self._exit_code

    def close(self) -> None:
        pass


class FakeDocker(Transport):
    """Glumi `docker logs --since`: vraća retke s vremenom većim ili jednakim od --since."""

    def __init__(self, lines: list[str], exit_code: int = 0) -> None:
        self.lines = lines
        self.exit_code = exit_code
        self.commands: list[list[str]] = []

    def http_get(self, url: str, timeout: float = 5.0):
        raise NotImplementedError

    def start(self, command: Sequence[str], follow: bool = False) -> RemoteProcess:
        self.commands.append(list(command))
        lines = self.lines
        if "--since" in command:
            since = command[command.index("--since") + 1]
            lines = [ln for ln in lines if (normalize_docker_ts(ln.split(" ")[0]) or "") >= since]
        return FakeProcess(lines, self.exit_code)

    def stat(self, path: str) -> FileStat | None:
        raise NotImplementedError

    def listdir(self, path: str) -> list[str]:
        raise NotImplementedError

    def open(self, path: str) -> BinaryIO:
        raise NotImplementedError


def make_source(transport: Transport) -> DockerSource:
    config = SourceConfig("api-stdout", "docker", "python_text", "api", docker_name="demo-api")
    parser = create_parser("python_text", "api-stdout", "api")
    return DockerSource(config, transport, parser, ("sudo", "-n", "docker"))


def test_normalize_docker_ts_pads_fraction() -> None:
    assert normalize_docker_ts("2026-11-19T17:37:49.1Z") == "2026-11-19T17:37:49.100000000Z"
    assert normalize_docker_ts("2026-11-19T17:37:49Z") == "2026-11-19T17:37:49.000000000Z"
    assert normalize_docker_ts("Error:") is None


def test_reads_lines_and_joins_traceback() -> None:
    transport = FakeDocker(LINES)
    source = make_source(transport)

    events = list(source.read(None))

    assert transport.commands == [["sudo", "-n", "docker", "logs", "--timestamps", "demo-api"]]
    assert [e.level for e in events] == [Level.WARNING, Level.ERROR]
    assert events[1].extra["error"] == "ValueError: x"
    assert source.cursor == {"last_ts": "2026-11-19T17:37:49.118900000Z"}


def test_next_read_skips_already_seen_lines() -> None:
    transport = FakeDocker(LINES)
    first = make_source(transport)
    list(first.read(None))

    transport.lines = LINES + [
        "2026-11-19T17:38:00.000000001Z 2026-11-19 17:38:00,000 INFO     demoapp.api: new"
    ]
    second = make_source(transport)
    events = list(second.read(first.cursor))

    assert transport.commands[-1][-3:] == ["--since", "2026-11-19T17:37:49.118900000Z", "demo-api"]
    assert [e.message for e in events] == ["new"]


def test_no_new_lines_keeps_cursor() -> None:
    transport = FakeDocker(LINES)
    source = make_source(transport)
    cursor = {"last_ts": "2026-11-19T17:37:49.118900000Z"}

    assert list(source.read(cursor)) == []
    assert source.cursor == cursor


def test_docker_error_is_reported() -> None:
    transport = FakeDocker(["sudo: a password is required"], exit_code=1)
    source = make_source(transport)

    with pytest.raises(SourceError, match="a password is required"):
        list(source.read(None))
