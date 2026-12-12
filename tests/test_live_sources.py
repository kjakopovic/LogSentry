"""Praćenje uživo: docker logs -f, docker events, tunel i LiveReader."""

import json
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

import pytest
from test_docker_source import LINES, FakeDocker, FakeProcess, make_source

from logsentry.config import SourceConfig, load_config
from logsentry.live import LiveReader
from logsentry.model import Level
from logsentry.sources import EventsSource, SourceError
from logsentry.sources.events import parse_docker_event
from logsentry.transport import LocalTransport, TransportError


def docker_event_line(nanos: int, action: str, name: str = "demo-api", **attributes) -> str:
    return json.dumps(
        {
            "Type": "container",
            "Action": action,
            "Actor": {
                "ID": "abc",
                "Attributes": {"name": name, "image": "demoapp-api", **attributes},
            },
            "time": nanos // 10**9,
            "timeNano": nanos,
        }
    )


EVENT_LINES = [
    docker_event_line(1_796_000_000_100_000_000, "die", exitCode="1"),
    docker_event_line(1_796_000_000_600_000_000, "start"),
    docker_event_line(1_796_000_005_000_000_000, "health_status: unhealthy"),
    "this is not json",
]


class FakeEvents(FakeDocker):
    """Glumi `docker events`: uvijek vraća sve retke, a izvor sam preskače već viđene."""

    def start(self, command, follow: bool = False):
        self.commands.append(list(command))
        return FakeProcess(self.lines, self.exit_code)


def make_events_source(transport) -> EventsSource:
    return EventsSource(SourceConfig("docker-events", "events", ""), transport, ("docker",))


def test_parse_docker_event() -> None:
    nanos, event = parse_docker_event(EVENT_LINES[0], "docker-events")
    assert nanos == 1_796_000_000_100_000_000
    assert (event.container, event.level) == ("demo-api", Level.ERROR)
    assert event.extra == {"action": "die", "image": "demoapp-api", "exit_code": 1}
    assert event.message == "demo-api: die (izlazni kod 1)"

    _, unhealthy = parse_docker_event(EVENT_LINES[2], "docker-events")
    assert (unhealthy.level, unhealthy.extra["action"]) == (Level.WARNING, "health_status")
    assert parse_docker_event("{}", "x") is None


def test_events_read_is_incremental() -> None:
    transport = FakeEvents(EVENT_LINES)
    source = make_events_source(transport)
    first = list(source.read(None))

    assert [e.extra["action"] for e in first] == ["die", "start", "health_status"]
    assert source.cursor == {"last_ns": 1_796_000_005_000_000_000}
    command = transport.commands[0]
    assert command[:4] == ["docker", "events", "--since", "0"]
    assert "--until" in command and "event=start" in command

    again = make_events_source(transport)
    assert (
        list(again.read({"last_ns": 1_796_000_000_600_000_000}))[0].extra["health"] == "unhealthy"
    )
    assert "1796000000.600000000" in transport.commands[1]


def test_events_error_is_reported() -> None:
    source = make_events_source(FakeEvents(["sudo: a password is required"], exit_code=1))
    with pytest.raises(SourceError, match="password is required"):
        list(source.read(None))


def test_docker_follow_yields_events_and_safe_cursor() -> None:
    source = make_source(FakeDocker(LINES))
    stop = threading.Event()
    batches = []
    cursors = []
    for events in source.follow(None, stop, interval=0.01):
        batches.append([e.message for e in events])
        cursors.append(source.cursor)
        if len(batches) == 2:
            stop.set()

    # Upozorenje izlazi čim stigne sljedeće zaglavlje, a greška s tracebackom na kraju toka.
    assert batches == [["User 1 not found"], ["boom"]]
    # Dok parser još drži "boom", pozicija ostaje na retku prije njega.
    assert cursors[0] == {"last_ts": "2026-11-19T17:37:40.430123456Z"}
    assert cursors[1] == {"last_ts": "2026-11-19T17:37:49.118900000Z"}


def test_docker_follow_reports_missing_container() -> None:
    source = make_source(FakeDocker(["Error response from daemon: No such container: demo-api"]))
    with pytest.raises(SourceError, match="No such container"):
        list(source.follow(None, threading.Event(), interval=0.01))


def test_live_reader_follows_file(tmp_path: Path, write_config) -> None:
    log_file = tmp_path / "app.log"
    log_file.write_text('{"ts": "2026-12-01T10:00:00+00:00", "level": "INFO", "message": "one"}\n')
    profile = load_config(
        write_config(
            f"""
[[profiles.test.sources]]
name = "app"
type = "file"
path = "{log_file}"
parser = "json"
"""
        )
    ).profile()
    reader = LiveReader(profile, LocalTransport(), list(profile.sources), {}, interval=0.05)
    reader.start()
    try:
        first = reader.get(timeout=3)
        assert first is not None and [e.message for e in first.events] == ["one"]

        with log_file.open("a") as file:
            file.write('{"ts": "2026-12-01T10:00:01+00:00", "level": "ERROR", "message": "two"}\n')
        second = reader.get(timeout=3)
        assert second is not None and [e.message for e in second.events] == ["two"]
        assert second.cursor is not None and second.cursor["offset"] == log_file.stat().st_size
    finally:
        reader.stop()


class _Health(BaseHTTPRequestHandler):
    def do_GET(self) -> None:  # noqa: N802 - ime zadaje http.server
        body = b'{"status": "ok", "database": "up", "uptime_seconds": 42.0}'
        self.send_response(200 if self.path == "/health" else 404)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args) -> None:
        pass


def test_http_get_and_health() -> None:
    from logsentry.server import fetch_health

    server = HTTPServer(("127.0.0.1", 0), _Health)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        url = f"http://127.0.0.1:{server.server_port}"
        response = LocalTransport().http_get(f"{url}/health")
        assert response.status == 200 and '"database": "up"' in response.body

        health = fetch_health(LocalTransport(), f"{url}/health")
        assert health.ok and health.summary == "HTTP 200, status: ok, database: up, radi 42 s"
        assert not fetch_health(LocalTransport(), f"{url}/missing").ok
    finally:
        server.shutdown()
        server.server_close()

    with pytest.raises(TransportError):
        LocalTransport().http_get(f"http://127.0.0.1:{server.server_port}/health", timeout=1)
