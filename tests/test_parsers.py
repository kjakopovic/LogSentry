from datetime import UTC, datetime

from conftest import feed_all, fixture_lines

from logsentry.model import Level
from logsentry.parsers import JsonParser, NginxParser, PythonTextParser


def test_nginx_parses_fields_and_level_from_status() -> None:
    events = feed_all(NginxParser("nginx", "nginx"), fixture_lines("access.log"))

    first = events[0]
    assert first.ts == datetime(2026, 11, 19, 17, 37, 27, tzinfo=UTC)
    assert first.level is Level.INFO
    assert first.message == "GET /reports/daily -> 200"
    assert first.container == "nginx"
    assert first.extra["client_ip"] == "198.51.100.38"
    assert first.extra["status"] == 200
    assert first.extra["request_time"] == 0.042

    levels = [e.level for e in events]
    assert levels == [
        Level.INFO,  # 200
        Level.INFO,  # 201
        Level.WARNING,  # 404
        Level.WARNING,  # 404
        Level.ERROR,  # 500
        Level.ERROR,  # 502
        Level.WARNING,  # 400, neispravan zahtjev
        Level.UNPARSED,
    ]


def test_nginx_handles_garbage_request_line() -> None:
    events = feed_all(NginxParser("nginx"), fixture_lines("access.log"))
    garbage = events[6]

    assert garbage.extra["status"] == 400
    assert "method" not in garbage.extra
    assert "upstream_time" not in garbage.extra
    assert garbage.message.startswith('"\\x16')


def test_nginx_time_with_offset_is_converted_to_utc() -> None:
    line = '1.2.3.4 - - [19/Nov/2026:18:00:00 +0100] "GET / HTTP/1.1" 200 1 "-" "ua"'
    [event] = NginxParser("nginx").feed(line)

    assert event.ts == datetime(2026, 11, 19, 17, 0, tzinfo=UTC)
    assert "request_time" not in event.extra


def test_unparsed_line_keeps_text_and_previous_timestamp() -> None:
    events = feed_all(NginxParser("nginx"), fixture_lines("access.log"))
    unparsed = events[-1]

    assert unparsed.level is Level.UNPARSED
    assert unparsed.raw == "this line is not an nginx log line"
    assert unparsed.ts == events[-2].ts


def test_json_parser() -> None:
    events = feed_all(JsonParser("app", "api"), fixture_lines("app.log"))

    warning = events[1]
    assert warning.level is Level.WARNING
    assert warning.message == "User 3230 not found"
    assert warning.extra["request_id"] == "e308cf9df344"
    assert "ts" not in warning.extra and "level" not in warning.extra

    error = events[3]
    assert error.level is Level.ERROR
    assert error.extra["error"] == "ZeroDivisionError: float division by zero"
    assert error.extra["exception"].startswith("Traceback")

    assert events[4].level is Level.CRITICAL
    # Bez vremena ili bez JSON-a: redak se čuva kao UNPARSED.
    assert [e.level for e in events[-2:]] == [Level.UNPARSED, Level.UNPARSED]


def test_python_text_joins_traceback_into_one_event() -> None:
    events = feed_all(PythonTextParser("api-stdout", "api"), fixture_lines("api_stdout.log"))

    assert [e.level for e in events] == [
        Level.INFO,
        Level.WARNING,
        Level.ERROR,
        Level.CRITICAL,
        Level.INFO,
    ]
    error = events[2]
    assert error.message == "Unhandled error on GET /reports/average"
    assert error.ts == datetime(2026, 11, 19, 17, 37, 49, 108000, tzinfo=UTC)
    assert error.extra["logger"] == "demoapp.api"
    assert error.extra["error"] == "ZeroDivisionError: float division by zero"
    assert error.raw.count("\n") == 5  # zaglavlje + 5 redaka tracebacka


def test_python_text_keeps_chained_exceptions_together() -> None:
    events = feed_all(PythonTextParser("api-stdout"), fixture_lines("api_stdout.log"))
    critical = events[3]

    assert "During handling of the above exception" in critical.extra["traceback"]
    assert critical.extra["error"] == "SystemExit: 3"


def test_python_text_waits_for_traceback_end() -> None:
    parser = PythonTextParser("api-stdout")

    assert parser.feed("2026-11-19 17:37:49,108 ERROR    demoapp.api: boom") == []
    assert parser.feed("Traceback (most recent call last):") == []
    assert parser.feed("ValueError: x") == []
    [event] = parser.feed("2026-11-19 17:37:50,000 INFO     demoapp.api: next")
    assert event.extra["error"] == "ValueError: x"
    [last] = parser.flush()
    assert last.message == "next"


def test_python_text_line_before_any_header_is_unparsed() -> None:
    [event] = PythonTextParser("x").feed("random output")
    assert event.level is Level.UNPARSED
