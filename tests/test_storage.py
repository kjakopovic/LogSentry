from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from logsentry.model import Level, LogEvent
from logsentry.storage import Database, EventFilter
from logsentry.storage.db import fts_query

T0 = datetime(2026, 11, 19, 10, 0, tzinfo=UTC)


def event(minutes: int, level: Level, message: str, source: str = "app", **extra) -> LogEvent:
    return LogEvent(
        ts=T0 + timedelta(minutes=minutes),
        source=source,
        level=level,
        message=message,
        raw=f"{level.name} {message}",
        container="api" if source == "app" else "nginx",
        extra=extra,
    )


@pytest.fixture
def db(tmp_path: Path) -> Database:
    database = Database(tmp_path / "test.db")
    with database.transaction():
        database.insert_events(
            [
                event(0, Level.INFO, "API started"),
                event(5, Level.WARNING, "User 4512 not found"),
                event(10, Level.ERROR, "Database error: connection refused"),
                event(70, Level.INFO, "GET /wp-admin/ -> 404", source="nginx", status=404),
                event(75, Level.ERROR, "GET /orders -> 502", source="nginx", status=502),
            ]
        )
    return database


def test_search_returns_newest_in_chronological_order(db: Database) -> None:
    events = db.search(EventFilter(), limit=2)
    assert [e.message for e in events] == ["GET /wp-admin/ -> 404", "GET /orders -> 502"]


def test_search_filters(db: Database) -> None:
    def messages(**kwargs) -> list[str]:
        return [e.message for e in db.search(EventFilter(**kwargs))]

    assert messages(min_level=Level.ERROR) == [
        "Database error: connection refused",
        "GET /orders -> 502",
    ]
    assert messages(sources=["nginx"], min_level=Level.WARNING) == ["GET /orders -> 502"]
    assert messages(containers=["api"], since=T0 + timedelta(minutes=5)) == [
        "User 4512 not found",
        "Database error: connection refused",
    ]
    assert messages(until=T0 + timedelta(minutes=5)) == ["API started"]


def test_full_text_search(db: Database) -> None:
    assert [e.message for e in db.search(EventFilter(text="connection refused"))] == [
        "Database error: connection refused"
    ]
    # Crtica i navodnici nisu FTS5 operatori, nego dio riječi koja se traži.
    assert len(db.search(EventFilter(text="wp-admin"))) == 1
    assert db.search(EventFilter(text='"unbalanced')) == []


def test_fts_query_quotes_every_term() -> None:
    assert fts_query('wp-admin say "hi"') == '"wp-admin" "say" """hi"""'


def test_count_and_group_counts(db: Database) -> None:
    assert db.count(EventFilter(min_level=Level.WARNING)) == 3
    assert dict(db.group_counts("level", EventFilter())) == {20: 2, 30: 1, 40: 2}
    assert db.group_counts("hour", EventFilter()) == [("2026-11-19T10", 3), ("2026-11-19T11", 2)]
    assert db.group_counts("status", EventFilter()) == [(404, 1), (502, 1)]


def test_cursor_roundtrip(db: Database) -> None:
    assert db.get_cursor("app") is None
    with db.transaction():
        db.save_cursor("app", {"offset": 10})
        db.save_cursor("app", {"offset": 20})
    assert db.get_cursor("app") == {"offset": 20}


def test_reset_source_removes_events_and_index(db: Database) -> None:
    with db.transaction():
        db.save_cursor("nginx", {"offset": 1})
        assert db.reset_source("nginx") == 2

    assert db.get_cursor("nginx") is None
    assert db.search(EventFilter(text="wp-admin")) == []
    assert db.count(EventFilter()) == 3


def test_failed_transaction_saves_nothing(db: Database) -> None:
    with pytest.raises(RuntimeError), db.transaction():
        db.insert_events([event(80, Level.INFO, "half done")])
        db.save_cursor("app", {"offset": 99})
        raise RuntimeError("veza je pukla")

    assert db.count(EventFilter()) == 5
    assert db.get_cursor("app") is None


def test_extra_and_level_survive_roundtrip(db: Database) -> None:
    [stored] = db.search(EventFilter(text="502"))
    assert stored.level is Level.ERROR
    assert stored.extra == {"status": 502}
    assert stored.ts == T0 + timedelta(minutes=75)


def test_source_summaries(db: Database) -> None:
    summaries = {s.source: s for s in db.source_summaries()}
    assert summaries["app"].events == 3
    assert summaries["nginx"].last == T0 + timedelta(minutes=75)
