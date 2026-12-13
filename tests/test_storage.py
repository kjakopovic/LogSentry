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


def test_error_groups_and_fingerprint_lookup(db: Database) -> None:
    with db.transaction():
        db.insert_events(
            [
                event(11, Level.ERROR, "Database error: connection refused", source="api-stdout"),
                event(12, Level.WARNING, "User 7 not found"),
            ]
        )
    groups = db.error_groups(EventFilter())

    assert [(g.count, g.sources) for g in groups] == [(2, ["api-stdout", "app"]), (1, ["nginx"])]
    assert groups[0].first == T0 + timedelta(minutes=10)
    assert groups[0].example.message == "Database error: connection refused"
    # Upozorenja nemaju fingerprint, pa nisu među greškama.
    assert db.known_fingerprints() == {g.fp for g in groups}

    found = db.events_by_fingerprint(groups[0].fp[:4])
    assert [e.source for e in found] == ["app", "api-stdout"]
    assert db.events_by_fingerprint("0000000000") == []


def test_iter_events_is_chronological_across_sources(db: Database) -> None:
    with db.transaction():
        db.insert_events([event(7, Level.INFO, "late insert, early time", source="nginx")])

    times = [e.ts for e in db.iter_events()]
    assert times == sorted(times) and len(times) == 6


def test_alerts_roundtrip_and_replace(db: Database) -> None:
    from logsentry.model import Alert

    alert = Alert(T0, "bruteforce", Level.CRITICAL, "203.0.113.9", "Brute-force", {"failures": 12})
    later = Alert(T0 + timedelta(hours=1), "scan", Level.ERROR, "203.0.113.9", "Skeniranje")
    with db.transaction():
        assert db.insert_alerts([alert, later]) == 2
        assert db.insert_alerts([alert]) == 0  # isti alert sprema se jednom

    assert db.alerts() == [alert, later]
    assert db.alerts(since=T0 + timedelta(minutes=1)) == [later]
    assert db.alerts(detectors=["bruteforce"]) == [alert]

    with db.transaction():
        db.replace_alerts([later])
    assert db.alerts() == [later]


def test_old_database_is_migrated(tmp_path: Path) -> None:
    import sqlite3

    path = tmp_path / "old.db"
    conn = sqlite3.connect(path)
    conn.executescript(
        """
        CREATE TABLE events (
            id INTEGER PRIMARY KEY, ts TEXT NOT NULL, source TEXT NOT NULL, container TEXT,
            level INTEGER NOT NULL, message TEXT NOT NULL, raw TEXT NOT NULL,
            extra TEXT NOT NULL DEFAULT '{}'
        );
        INSERT INTO events (ts, source, level, message, raw)
        VALUES ('2026-11-19T10:00:00.000000Z', 'app', 40, 'User 5 exploded', 'x'),
               ('2026-11-19T10:00:01.000000Z', 'app', 20, 'fine', 'y');
        PRAGMA user_version = 1;
        """
    )
    conn.close()

    with Database(path) as migrated:
        groups = migrated.error_groups(EventFilter())
        assert [(g.count, g.example.message) for g in groups] == [(1, "User 5 exploded")]
        assert migrated.count(EventFilter()) == 2
