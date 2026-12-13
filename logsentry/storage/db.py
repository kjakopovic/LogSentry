"""Lokalna SQLite baza zapisa.

Tablica `events` drži sve zapise, a `events_fts` je FTS5 indeks nad cijelim tekstom
zapisa (uključujući traceback) za brzu pretragu riječi. Indeks se puni okidačima,
pa ga ostatak koda ne mora održavati.
"""

import json
import sqlite3
from collections.abc import Iterable, Iterator
from contextlib import contextmanager
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from logsentry.detectors.fingerprint import fingerprint
from logsentry.model import Alert, Level, LogEvent
from logsentry.timeutil import from_storage, to_storage

SCHEMA_VERSION = 2

SCHEMA = """
CREATE TABLE IF NOT EXISTS events (
    id        INTEGER PRIMARY KEY,
    ts        TEXT    NOT NULL,
    source    TEXT    NOT NULL,
    container TEXT,
    level     INTEGER NOT NULL,
    message   TEXT    NOT NULL,
    raw       TEXT    NOT NULL,
    extra     TEXT    NOT NULL DEFAULT '{}',
    fp        TEXT
);
CREATE INDEX IF NOT EXISTS events_ts ON events (ts);
CREATE INDEX IF NOT EXISTS events_source_ts ON events (source, ts);
CREATE INDEX IF NOT EXISTS events_level_ts ON events (level, ts);

CREATE VIRTUAL TABLE IF NOT EXISTS events_fts
    USING fts5 (raw, content = 'events', content_rowid = 'id');

CREATE TRIGGER IF NOT EXISTS events_fts_insert AFTER INSERT ON events BEGIN
    INSERT INTO events_fts (rowid, raw) VALUES (new.id, new.raw);
END;
CREATE TRIGGER IF NOT EXISTS events_fts_delete AFTER DELETE ON events BEGIN
    INSERT INTO events_fts (events_fts, rowid, raw) VALUES ('delete', old.id, old.raw);
END;

CREATE TABLE IF NOT EXISTS cursors (
    source     TEXT PRIMARY KEY,
    state      TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS alerts (
    id       INTEGER PRIMARY KEY,
    ts       TEXT    NOT NULL,
    detector TEXT    NOT NULL,
    severity INTEGER NOT NULL,
    key      TEXT    NOT NULL,
    title    TEXT    NOT NULL,
    details  TEXT    NOT NULL DEFAULT '{}',
    UNIQUE (detector, key, ts)
);
CREATE INDEX IF NOT EXISTS alerts_ts ON alerts (ts);
"""

# Indeks nad stupcem fp stvara se nakon migracije, jer ga stara baza još nema.
FP_INDEX = "CREATE INDEX IF NOT EXISTS events_fp ON events (fp) WHERE fp IS NOT NULL"

# Grupiranje za `stats --by`. Ključevi su fiksni, pa se u SQL nikad ne umeće korisnički unos.
GROUP_BY = {
    "level": "level",
    "source": "source",
    "container": "coalesce(container, '-')",
    "hour": "substr(ts, 1, 13)",
    "status": "json_extract(extra, '$.status')",
    "error": "json_extract(extra, '$.error')",
}


@dataclass(slots=True)
class EventFilter:
    text: str | None = None
    min_level: Level | None = None
    since: datetime | None = None
    until: datetime | None = None
    sources: list[str] = field(default_factory=list)
    containers: list[str] = field(default_factory=list)

    def where(self) -> tuple[str, list[Any]]:
        clauses: list[str] = []
        params: list[Any] = []
        if self.min_level is not None:
            clauses.append("level >= ?")
            params.append(int(self.min_level))
        if self.since is not None:
            clauses.append("ts >= ?")
            params.append(to_storage(self.since))
        if self.until is not None:
            clauses.append("ts < ?")
            params.append(to_storage(self.until))
        if self.sources:
            clauses.append(f"source IN ({', '.join('?' * len(self.sources))})")
            params.extend(self.sources)
        if self.containers:
            clauses.append(f"container IN ({', '.join('?' * len(self.containers))})")
            params.extend(self.containers)
        if self.text:
            clauses.append("id IN (SELECT rowid FROM events_fts WHERE events_fts MATCH ?)")
            params.append(fts_query(self.text))
        return (" WHERE " + " AND ".join(clauses)) if clauses else "", params


def fts_query(text: str) -> str:
    """Svaka riječ postaje fraza u navodnicima, pa znakovi poput - ili * nisu FTS5 operatori."""
    terms = ['"' + term.replace('"', '""') + '"' for term in text.split()]
    return " ".join(terms)


@dataclass(frozen=True, slots=True)
class SourceSummary:
    source: str
    events: int
    first: datetime | None
    last: datetime | None
    fetched_at: datetime | None


@dataclass(frozen=True, slots=True)
class ErrorGroupRow:
    fp: str
    count: int
    first: datetime
    last: datetime
    level: Level
    sources: list[str]
    example: LogEvent


class Database:
    def __init__(self, path: Path) -> None:
        self.path = path
        path.parent.mkdir(parents=True, exist_ok=True)
        self.conn = sqlite3.connect(path)
        self.conn.row_factory = sqlite3.Row
        self.conn.execute("PRAGMA journal_mode = WAL")
        version = self.conn.execute("PRAGMA user_version").fetchone()[0]
        if version > SCHEMA_VERSION:
            raise RuntimeError(f"{path} je iz novije verzije alata (shema {version})")
        with self.conn:
            self.conn.executescript(SCHEMA)
            if version == 1:
                self._migrate_to_v2()
            self.conn.execute(FP_INDEX)
            self.conn.execute(f"PRAGMA user_version = {SCHEMA_VERSION}")

    def _migrate_to_v2(self) -> None:
        """Baza iz 2. kontrolne točke nema fingerprint grešaka: dodaj stupac i izračunaj ga."""
        self.conn.execute("ALTER TABLE events ADD COLUMN fp TEXT")
        rows = self.conn.execute(
            "SELECT * FROM events WHERE level >= ?", (int(Level.ERROR),)
        ).fetchall()
        self.conn.executemany(
            "UPDATE events SET fp = ? WHERE id = ?",
            [(fingerprint(_row_to_event(row)), row["id"]) for row in rows],
        )

    def close(self) -> None:
        self.conn.close()

    def __enter__(self) -> "Database":
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()

    @contextmanager
    def transaction(self) -> Iterator[None]:
        """Sve unutar bloka sprema se zajedno ili se ništa ne sprema."""
        with self.conn:
            yield

    def insert_events(self, events: Iterable[LogEvent], batch_size: int = 1000) -> int:
        count = 0
        batch: list[tuple[Any, ...]] = []
        for event in events:
            batch.append(
                (
                    to_storage(event.ts),
                    event.source,
                    event.container,
                    int(event.level),
                    event.message,
                    event.raw,
                    json.dumps(event.extra, ensure_ascii=False, default=str),
                    fingerprint(event) if event.level >= Level.ERROR else None,
                )
            )
            if len(batch) >= batch_size:
                count += self._insert_batch(batch)
                batch.clear()
        return count + self._insert_batch(batch)

    def _insert_batch(self, rows: list[tuple[Any, ...]]) -> int:
        self.conn.executemany(
            "INSERT INTO events (ts, source, container, level, message, raw, extra, fp) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            rows,
        )
        return len(rows)

    def get_cursor(self, source: str) -> dict[str, Any] | None:
        row = self.conn.execute("SELECT state FROM cursors WHERE source = ?", (source,)).fetchone()
        return json.loads(row["state"]) if row else None

    def save_cursor(self, source: str, state: dict[str, Any] | None) -> None:
        if state is None:
            return
        self.conn.execute(
            "INSERT INTO cursors (source, state, updated_at) VALUES (?, ?, ?) "
            "ON CONFLICT (source) DO UPDATE SET state = excluded.state, "
            "updated_at = excluded.updated_at",
            (source, json.dumps(state), to_storage(datetime.now(UTC))),
        )

    def reset_source(self, source: str) -> int:
        """Briše zapise i poziciju izvora, za ponovno čitanje od početka (fetch --full)."""
        deleted = self.conn.execute("DELETE FROM events WHERE source = ?", (source,)).rowcount
        self.conn.execute("DELETE FROM cursors WHERE source = ?", (source,))
        return deleted

    def search(self, flt: EventFilter, limit: int = 50) -> list[LogEvent]:
        """Najnovijih `limit` zapisa koji odgovaraju filtru, od starijeg prema novijem."""
        where, params = flt.where()
        rows = self.conn.execute(
            f"SELECT * FROM events{where} ORDER BY ts DESC, id DESC LIMIT ?",
            [*params, limit],
        ).fetchall()
        return [_row_to_event(row) for row in reversed(rows)]

    def iter_events(self, flt: EventFilter | None = None) -> Iterator[LogEvent]:
        """Svi zapisi vremenskim redom, iz svih izvora zajedno. Ovako ih dobivaju detektori."""
        where, params = (flt or EventFilter()).where()
        cursor = self.conn.execute(f"SELECT * FROM events{where} ORDER BY ts, id", params)
        while rows := cursor.fetchmany(2000):
            yield from (_row_to_event(row) for row in rows)

    def known_fingerprints(self) -> set[str]:
        rows = self.conn.execute("SELECT DISTINCT fp FROM events WHERE fp IS NOT NULL")
        return {row["fp"] for row in rows}

    def error_groups(self, flt: EventFilter, limit: int = 20) -> list[ErrorGroupRow]:
        """Greške grupirane po fingerprintu, najčešće prve."""
        where, params = flt.where()
        where += (" AND " if where else " WHERE ") + "fp IS NOT NULL"
        rows = self.conn.execute(
            f"""
            SELECT fp, count(*) AS n, min(ts) AS first, max(ts) AS last, max(level) AS level,
                   group_concat(DISTINCT source) AS sources, max(id) AS example_id
            FROM events{where} GROUP BY fp ORDER BY n DESC, fp LIMIT ?
            """,
            [*params, limit],
        ).fetchall()
        groups = []
        for row in rows:
            example = self.conn.execute(
                "SELECT * FROM events WHERE id = ?", (row["example_id"],)
            ).fetchone()
            groups.append(
                ErrorGroupRow(
                    fp=row["fp"],
                    count=row["n"],
                    first=from_storage(row["first"]),
                    last=from_storage(row["last"]),
                    level=Level(row["level"]),
                    sources=sorted(row["sources"].split(",")),
                    example=_row_to_event(example),
                )
            )
        return groups

    def events_by_fingerprint(self, prefix: str, limit: int = 5) -> list[LogEvent]:
        """Najnoviji zapisi s fingerprintom koji počinje zadanim znakovima."""
        hex_prefix = "".join(ch for ch in prefix.lower() if ch in "0123456789abcdef")
        rows = self.conn.execute(
            "SELECT * FROM events WHERE fp LIKE ? ORDER BY ts DESC, id DESC LIMIT ?",
            (hex_prefix + "%", limit),
        ).fetchall()
        return [_row_to_event(row) for row in reversed(rows)]

    def time_range(self) -> tuple[datetime, datetime] | None:
        row = self.conn.execute("SELECT min(ts) AS first, max(ts) AS last FROM events").fetchone()
        if row["first"] is None:
            return None
        return from_storage(row["first"]), from_storage(row["last"])

    def bucket_counts(
        self, flt: EventFilter, bucket_chars: int, key_sql: str = "level"
    ) -> list[tuple[str, Any, int]]:
        """Broj zapisa po vremenskom razredu i ključu. bucket_chars: 16 = minuta, 13 = sat."""
        if key_sql not in ("level", "source", "json_extract(extra, '$.status')"):
            raise ValueError(key_sql)
        where, params = flt.where()
        rows = self.conn.execute(
            f"SELECT substr(ts, 1, {int(bucket_chars)}) AS bucket, {key_sql} AS key, "
            f"count(*) AS n FROM events{where} GROUP BY bucket, key ORDER BY bucket",
            params,
        )
        return [(row["bucket"], row["key"], row["n"]) for row in rows]

    def top_clients(self, flt: EventFilter, limit: int = 10) -> list[tuple[str, int, int]]:
        """Adrese s najviše odgovora 4xx i 5xx: (adresa, broj zahtjeva, broj neuspjelih)."""
        where, params = flt.where()
        where += (
            " AND " if where else " WHERE "
        ) + "json_extract(extra, '$.client_ip') IS NOT NULL"
        rows = self.conn.execute(
            f"""
            SELECT json_extract(extra, '$.client_ip') AS ip, count(*) AS n,
                   sum(json_extract(extra, '$.status') >= 400) AS failed
            FROM events{where} GROUP BY ip HAVING failed > 0 ORDER BY failed DESC, ip LIMIT ?
            """,
            [*params, limit],
        )
        return [(row["ip"], row["n"], row["failed"]) for row in rows]

    # --- alerti -------------------------------------------------------------------------

    def insert_alerts(self, alerts: Iterable[Alert]) -> int:
        """Sprema alerte. Isti alert (detektor, ključ, vrijeme) sprema se samo jednom."""
        cursor = self.conn.executemany(
            "INSERT OR IGNORE INTO alerts (ts, detector, severity, key, title, details) "
            "VALUES (?, ?, ?, ?, ?, ?)",
            [
                (
                    to_storage(a.ts),
                    a.detector,
                    int(a.severity),
                    a.key,
                    a.title,
                    json.dumps(a.details, ensure_ascii=False, default=str),
                )
                for a in alerts
            ],
        )
        return cursor.rowcount

    def replace_alerts(self, alerts: Iterable[Alert]) -> None:
        """`analyze` računa alerte iz cijele povijesti, pa stari više ne vrijede."""
        self.conn.execute("DELETE FROM alerts")
        self.insert_alerts(alerts)

    def alerts(
        self,
        since: datetime | None = None,
        until: datetime | None = None,
        detectors: list[str] | None = None,
    ) -> list[Alert]:
        clauses, params = [], []
        if since is not None:
            clauses.append("ts >= ?")
            params.append(to_storage(since))
        if until is not None:
            clauses.append("ts < ?")
            params.append(to_storage(until))
        if detectors:
            clauses.append(f"detector IN ({', '.join('?' * len(detectors))})")
            params.extend(detectors)
        where = (" WHERE " + " AND ".join(clauses)) if clauses else ""
        rows = self.conn.execute(f"SELECT * FROM alerts{where} ORDER BY ts, id", params)
        return [
            Alert(
                ts=from_storage(row["ts"]),
                detector=row["detector"],
                severity=Level(row["severity"]),
                key=row["key"],
                title=row["title"],
                details=json.loads(row["details"]),
            )
            for row in rows
        ]

    def count(self, flt: EventFilter) -> int:
        where, params = flt.where()
        return self.conn.execute(f"SELECT count(*) FROM events{where}", params).fetchone()[0]

    def group_counts(
        self, by: str, flt: EventFilter, limit: int | None = None
    ) -> list[tuple[Any, int]]:
        key = GROUP_BY[by]
        where, params = flt.where()
        if by in ("status", "error"):
            where += (" AND " if where else " WHERE ") + f"{key} IS NOT NULL"
        order = "key" if by == "hour" else "n DESC, key"
        sql = f"SELECT {key} AS key, count(*) AS n FROM events{where} GROUP BY key ORDER BY {order}"
        if limit:
            sql += f" LIMIT {int(limit)}"
        return [(row["key"], row["n"]) for row in self.conn.execute(sql, params)]

    def source_summaries(self) -> list[SourceSummary]:
        rows = self.conn.execute(
            """
            SELECT s.source, coalesce(e.n, 0) AS n, e.first, e.last, c.updated_at
            FROM (SELECT source FROM events UNION SELECT source FROM cursors) AS s
            LEFT JOIN (
                SELECT source, count(*) AS n, min(ts) AS first, max(ts) AS last
                FROM events GROUP BY source
            ) AS e ON e.source = s.source
            LEFT JOIN cursors AS c ON c.source = s.source
            ORDER BY s.source
            """
        ).fetchall()
        return [
            SourceSummary(
                source=row["source"],
                events=row["n"],
                first=from_storage(row["first"]) if row["first"] else None,
                last=from_storage(row["last"]) if row["last"] else None,
                fetched_at=from_storage(row["updated_at"]) if row["updated_at"] else None,
            )
            for row in rows
        ]


def _row_to_event(row: sqlite3.Row) -> LogEvent:
    return LogEvent(
        ts=from_storage(row["ts"]),
        source=row["source"],
        level=Level(row["level"]),
        message=row["message"],
        raw=row["raw"],
        container=row["container"],
        extra=json.loads(row["extra"]),
    )
