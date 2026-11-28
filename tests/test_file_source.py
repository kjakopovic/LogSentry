import gzip
import os
from pathlib import Path

from logsentry.config import SourceConfig
from logsentry.parsers import create_parser
from logsentry.sources import FileSource
from logsentry.transport import LocalTransport


def make_source(path: Path) -> FileSource:
    config = SourceConfig("app", "file", "json", path=str(path))
    return FileSource(config, LocalTransport(), create_parser("json", "app"))


def line(n: int) -> str:
    ts = f"2026-11-19T10:00:{n % 60:02d}.{n:03d}+00:00"
    return f'{{"ts": "{ts}", "level": "INFO", "message": "m{n}"}}\n'


def append(path: Path, *numbers: int) -> None:
    with path.open("a", encoding="utf-8") as file:
        file.writelines(line(n) for n in numbers)


def read(path: Path, cursor: dict | None) -> tuple[list[str], dict | None, list[str]]:
    source = make_source(path)
    messages = [event.message for event in source.read(cursor)]
    return messages, source.cursor, source.warnings


def rotate(path: Path, compress: bool = True, keep: int = 5) -> None:
    """Kao RotatingFileHandler u demo aplikaciji: .1.gz -> .2.gz ..., zatim app.log -> .1.gz."""
    suffix = ".gz" if compress else ""
    for n in range(keep - 1, 0, -1):
        older = path.with_name(f"{path.name}.{n}{suffix}")
        if older.exists():
            older.rename(path.with_name(f"{path.name}.{n + 1}{suffix}"))
    target = path.with_name(f"{path.name}.1{suffix}")
    if compress:
        with path.open("rb") as src, gzip.open(target, "wb") as dst:
            dst.write(src.read())
        path.unlink()
    else:
        path.rename(target)
    path.touch()


def test_reads_only_new_lines(tmp_path: Path) -> None:
    log = tmp_path / "app.log"
    append(log, 1, 2)
    messages, cursor, _ = read(log, None)
    assert messages == ["m1", "m2"]
    assert cursor and cursor["offset"] == log.stat().st_size

    append(log, 3)
    messages, cursor, _ = read(log, cursor)
    assert messages == ["m3"]

    messages, _, _ = read(log, cursor)
    assert messages == []


def test_unfinished_last_line_waits_for_newline(tmp_path: Path) -> None:
    log = tmp_path / "app.log"
    append(log, 1)
    partial = line(2)
    with log.open("a", encoding="utf-8") as file:
        file.write(partial[:20])

    messages, cursor, _ = read(log, None)
    assert messages == ["m1"]

    with log.open("a", encoding="utf-8") as file:
        file.write(partial[20:])
    messages, _, _ = read(log, cursor)
    assert messages == ["m2"]


def test_rotation_to_gz_reads_rest_of_old_file(tmp_path: Path) -> None:
    log = tmp_path / "app.log"
    append(log, 1, 2)
    _, cursor, _ = read(log, None)

    append(log, 3)  # zapisano prije rotacije, još nije pročitano
    rotate(log)
    append(log, 4)

    messages, cursor, warnings = read(log, cursor)
    assert messages == ["m3", "m4"]
    assert warnings == []

    messages, _, _ = read(log, cursor)
    assert messages == []


def test_several_rotations_between_reads(tmp_path: Path) -> None:
    log = tmp_path / "app.log"
    append(log, 1)
    _, cursor, _ = read(log, None)

    append(log, 2)
    rotate(log)
    append(log, 3)
    rotate(log)
    append(log, 4)

    messages, _, warnings = read(log, cursor)
    assert messages == ["m2", "m3", "m4"]
    assert warnings == []


def test_rotation_by_rename_without_compression(tmp_path: Path) -> None:
    log = tmp_path / "access.log"
    append(log, 1)
    _, cursor, _ = read(log, None)
    append(log, 2)
    rotate(log, compress=False)
    append(log, 3)

    messages, _, _ = read(log, cursor)
    assert messages == ["m2", "m3"]


def test_first_read_includes_archives_oldest_first(tmp_path: Path) -> None:
    log = tmp_path / "app.log"
    append(log, 1)
    rotate(log)
    append(log, 2)
    rotate(log)
    append(log, 3)

    messages, _, _ = read(log, None)
    assert messages == ["m1", "m2", "m3"]


def test_truncated_file_is_read_from_start(tmp_path: Path) -> None:
    log = tmp_path / "app.log"
    append(log, 1, 2, 3)
    _, cursor, _ = read(log, None)

    with log.open("r+b") as file:  # kao logrotate copytruncate: isti inode, prazna datoteka
        file.truncate(0)
    append(log, 4)

    messages, _, warnings = read(log, cursor)
    assert messages == ["m4"]
    assert warnings


def test_missing_archive_is_reported(tmp_path: Path) -> None:
    log = tmp_path / "app.log"
    append(log, 1)
    _, cursor, _ = read(log, None)
    append(log, 2)
    rotate(log)
    (tmp_path / "app.log.1.gz").unlink()
    append(log, 3)

    messages, _, warnings = read(log, cursor)
    assert messages == ["m3"]
    assert "nije pronađena" in warnings[0]


def test_missing_file_keeps_cursor(tmp_path: Path) -> None:
    log = tmp_path / "app.log"
    append(log, 1)
    _, cursor, _ = read(log, None)
    os.remove(log)

    messages, new_cursor, warnings = read(log, cursor)
    assert messages == []
    assert new_cursor == cursor
    assert warnings

    messages, new_cursor, warnings = read(log, None)
    assert messages == [] and new_cursor is None and warnings
