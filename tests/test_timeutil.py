from datetime import UTC, datetime, timedelta

import pytest

from logsentry.timeutil import from_storage, parse_time_spec, to_storage

NOW = datetime(2026, 11, 19, 12, 0, tzinfo=UTC)


@pytest.mark.parametrize(
    ("spec", "expected"),
    [
        ("30m", NOW - timedelta(minutes=30)),
        ("2h", NOW - timedelta(hours=2)),
        ("7d", NOW - timedelta(days=7)),
        ("1w", NOW - timedelta(weeks=1)),
        ("2026-11-19", datetime(2026, 11, 19, tzinfo=UTC)),
        ("2026-11-19T10:30", datetime(2026, 11, 19, 10, 30, tzinfo=UTC)),
        ("2026-11-19T11:30+01:00", datetime(2026, 11, 19, 10, 30, tzinfo=UTC)),
    ],
)
def test_parse_time_spec(spec: str, expected: datetime) -> None:
    assert parse_time_spec(spec, now=NOW) == expected


def test_parse_time_spec_rejects_garbage() -> None:
    with pytest.raises(ValueError, match="neispravno vrijeme"):
        parse_time_spec("5x", now=NOW)


def test_storage_format_sorts_like_time() -> None:
    early = datetime(2026, 11, 19, 9, 59, 59, 999999, tzinfo=UTC)
    late = datetime(2026, 11, 19, 10, 0, tzinfo=UTC)

    assert to_storage(early) < to_storage(late)
    assert from_storage(to_storage(early)) == early
