import re
from datetime import UTC, datetime, timedelta

_DURATION = re.compile(r"^(\d+)\s*([smhdw])$")
_UNITS = {"s": "seconds", "m": "minutes", "h": "hours", "d": "days", "w": "weeks"}

# Fiksni format s mikrosekundama: abecedni redoslijed jednak je vremenskom,
# pa SQLite može uspoređivati i sortirati vremena kao tekst.
_STORAGE_FORMAT = "%Y-%m-%dT%H:%M:%S.%fZ"


def parse_time_spec(spec: str, now: datetime | None = None) -> datetime:
    """Pretvara "2h", "30m", "7d" (unatrag od sada) ili ISO datum u UTC vrijeme.

    Datum bez vremenske zone tumači se kao UTC, jer su i logovi u UTC-u.
    """
    now = now or datetime.now(UTC)
    text = spec.strip()
    match = _DURATION.match(text)
    if match:
        amount, unit = match.groups()
        return now - timedelta(**{_UNITS[unit]: int(amount)})
    try:
        value = datetime.fromisoformat(text)
    except ValueError:
        raise ValueError(
            f"neispravno vrijeme {spec!r}: koristi npr. 30m, 2h, 7d ili 2026-11-19T10:00"
        ) from None
    if value.tzinfo is None:
        value = value.replace(tzinfo=UTC)
    return value.astimezone(UTC)


def to_storage(ts: datetime) -> str:
    return ts.astimezone(UTC).strftime(_STORAGE_FORMAT)


def from_storage(text: str) -> datetime:
    return datetime.strptime(text, _STORAGE_FORMAT).replace(tzinfo=UTC)
