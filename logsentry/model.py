from dataclasses import dataclass, field
from datetime import UTC, datetime
from enum import IntEnum
from typing import Any


class Level(IntEnum):
    """Razina zapisa. Redoslijed omogućuje usporedbe poput level >= ERROR."""

    UNPARSED = 0
    DEBUG = 10
    INFO = 20
    WARNING = 30
    ERROR = 40
    CRITICAL = 50

    @classmethod
    def from_name(cls, name: str) -> "Level":
        normalized = name.strip().upper()
        aliases = {"WARN": "WARNING", "FATAL": "CRITICAL", "ERR": "ERROR"}
        normalized = aliases.get(normalized, normalized)
        try:
            return cls[normalized]
        except KeyError:
            names = ", ".join(level.name for level in cls)
            raise ValueError(f"nepoznata razina {name!r} (dopušteno: {names})") from None


@dataclass(slots=True)
class LogEvent:
    """Jedan zapis loga, neovisno o formatu iz kojeg je nastao.

    Višelinijski zapisi (npr. traceback) su jedan događaj: `raw` sadrži sve retke.
    """

    ts: datetime
    source: str
    level: Level
    message: str
    raw: str
    container: str | None = None
    extra: dict[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        if self.ts.tzinfo is None:
            raise ValueError("ts mora imati vremensku zonu")
        self.ts = self.ts.astimezone(UTC)


@dataclass(slots=True)
class Alert:
    """Nalaz detektora. `key` je ono na što se nalaz odnosi (IP adresa, kontejner, fingerprint)."""

    ts: datetime
    detector: str
    severity: Level
    key: str
    title: str
    details: dict[str, Any] = field(default_factory=dict)
