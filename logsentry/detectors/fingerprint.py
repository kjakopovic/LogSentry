"""Fingerprint grešaka: iste greške dobivaju isti kratki potpis.

Pojednostavljeni algoritam Drain. Umjesto stabla predložaka, promjenjivi dijelovi poruke
(brojevi, IP adrese, UUID-i, tekst u navodnicima) zamjenjuju se oznakama, a dobiveni
predložak se hashira:

    User 4512 not found (ip 10.0.0.7)  ->  User <NUM> not found (ip <IP>)  ->  fp 5d0c1f2a
"""

import hashlib
import re
from dataclasses import dataclass
from datetime import datetime

from logsentry.detectors.base import BaseDetector
from logsentry.model import Alert, Level, LogEvent

# Redoslijed je bitan: UUID i IP moraju proći prije općenitog pravila za brojeve.
_MASKS = [
    (re.compile(r"\b[0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}\b"), "<UUID>"),
    (re.compile(r"\b\d{1,3}(?:\.\d{1,3}){3}\b"), "<IP>"),
    (re.compile(r"\b[\w.+-]+@[\w-]+(?:\.[\w-]+)+\b"), "<EMAIL>"),
    (re.compile(r"'[^']*'|\"[^\"]*\""), "<STR>"),
    (re.compile(r"\b0x[0-9a-fA-F]+\b"), "<HEX>"),
    (re.compile(r"\b(?=[0-9a-f]*\d)(?=[0-9a-f]*[a-f])[0-9a-f]{8,}\b"), "<HEX>"),
    (re.compile(r"(?<![\w.])-?\d+(?:\.\d+)?(?![\w.]*[A-Za-z_])"), "<NUM>"),
]  # fmt: skip
_SPACES = re.compile(r"\s+")


def mask(text: str) -> str:
    for pattern, label in _MASKS:
        text = pattern.sub(label, text)
    return _SPACES.sub(" ", text).strip()


def template(event: LogEvent) -> str:
    """Predložak poruke bez promjenjivih dijelova."""
    extra = event.extra
    if "status" in extra and "method" in extra and "path" in extra:
        # HTTP zahtjev: status ostaje dio predloška (500 i 502 nisu ista greška),
        # a parametri upita se odbacuju.
        path = str(extra["path"]).split("?", 1)[0]
        return f"HTTP {extra['status']} {extra['method']} {mask(path)}"

    first_line = event.message.strip().splitlines()[0] if event.message.strip() else ""
    result = mask(first_line)
    error = extra.get("error")
    if isinstance(error, str) and error:
        # Od iznimke se uzima samo vrsta (ZeroDivisionError), jer se tekst iznimke mijenja.
        result += f" | {error.split(':', 1)[0].strip()}"
    return result


def fingerprint(event: LogEvent) -> str:
    return hashlib.sha1(template(event).encode("utf-8")).hexdigest()[:8]


@dataclass(slots=True)
class ErrorGroup:
    fp: str
    template: str
    level: Level
    count: int
    first: datetime
    last: datetime
    sources: set[str]
    example: LogEvent


class FingerprintDetector(BaseDetector):
    """Grupira greške po fingerprintu. Sam ne javlja alerte, nego daje pregled grupa."""

    name = "fingerprint"

    def __init__(self, min_level: Level = Level.ERROR) -> None:
        self.min_level = min_level
        self.groups: dict[str, ErrorGroup] = {}

    def feed(self, event: LogEvent) -> list[Alert]:
        if event.level < self.min_level:
            return []
        fp = fingerprint(event)
        group = self.groups.get(fp)
        if group is None:
            self.groups[fp] = ErrorGroup(
                fp, template(event), event.level, 1, event.ts, event.ts, {event.source}, event
            )
        else:
            group.count += 1
            group.first = min(group.first, event.ts)
            group.last = max(group.last, event.ts)
            group.level = max(group.level, event.level)
            group.sources.add(event.source)
        return []

    def top(self, limit: int = 10) -> list[ErrorGroup]:
        return sorted(self.groups.values(), key=lambda g: (-g.count, g.fp))[:limit]
