"""Inkrementalno čitanje log datoteke, uključujući rotirane arhive.

Pozicija (cursor) pamti inode datoteke, broj pročitanih bajtova i potpis njezinog
početka (SHA-256 prvih do 1 KB). Potpis je važan iz dva razloga:

* SFTP ne prenosi inode, a inode se nakon brisanja datoteke može ponovno iskoristiti.
* Rotirana arhiva .gz je nova datoteka s drugim inodeom, ali isti početak sadržaja.
  Po potpisu se pronalazi arhiva u kojoj je ostatak nepročitanih redaka.
"""

import gzip
import hashlib
import posixpath
import re
from collections.abc import Iterator
from typing import BinaryIO

from logsentry.model import LogEvent
from logsentry.sources.base import Cursor, Source
from logsentry.transport import FileStat, TransportError

HEAD_BYTES = 1024
CHUNK_BYTES = 1 << 20


class FileSource(Source):
    def read(self, cursor: Cursor | None) -> Iterator[LogEvent]:
        path = self.config.path
        assert path is not None
        current = self.transport.stat(path)
        archives = self._archives(path)

        if current is None:
            if cursor is None:
                self.warnings.append(f"{path} ne postoji")
                return
            # Može se dogoditi točno usred rotacije. Pozicija ostaje ista, sljedeći put nastavljamo.
            self.warnings.append(f"{path} trenutno ne postoji, pozicija je sačuvana")
            self.cursor = cursor
            return

        if cursor is None:
            # Prvo čitanje: cijela dostupna povijest, od najstarije arhive prema novijima.
            for archive in reversed(archives):
                yield from self._read_archive(archive, skip=0)
            yield from self._read_current(path, current, offset=0)
        elif self._is_same_file(path, current, cursor):
            offset = cursor["offset"]
            if current.size < offset:
                self.warnings.append(f"{path} je skraćena, čitam ispočetka")
                offset = 0
            yield from self._read_current(path, current, offset)
        else:
            yield from self._read_rotated(archives, cursor)
            yield from self._read_current(path, current, offset=0)
        yield from self.parser.flush()

    def _is_same_file(self, path: str, current: FileStat, cursor: Cursor) -> bool:
        known_inodes = current.inode and cursor.get("inode")
        if known_inodes and current.inode != cursor["inode"]:
            return False
        head_len = cursor.get("head_len", 0)
        return self._head_hash(path, head_len, compressed=False) == cursor.get("head")

    def _read_rotated(self, archives: list[str], cursor: Cursor) -> Iterator[LogEvent]:
        """Datoteka je rotirana: dočitaj staru iz arhive, zatim sve arhive nastale poslije nje."""
        head_len = cursor.get("head_len", 0)
        for index, archive in enumerate(archives):
            compressed = archive.endswith(".gz")
            if self._head_hash(archive, head_len, compressed) == cursor.get("head"):
                yield from self._read_archive(archive, skip=cursor["offset"])
                for newer in reversed(archives[:index]):
                    yield from self._read_archive(newer, skip=0)
                return
        self.warnings.append(
            f"{self.config.path} je rotirana, a stara datoteka nije pronađena među arhivama. "
            "Dio zapisa između dva čitanja možda nedostaje."
        )

    def _read_current(self, path: str, stat: FileStat, offset: int) -> Iterator[LogEvent]:
        with self.transport.open(path) as file:
            file.seek(offset)
            for line in self._lines(file, final=False):
                yield from self.parser.feed(line)
            consumed = offset + self._consumed
        head_len = min(HEAD_BYTES, max(stat.size, consumed))
        self.cursor = {
            "inode": stat.inode,
            "offset": consumed,
            "head_len": head_len,
            "head": self._head_hash(path, head_len, compressed=False),
        }

    def _read_archive(self, path: str, skip: int) -> Iterator[LogEvent]:
        with self._open_archive(path) as file:
            _discard(file, skip)
            for line in self._lines(file, final=True):
                yield from self.parser.feed(line)

    def _lines(self, file: BinaryIO, final: bool) -> Iterator[str]:
        """Retci od trenutne pozicije do kraja datoteke.

        Nedovršeni zadnji redak (aplikacija ga upravo piše) ne čita se, osim u arhivi.
        `_consumed` je broj bajtova u potpunosti pročitanih redaka.
        """
        self._consumed = 0
        pending = b""
        while chunk := file.read(CHUNK_BYTES):
            pending += chunk
            *complete, pending = pending.split(b"\n")
            for raw in complete:
                self._consumed += len(raw) + 1
                yield _decode(raw)
        if final and pending:
            self._consumed += len(pending)
            yield _decode(pending)

    def _archives(self, path: str) -> list[str]:
        """Rotirane datoteke, od najnovije (app.log.1.gz) prema najstarijoj."""
        directory, name = posixpath.split(path)
        pattern = re.compile(rf"^{re.escape(name)}\.(\d+)(\.gz)?$")
        try:
            entries = self.transport.listdir(directory or ".")
        except TransportError as exc:
            self.warnings.append(f"ne mogu pregledati arhive: {exc}")
            return []
        numbered = sorted(
            (int(match[1]), entry) for entry in entries if (match := pattern.match(entry))
        )
        return [posixpath.join(directory, entry) for _, entry in numbered]

    def _open_archive(self, path: str) -> BinaryIO:
        raw = self.transport.open(path)
        if path.endswith(".gz"):
            return gzip.GzipFile(fileobj=raw, mode="rb")  # type: ignore[return-value]
        return raw

    def _head_hash(self, path: str, length: int, compressed: bool) -> str:
        if length == 0:
            return hashlib.sha256(b"").hexdigest()
        opener = self._open_archive if compressed else self.transport.open
        try:
            with opener(path) as file:
                head = _read_exactly(file, length)
        except (OSError, EOFError, TransportError):
            return ""
        return hashlib.sha256(head).hexdigest() if len(head) == length else ""


def _decode(raw: bytes) -> str:
    return raw.decode("utf-8", errors="replace").removesuffix("\r")


def _read_exactly(file: BinaryIO, length: int) -> bytes:
    data = b""
    while len(data) < length and (chunk := file.read(length - len(data))):
        data += chunk
    return data


def _discard(file: BinaryIO, length: int) -> None:
    while length > 0 and (chunk := file.read(min(length, CHUNK_BYTES))):
        length -= len(chunk)
