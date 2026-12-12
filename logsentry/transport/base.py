"""Zajedničko sučelje za pristup serveru.

Izvori logova ne znaju rade li preko SSH-a ili lokalno. Zato se isti kod izvora
testira lokalno (LocalTransport), a u radu koristi preko SSH-a (SSHTransport).
"""

import codecs
from abc import ABC, abstractmethod
from collections.abc import Callable, Iterator, Sequence
from dataclasses import dataclass
from typing import BinaryIO, Self
from urllib.parse import urlsplit


class TransportError(Exception):
    pass


@dataclass(frozen=True, slots=True)
class FileStat:
    inode: int
    size: int
    mtime: float


@dataclass(frozen=True, slots=True)
class CommandResult:
    exit_code: int
    output: str

    @property
    def ok(self) -> bool:
        return self.exit_code == 0


@dataclass(frozen=True, slots=True)
class HttpResponse:
    status: int
    body: str


def http_request(url: str) -> tuple[str, int, bytes]:
    """Adresa i sirovi HTTP/1.0 zahtjev. HTTP/1.0 jer server tada sam zatvara vezu."""
    parts = urlsplit(url)
    host, port = parts.hostname or "127.0.0.1", parts.port or 80
    path = (parts.path or "/") + (f"?{parts.query}" if parts.query else "")
    request = f"GET {path} HTTP/1.0\r\nHost: {host}:{port}\r\nConnection: close\r\n\r\n"
    return host, port, request.encode("ascii")


def parse_http_response(raw: bytes) -> HttpResponse:
    head, _, body = raw.partition(b"\r\n\r\n")
    status_line = head.split(b"\r\n", 1)[0].split()
    if len(status_line) < 2 or not status_line[1].isdigit():
        raise TransportError("odgovor nije HTTP")
    return HttpResponse(int(status_line[1]), body.decode("utf-8", errors="replace"))


class RemoteProcess(ABC):
    """Pokrenuta naredba. Izlaz spaja stdout i stderr, jer i jedno i drugo su retci loga."""

    @abstractmethod
    def lines(self) -> Iterator[str]: ...

    @abstractmethod
    def wait(self) -> int: ...

    @abstractmethod
    def close(self) -> None: ...

    def __enter__(self) -> Self:
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()


class Transport(ABC):
    description: str = ""

    @abstractmethod
    def stat(self, path: str) -> FileStat | None:
        """Podaci o datoteci ili None ako ne postoji."""

    @abstractmethod
    def listdir(self, path: str) -> list[str]: ...

    @abstractmethod
    def open(self, path: str) -> BinaryIO: ...

    @abstractmethod
    def start(self, command: Sequence[str], follow: bool = False) -> RemoteProcess:
        """Pokreće naredbu. `follow` označava naredbu bez kraja (docker logs -f), koju
        treba ugasiti čim se veza prema njoj zatvori."""

    @abstractmethod
    def http_get(self, url: str, timeout: float = 5.0) -> "HttpResponse":
        """GET zahtjev prema adresi vidljivoj sa servera (preko SSH-a: kroz tunel)."""

    def run(self, command: Sequence[str]) -> CommandResult:
        with self.start(command) as process:
            output = "\n".join(process.lines())
            return CommandResult(process.wait(), output)

    def close(self) -> None:  # noqa: B027 - lokalni pristup nema što zatvoriti
        pass

    def __enter__(self) -> Self:
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()


def iter_lines(read_chunk: Callable[[], bytes]) -> Iterator[str]:
    """Dijeli tok bajtova na retke. Neispravan UTF-8 zamjenjuje znakom �, ne ruši čitanje."""
    decoder = codecs.getincrementaldecoder("utf-8")(errors="replace")
    pending = ""
    while chunk := read_chunk():
        pending += decoder.decode(chunk)
        *complete, pending = pending.split("\n")
        for line in complete:
            yield line.removesuffix("\r")
    pending += decoder.decode(b"", final=True)
    if pending:
        yield pending.removesuffix("\r")
