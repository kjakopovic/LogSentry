import os
import socket
import subprocess
from collections.abc import Iterator, Sequence
from typing import BinaryIO

from logsentry.transport.base import (
    FileStat,
    HttpResponse,
    RemoteProcess,
    Transport,
    TransportError,
    http_request,
    iter_lines,
    parse_http_response,
)


class LocalProcess(RemoteProcess):
    def __init__(self, command: Sequence[str]) -> None:
        try:
            self._process = subprocess.Popen(
                list(command), stdout=subprocess.PIPE, stderr=subprocess.STDOUT
            )
        except OSError as exc:
            raise TransportError(f"ne mogu pokrenuti {command[0]!r}: {exc}") from exc

    def lines(self) -> Iterator[str]:
        assert self._process.stdout is not None
        yield from iter_lines(lambda: self._process.stdout.read1(65536))

    def wait(self) -> int:
        return self._process.wait()

    def close(self) -> None:
        if self._process.poll() is None:
            self._process.kill()
            self._process.wait()
        # Cijev se ne zatvara ručno: kod praćenja uživo iz nje još čita druga dretva,
        # a nakon gašenja procesa ona sama dolazi do kraja.


class LocalTransport(Transport):
    """Čita logove na ovom računalu. Za testove i za pokretanje alata izravno na serveru."""

    description = "lokalno"

    def stat(self, path: str) -> FileStat | None:
        try:
            st = os.stat(path)
        except FileNotFoundError:
            return None
        except OSError as exc:
            raise TransportError(f"{path}: {exc.strerror}") from exc
        return FileStat(inode=st.st_ino, size=st.st_size, mtime=st.st_mtime)

    def listdir(self, path: str) -> list[str]:
        try:
            return os.listdir(path)
        except OSError as exc:
            raise TransportError(f"{path}: {exc.strerror}") from exc

    def open(self, path: str) -> BinaryIO:
        try:
            return open(path, "rb")
        except OSError as exc:
            raise TransportError(f"{path}: {exc.strerror}") from exc

    def start(self, command: Sequence[str], follow: bool = False) -> RemoteProcess:
        return LocalProcess(command)

    def http_get(self, url: str, timeout: float = 5.0) -> HttpResponse:
        host, port, request = http_request(url)
        try:
            with socket.create_connection((host, port), timeout=timeout) as conn:
                conn.sendall(request)
                chunks = []
                while chunk := conn.recv(65536):
                    chunks.append(chunk)
        except OSError as exc:
            raise TransportError(f"{host}:{port}: {exc}") from exc
        return parse_http_response(b"".join(chunks))
