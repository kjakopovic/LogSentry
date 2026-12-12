"""Povijest izlaza kontejnera kroz `docker logs --timestamps`.

Docker svakom retku dodaje vrijeme s nanosekundama. Pozicija je vrijeme zadnjeg
pročitanog retka: sljedeće čitanje traži samo novije retke (--since), a retke s
istim ili starijim vremenom preskače, pa ništa nije pročitano dvaput.
"""

import re
import threading
from collections.abc import Iterator
from datetime import UTC, datetime

from logsentry.config import SourceConfig
from logsentry.model import LogEvent
from logsentry.parsers import Parser
from logsentry.sources.base import Cursor, Source, SourceError
from logsentry.transport import Transport

DOCKER_TS = re.compile(r"^(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})(?:\.(\d{1,9}))?Z$")


def normalize_docker_ts(text: str) -> str | None:
    """Docker skraćuje nule na kraju (…:05.1Z). Dopunjene na 9 znamenki usporedive su kao tekst."""
    match = DOCKER_TS.match(text)
    if not match:
        return None
    return f"{match[1]}.{(match[2] or '').ljust(9, '0')}Z"


def docker_ts_to_datetime(normalized: str) -> datetime:
    base, fraction = normalized[:-1].split(".")
    return datetime.fromisoformat(base).replace(microsecond=int(fraction[:6]), tzinfo=UTC)


class DockerSource(Source):
    def __init__(
        self,
        config: SourceConfig,
        transport: Transport,
        parser: Parser,
        docker_command: tuple[str, ...],
    ) -> None:
        super().__init__(config, transport, parser)
        self.docker_command = docker_command

    def read(self, cursor: Cursor | None) -> Iterator[LogEvent]:
        since = cursor.get("last_ts") if cursor else None
        command = [*self.docker_command, "logs", "--timestamps"]
        if since:
            command += ["--since", since]
        command.append(self.config.docker_name or "")

        newest = since
        other_output: list[str] = []
        with self.transport.start(command) as process:
            for line in process.lines():
                stamp, _, text = line.partition(" ")
                normalized = normalize_docker_ts(stamp)
                if normalized is None:
                    # Redak bez vremena nije iz kontejnera, nego poruka dockera ili sudo-a.
                    other_output.append(line)
                    continue
                if since and normalized <= since:
                    continue
                newest = normalized
                yield from self.parser.feed(text, received=docker_ts_to_datetime(normalized))
            exit_code = process.wait()

        if exit_code != 0:
            details = " ".join(other_output).strip() or f"izlazni kod {exit_code}"
            raise SourceError(f"docker logs {self.config.docker_name}: {details}")
        yield from self.parser.flush()
        self.cursor = {"last_ts": newest} if newest else None

    def follow(
        self, cursor: Cursor | None, stop: threading.Event, interval: float = 1.0
    ) -> Iterator[list[LogEvent]]:
        """`docker logs -f`: retci stižu čim ih kontejner ispiše.

        Naredba završi kad se kontejner ugasi. Tada se nakon `interval` sekundi pokreće
        ponovno, od zadnje pozicije, pa praćenje preživi restart kontejnera.
        """
        since = cursor.get("last_ts") if cursor else None
        self.cursor = cursor
        idle = min(interval, 0.5)
        while not stop.is_set():
            command = [*self.docker_command, "logs", "--follow", "--timestamps"]
            if since:
                command += ["--since", since]
            command.append(self.config.docker_name or "")

            other_output: list[str] = []
            last = since
            got_lines = False
            for line in self.stream(command, stop, idle):
                if line is None:
                    # Tišina: traceback koji je čekao nastavak sigurno je gotov.
                    events = self.parser.flush()
                    since = last
                else:
                    stamp, _, text = line.partition(" ")
                    normalized = normalize_docker_ts(stamp)
                    if normalized is None:
                        other_output.append(line)
                        continue
                    got_lines = True
                    if since and normalized <= since:
                        continue
                    events = self.parser.feed(text, received=docker_ts_to_datetime(normalized))
                    if not self.parser.pending:
                        since = normalized
                    elif events:
                        # Novi zapis je započeo i čeka nastavak, a sve prije njega je vraćeno.
                        since = last
                    last = normalized
                # Pozicija nikad ne prelazi zapis koji parser još drži, pa se on nakon
                # prekida ne može izgubiti.
                self.cursor = {"last_ts": since} if since else None
                if events:
                    yield events

            events = self.parser.flush()
            since = last
            self.cursor = {"last_ts": since} if since else None
            if events:
                yield events
            if stop.is_set():
                return
            if not got_lines and other_output:
                # Nijedan redak loga, a docker se javio: npr. kontejner ne postoji.
                raise SourceError(
                    f"docker logs {self.config.docker_name}: {' '.join(other_output).strip()}"
                )
            stop.wait(interval)
