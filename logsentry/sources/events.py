"""Događaji kontejnera iz `docker events`: pokretanje, gašenje, promjena zdravlja.

Iz njih se vidi ono čega u logovima nema, prije svega da se kontejner stalno ruši i
ponovno pokreće. Docker pamti samo zadnjih 256 događaja, pa povijest (`fetch`) seže
kratko unatrag, a pouzdan zapis daje praćenje uživo (`watch`).
"""

import json
import threading
from collections.abc import Iterator
from datetime import UTC, datetime

from logsentry.config import SourceConfig
from logsentry.model import Level, LogEvent
from logsentry.sources.base import Cursor, Source, SourceError
from logsentry.transport import Transport

# Healthcheck svakih par sekundi stvara exec događaje, a oni nas ne zanimaju.
ACTIONS = ("start", "die", "stop", "restart", "oom", "health_status")


def parse_docker_event(line: str, source: str) -> tuple[int, LogEvent] | None:
    """Vraća (vrijeme u nanosekundama, zapis) ili None ako redak nije događaj kontejnera."""
    try:
        data = json.loads(line)
        nanos = int(data["timeNano"])
        action = str(data["Action"])
        attributes = data.get("Actor", {}).get("Attributes", {})
    except (ValueError, KeyError, TypeError, AttributeError):
        return None

    name = attributes.get("name") or str(data.get("id", ""))[:12]
    exit_code = attributes.get("exitCode")
    message = f"{name}: {action}"
    level = Level.INFO
    extra: dict[str, object] = {"action": action.split(":", 1)[0], "image": attributes.get("image")}
    if action == "die":
        code = int(exit_code) if str(exit_code).lstrip("-").isdigit() else None
        extra["exit_code"] = code
        message = f"{name}: die (izlazni kod {exit_code})"
        level = Level.ERROR if code else Level.WARNING
    elif action == "oom":
        level = Level.CRITICAL
    elif action.startswith("health_status"):
        health = action.split(":", 1)[-1].strip()
        extra["health"] = health
        level = Level.WARNING if health == "unhealthy" else Level.INFO

    ts = datetime.fromtimestamp(nanos / 1e9, UTC)
    event = LogEvent(
        ts=ts,
        source=source,
        level=level,
        message=message,
        raw=line,
        container=name,
        extra={k: v for k, v in extra.items() if v is not None},
    )
    return nanos, event


class EventsSource(Source):
    def __init__(
        self, config: SourceConfig, transport: Transport, docker_command: tuple[str, ...]
    ) -> None:
        super().__init__(config, transport, None)
        self.docker_command = docker_command

    def _command(self, last: int | None, until: bool) -> list[str]:
        # Vrijeme oblika sekunde.nanosekunde; bez pozicije čita se sve što Docker još pamti.
        since = f"{last // 10**9}.{last % 10**9:09d}" if last else "0"
        command = [*self.docker_command, "events", "--since", since]
        if until:
            command += ["--until", "0s"]  # do sada, bez čekanja novih događaja
        command += ["--filter", "type=container", "--format", "{{json .}}"]
        for action in ACTIONS:
            command += ["--filter", f"event={action}"]
        return command

    def _parse(self, line: str, last: int | None) -> tuple[int, LogEvent] | None:
        parsed = parse_docker_event(line, self.name)
        if parsed is None or (last is not None and parsed[0] <= last):
            return None
        return parsed

    def read(self, cursor: Cursor | None) -> Iterator[LogEvent]:
        last = cursor.get("last_ns") if cursor else None
        other_output: list[str] = []
        with self.transport.start(self._command(last, until=True)) as process:
            for line in process.lines():
                parsed = self._parse(line, last)
                if parsed is None:
                    if line.strip() and not line.lstrip().startswith("{"):
                        other_output.append(line)
                    continue
                last, event = parsed
                yield event
            exit_code = process.wait()
        if exit_code != 0:
            details = " ".join(other_output).strip() or f"izlazni kod {exit_code}"
            raise SourceError(f"docker events: {details}")
        self.cursor = {"last_ns": last} if last else None

    def follow(
        self, cursor: Cursor | None, stop: threading.Event, interval: float = 1.0
    ) -> Iterator[list[LogEvent]]:
        last = cursor.get("last_ns") if cursor else None
        self.cursor = cursor
        while not stop.is_set():
            got_any = False
            other_output: list[str] = []
            for line in self.stream(self._command(last, until=False), stop, idle=1.0):
                if line is None:
                    continue
                parsed = self._parse(line, last)
                if parsed is None:
                    if line.strip() and not line.lstrip().startswith("{"):
                        other_output.append(line)
                    continue
                last, event = parsed
                got_any = True
                self.cursor = {"last_ns": last}
                yield [event]
            if stop.is_set():
                return
            if not got_any and other_output:
                raise SourceError(f"docker events: {' '.join(other_output).strip()}")
            stop.wait(interval)
