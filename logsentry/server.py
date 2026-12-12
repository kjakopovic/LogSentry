"""Provjere veze i stanja servera za naredbe `server test` i `server status`."""

import json
import posixpath
import time
from dataclasses import dataclass
from enum import Enum

from logsentry.config import Profile
from logsentry.transport import Transport, TransportError, open_transport


class Outcome(Enum):
    OK = "ok"
    WARNING = "upozorenje"
    FAILED = "greška"


@dataclass(frozen=True, slots=True)
class Check:
    name: str
    outcome: Outcome
    details: str


def run_checks(profile: Profile) -> list[Check]:
    """Provjerava sve što alat treba: vezu, čitanje datoteka, Docker i najmanja prava."""
    started = time.perf_counter()
    try:
        transport = open_transport(profile)
    except TransportError as exc:
        return [Check("Veza", Outcome.FAILED, str(exc))]

    with transport:
        elapsed_ms = (time.perf_counter() - started) * 1000
        checks = [Check("Veza", Outcome.OK, f"{transport.description} ({elapsed_ms:.0f} ms)")]
        for source in profile.sources:
            if source.type == "file":
                checks.append(_check_file(transport, source.name, source.path or ""))

        docker_names = [s.docker_name for s in profile.sources if s.type == "docker"]
        if docker_names:
            checks.extend(_check_docker(transport, profile, docker_names))
        if any(s.type == "events" for s in profile.sources):
            checks.append(_check_events(transport, profile))
        if profile.health_url:
            checks.append(_check_health(transport, profile.health_url))
    return checks


def _check_events(transport: Transport, profile: Profile) -> Check:
    command = [*profile.docker_command, "events", "--since", "1s", "--until", "0s"]
    result = transport.run(command)
    if result.ok:
        return Check("Docker događaji", Outcome.OK, "docker events je dopušten")
    return Check("Docker događaji", Outcome.FAILED, result.output.strip() or "docker events")


@dataclass(frozen=True, slots=True)
class Health:
    ok: bool
    summary: str


def fetch_health(transport: Transport, url: str) -> Health:
    """Stanje aplikacije s internog /health endpointa, kroz tunel."""
    try:
        response = transport.http_get(url)
    except TransportError as exc:
        return Health(False, f"nedostupan ({exc})")
    try:
        data = json.loads(response.body)
    except json.JSONDecodeError:
        data = {}
    if not isinstance(data, dict):
        data = {}
    parts = [f"HTTP {response.status}"]
    parts += [f"{key}: {data[key]}" for key in ("status", "database") if key in data]
    if "uptime_seconds" in data:
        parts.append(f"radi {human_duration(float(data['uptime_seconds']))}")
    return Health(response.status == 200, ", ".join(parts))


def _check_health(transport: Transport, url: str) -> Check:
    health = fetch_health(transport, url)
    outcome = Outcome.OK if health.ok else Outcome.WARNING
    return Check("Tunel do /health", outcome, f"{url}: {health.summary}")


def human_duration(seconds: float) -> str:
    if seconds < 120:
        return f"{seconds:.0f} s"
    if seconds < 7200:
        return f"{seconds / 60:.0f} min"
    return f"{seconds / 3600:.1f} h"


def _check_file(transport: Transport, name: str, path: str) -> Check:
    label = f"Datoteka {name}"
    try:
        stat = transport.stat(path)
        if stat is None:
            return Check(label, Outcome.FAILED, f"{path} ne postoji")
        with transport.open(path) as file:
            file.read(1)
    except TransportError as exc:
        return Check(label, Outcome.FAILED, f"ne mogu čitati: {exc}")
    return Check(label, Outcome.OK, f"{path} ({human_size(stat.size)})")


def _check_docker(transport: Transport, profile: Profile, names: list[str | None]) -> list[Check]:
    result = transport.run([*profile.docker_command, "ps", "--format", "{{.Names}}"])
    if not result.ok:
        return [Check("Docker", Outcome.FAILED, result.output.strip() or "docker ps nije uspio")]

    running = set(result.output.split())
    checks = [Check("Docker", Outcome.OK, f"{len(running)} pokrenutih kontejnera")]
    for name in names:
        if name in running:
            checks.append(Check(f"Kontejner {name}", Outcome.OK, "radi"))
        else:
            checks.append(Check(f"Kontejner {name}", Outcome.WARNING, "nije pokrenut"))

    command = profile.docker_command
    if command and command[0] == "sudo":
        # sudo -l samo provjerava bi li naredba bila dopuštena, ništa ne pokreće.
        probe = transport.run(["sudo", "-n", "-l", command[-1], "stop", names[0] or "x"])
        if probe.ok:
            checks.append(
                Check(
                    "Najmanja prava",
                    Outcome.WARNING,
                    "korisnik smije gasiti kontejnere, a treba mu samo čitanje",
                )
            )
        else:
            checks.append(Check("Najmanja prava", Outcome.OK, "docker stop je odbijen"))
    return checks


@dataclass(frozen=True, slots=True)
class ContainerInfo:
    name: str
    state: str
    status: str
    image: str
    starts: int | None = None  # broj pokretanja u zadnjih sat vremena


@dataclass(frozen=True, slots=True)
class FileInfo:
    source: str
    path: str
    size: int | None
    modified: float | None
    archives: int


@dataclass(frozen=True, slots=True)
class ServerStatus:
    containers: list[ContainerInfo]
    files: list[FileInfo]
    disk: str | None
    docker_error: str | None
    health: Health | None = None


def server_status(profile: Profile, transport: Transport) -> ServerStatus:
    starts = _recent_starts(transport, profile)
    result = transport.run([*profile.docker_command, "ps", "-a", "--format", "{{json .}}"])
    containers: list[ContainerInfo] = []
    docker_error = None
    if result.ok:
        for line in result.output.splitlines():
            try:
                data = json.loads(line)
            except json.JSONDecodeError:
                continue
            containers.append(
                ContainerInfo(
                    data["Names"],
                    data["State"],
                    data["Status"],
                    data["Image"],
                    starts.get(data["Names"], 0) if starts is not None else None,
                )
            )
    else:
        docker_error = result.output.strip() or "docker ps nije uspio"

    files = []
    for source in profile.sources:
        if source.type != "file" or not source.path:
            continue
        directory, base = posixpath.split(source.path)
        try:
            stat = transport.stat(source.path)
            entries = transport.listdir(directory or ".")
        except TransportError:
            stat, entries = None, []
        archives = sum(1 for entry in entries if entry.startswith(base + "."))
        files.append(
            FileInfo(
                source.name,
                source.path,
                stat.size if stat else None,
                stat.mtime if stat else None,
                archives,
            )
        )

    disk = None
    if files:
        df = transport.run(["df", "-hP", posixpath.dirname(files[0].path) or "/"])
        lines = df.output.splitlines()
        if df.ok and len(lines) >= 2:
            fields = lines[-1].split()
            if len(fields) >= 5:
                disk = f"{fields[2]} od {fields[1]} zauzeto ({fields[4]}), slobodno {fields[3]}"
    health = fetch_health(transport, profile.health_url) if profile.health_url else None
    return ServerStatus(containers, files, disk, docker_error, health)


def _recent_starts(transport: Transport, profile: Profile) -> dict[str, int] | None:
    """Koliko se puta koji kontejner pokrenuo u zadnjih sat vremena (None: nije dopušteno).

    Docker pamti samo zadnjih 256 događaja, pa je kod čestih restarta broj donja granica.
    """
    result = transport.run(
        [
            *profile.docker_command,
            "events",
            "--since",
            "60m",
            "--until",
            "0s",
            "--filter",
            "type=container",
            "--filter",
            "event=start",
            "--format",
            "{{.Actor.Attributes.name}}",
        ]  # fmt: skip
    )
    if not result.ok:
        return None
    counts: dict[str, int] = {}
    for name in result.output.split():
        counts[name] = counts.get(name, 0) + 1
    return counts


def human_size(size: float) -> str:
    for unit in ("B", "KB", "MB", "GB"):
        if size < 1024 or unit == "GB":
            return f"{size:.0f} {unit}" if unit == "B" else f"{size:.1f} {unit}"
        size /= 1024
    return f"{size:.1f} GB"
