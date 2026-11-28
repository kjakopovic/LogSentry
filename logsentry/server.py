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
    return checks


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


def server_status(profile: Profile, transport: Transport) -> ServerStatus:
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
                ContainerInfo(data["Names"], data["State"], data["Status"], data["Image"])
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
    return ServerStatus(containers, files, disk, docker_error)


def human_size(size: float) -> str:
    for unit in ("B", "KB", "MB", "GB"):
        if size < 1024 or unit == "GB":
            return f"{size:.0f} {unit}" if unit == "B" else f"{size:.1f} {unit}"
        size /= 1024
    return f"{size:.1f} GB"
