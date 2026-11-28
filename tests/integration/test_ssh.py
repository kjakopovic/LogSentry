"""Testovi preko pravog SSH-a, na lokalnom dev-ssh kontejneru (server/docker-compose.dev.yml).

Ne pokreću se sami. Uključuju se varijablama okoline:

    LOGSENTRY_IT_KEY      privatni ključ, npr. ~/.ssh/logsentry_dev
    LOGSENTRY_IT_LOG_DIR  mapa s logovima na računalu, npr. server/logs
    LOGSENTRY_IT_PORT     SSH port (zadano 2222)

Test piše datoteke u LOG_DIR na računalu, a alat ih čita na "serveru" kroz SFTP,
pod /var/log/demoapp, gdje je ta mapa montirana samo za čitanje.
"""

import gzip
import os
import subprocess
import uuid
from pathlib import Path

import pytest

from logsentry.config import Profile, SourceConfig
from logsentry.parsers import create_parser
from logsentry.sources import DockerSource, FileSource
from logsentry.transport import TransportError
from logsentry.transport.ssh import SSHTransport

KEY = os.environ.get("LOGSENTRY_IT_KEY")
LOG_DIR = os.environ.get("LOGSENTRY_IT_LOG_DIR")
REMOTE_LOG_DIR = "/var/log/demoapp"

pytestmark = [
    pytest.mark.integration,
    pytest.mark.skipif(
        not (KEY and LOG_DIR), reason="postavi LOGSENTRY_IT_KEY i LOGSENTRY_IT_LOG_DIR"
    ),
]


def make_profile(tmp_path: Path, **overrides) -> Profile:
    values = {
        "name": "it",
        "transport": "ssh",
        "database": tmp_path / "it.db",
        "sources": (),
        "host": "127.0.0.1",
        "port": int(os.environ.get("LOGSENTRY_IT_PORT", "2222")),
        "user": "logsentry",
        "key_file": Path(KEY or "").expanduser(),
        "known_hosts": tmp_path / "known_hosts",
        "host_key_policy": "accept-new",
    }
    return Profile(**{**values, **overrides})


@pytest.fixture
def ssh(tmp_path: Path):
    with SSHTransport(make_profile(tmp_path)) as transport:
        yield transport


@pytest.fixture
def log_file():
    name = f"it-{uuid.uuid4().hex[:8]}.log"
    local = Path(LOG_DIR or "") / name
    yield local, f"{REMOTE_LOG_DIR}/{name}"
    for path in local.parent.glob(name + "*"):
        path.unlink()


def json_line(n: int) -> str:
    return f'{{"ts": "2026-11-19T10:00:{n:02d}.000+00:00", "level": "INFO", "message": "m{n}"}}\n'


def test_commands_and_least_privilege(ssh: SSHTransport) -> None:
    assert ssh.run(["id", "-un"]).output.strip() == "logsentry"
    assert ssh.run(["sudo", "-n", "docker", "ps", "--format", "{{.Names}}"]).ok
    assert not ssh.run(["sudo", "-n", "docker", "stop", "demo-api"]).ok


def test_wrong_key_is_rejected(tmp_path: Path) -> None:
    other_key = tmp_path / "other"
    subprocess.run(
        ["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(other_key)], check=True
    )
    with pytest.raises(TransportError, match="odbio prijavu"):
        SSHTransport(make_profile(tmp_path, key_file=other_key))


def test_file_rotation_over_sftp(ssh: SSHTransport, log_file) -> None:
    local, remote = log_file
    local.write_text(json_line(1) + json_line(2))

    def read(cursor):
        config = SourceConfig("it", "file", "json", path=remote)
        source = FileSource(config, ssh, create_parser("json", "it"))
        messages = [event.message for event in source.read(cursor)]
        return messages, source.cursor, source.warnings

    messages, cursor, _ = read(None)
    assert messages == ["m1", "m2"]
    assert cursor and cursor["inode"] != 0  # inode dolazi naredbom stat, SFTP ga ne zna

    # Novi redak, zatim rotacija u .gz kao u demo aplikaciji, pa novi redak u novoj datoteci.
    with local.open("a") as file:
        file.write(json_line(3))
    with local.open("rb") as src, gzip.open(f"{local}.1.gz", "wb") as dst:
        dst.write(src.read())
    local.unlink()
    local.write_text(json_line(4))

    messages, cursor, warnings = read(cursor)
    assert messages == ["m3", "m4"]
    assert warnings == []
    assert read(cursor)[0] == []


def test_docker_logs_without_duplicates(ssh: SSHTransport) -> None:
    config = SourceConfig("api-stdout", "docker", "python_text", "api", docker_name="demo-api")

    def read(cursor):
        parser = create_parser("python_text", "api-stdout", "api")
        source = DockerSource(config, ssh, parser, ("sudo", "-n", "docker"))
        return list(source.read(cursor)), source.cursor

    events, cursor = read(None)
    assert events, "demo-api nema nijedan redak u docker logs"
    again, _ = read(cursor)
    seen = {(e.ts, e.message) for e in events}
    assert not seen & {(e.ts, e.message) for e in again}
