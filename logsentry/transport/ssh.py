import errno
import shlex
from collections.abc import Iterator, Sequence
from pathlib import Path
from typing import BinaryIO

import paramiko

from logsentry.config import Profile, default_config_path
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

KEEPALIVE_SECONDS = 15


class SSHProcess(RemoteProcess):
    def __init__(
        self, transport: paramiko.Transport, command: Sequence[str], follow: bool = False
    ) -> None:
        try:
            self._channel = transport.open_session(timeout=10)
            # stderr naredbe (npr. greške kontejnera) također su retci loga.
            self._channel.set_combine_stderr(True)
            if follow:
                # S terminalom server gasi naredbu (SIGHUP) čim se kanal zatvori. Bez njega
                # bi `docker logs -f` na serveru ostao raditi do svog sljedećeg ispisa.
                self._channel.get_pty(term="dumb", width=10000)
            self._channel.exec_command(shlex.join(command))
        except (paramiko.SSHException, OSError) as exc:
            raise TransportError(f"ne mogu pokrenuti naredbu na serveru: {exc}") from exc

    def lines(self) -> Iterator[str]:
        yield from iter_lines(self._recv)

    def _recv(self) -> bytes:
        try:
            return self._channel.recv(65536)
        except (OSError, paramiko.SSHException):
            return b""  # kanal je zatvoren (kraj praćenja ili prekid veze)

    def wait(self) -> int:
        return self._channel.recv_exit_status()

    def close(self) -> None:
        self._channel.close()


class SSHTransport(Transport):
    """Jedna SSH veza: naredbe idu kroz exec kanale, datoteke kroz SFTP."""

    def __init__(self, profile: Profile) -> None:
        self.description = f"{profile.user}@{profile.host}:{profile.port}"
        self._client = paramiko.SSHClient()
        self._client.load_system_host_keys()

        known_hosts = profile.known_hosts or default_config_path().parent / "known_hosts"
        self._known_hosts = known_hosts
        if profile.host_key_policy == "accept-new":
            # Kao ssh -o StrictHostKeyChecking=accept-new: prvi ključ se zapamti,
            # a promijenjeni ključ i dalje se odbija.
            known_hosts.parent.mkdir(parents=True, exist_ok=True)
            known_hosts.touch(mode=0o600, exist_ok=True)
            self._client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
        else:
            self._client.set_missing_host_key_policy(paramiko.RejectPolicy())
        if known_hosts.exists():
            self._client.load_host_keys(str(known_hosts))

        self._connect(profile)
        transport = self._client.get_transport()
        assert transport is not None
        transport.set_keepalive(KEEPALIVE_SECONDS)
        self._transport = transport
        self._sftp: paramiko.SFTPClient | None = None

    def _connect(self, profile: Profile) -> None:
        key_file = str(profile.key_file) if profile.key_file else None
        if key_file and not Path(key_file).exists():
            raise TransportError(f"ključ {key_file} ne postoji")
        try:
            self._client.connect(
                hostname=profile.host,
                port=profile.port,
                username=profile.user,
                key_filename=key_file,
                look_for_keys=key_file is None,
                allow_agent=key_file is None,
                timeout=profile.connect_timeout,
                banner_timeout=profile.connect_timeout,
                auth_timeout=profile.connect_timeout,
            )
        except paramiko.BadHostKeyException as exc:
            host = profile.host if profile.port == 22 else f"[{profile.host}]:{profile.port}"
            raise TransportError(
                f"ključ servera {host} ne odgovara zapamćenom. Ako si namjerno ponovno "
                f"postavio server ili dev-ssh kontejner, ukloni stari ključ naredbom "
                f"`ssh-keygen -R '{host}' -f {self._known_hosts}` (i iz ~/.ssh/known_hosts)."
            ) from exc
        except paramiko.AuthenticationException as exc:
            raise TransportError(
                f"server je odbio prijavu korisnika {profile.user!r} ključem {key_file}"
            ) from exc
        except paramiko.SSHException as exc:
            if "not found in known_hosts" in str(exc):
                raise TransportError(
                    f"server {profile.host}:{profile.port} nije u known_hosts. Spoji se jednom "
                    f"s `ssh -p {profile.port} {profile.user}@{profile.host}` ili u profilu "
                    f'postavi host_key_policy = "accept-new".'
                ) from exc
            raise TransportError(f"SSH greška: {exc}") from exc
        except OSError as exc:
            raise TransportError(
                f"ne mogu se spojiti na {profile.host}:{profile.port}: {exc}"
            ) from exc

    @property
    def sftp(self) -> paramiko.SFTPClient:
        if self._sftp is None:
            self._sftp = self._client.open_sftp()
        return self._sftp

    def stat(self, path: str) -> FileStat | None:
        try:
            st = self.sftp.stat(path)
        except OSError as exc:
            if exc.errno == errno.ENOENT:
                return None
            raise TransportError(f"{path}: {exc.strerror or exc}") from exc
        return FileStat(
            inode=self._inode(path), size=st.st_size or 0, mtime=float(st.st_mtime or 0)
        )

    def _inode(self, path: str) -> int:
        # SFTP ne prenosi broj inodea, pa ga pitamo naredbom stat. Ako to ne uspije,
        # izvor rotaciju i dalje prepoznaje po potpisu početka datoteke.
        result = self.run(["stat", "-L", "-c", "%i", "--", path])
        try:
            return int(result.output.strip()) if result.ok else 0
        except ValueError:
            return 0

    def listdir(self, path: str) -> list[str]:
        try:
            return self.sftp.listdir(path)
        except OSError as exc:
            raise TransportError(f"{path}: {exc.strerror or exc}") from exc

    def open(self, path: str) -> BinaryIO:
        try:
            file = self.sftp.open(path, "rb")
        except OSError as exc:
            raise TransportError(f"{path}: {exc.strerror or exc}") from exc
        return _PrefetchingFile(file)  # type: ignore[return-value]

    def start(self, command: Sequence[str], follow: bool = False) -> RemoteProcess:
        return SSHProcess(self._transport, command, follow)

    def http_get(self, url: str, timeout: float = 5.0) -> HttpResponse:
        """Tunel: server otvara TCP vezu prema odredištu, a podaci putuju kroz SSH kanal."""
        host, port, request = http_request(url)
        try:
            channel = self._transport.open_channel(
                "direct-tcpip", (host, port), ("127.0.0.1", 0), timeout=timeout
            )
        except (paramiko.SSHException, OSError) as exc:
            raise TransportError(f"tunel do {host}:{port} nije uspio: {exc}") from exc
        try:
            channel.settimeout(timeout)
            channel.sendall(request)
            chunks = []
            while chunk := channel.recv(65536):
                chunks.append(chunk)
        except (OSError, paramiko.SSHException) as exc:
            raise TransportError(f"{host}:{port} ne odgovara: {exc}") from exc
        finally:
            channel.close()
        return parse_http_response(b"".join(chunks))

    def close(self) -> None:
        if self._sftp is not None:
            self._sftp.close()
        self._client.close()


class _PrefetchingFile:
    """SFTP datoteka koja nakon seek-a unaprijed traži ostatak sadržaja.

    Bez toga paramiko čeka odgovor servera za svaki blok od 32 KB, što je
    na udaljenom serveru vrlo sporo.
    """

    def __init__(self, file: paramiko.SFTPFile) -> None:
        self._file = file
        self._prefetched = False

    def seek(self, offset: int, whence: int = 0) -> int:
        self._file.seek(offset, whence)
        return self._file.tell()

    def tell(self) -> int:
        return self._file.tell()

    def read(self, size: int = -1) -> bytes:
        if not self._prefetched:
            self._file.prefetch()
            self._prefetched = True
        return self._file.read(size)

    def readable(self) -> bool:
        return True

    def close(self) -> None:
        self._file.close()

    def __enter__(self) -> "_PrefetchingFile":
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()
