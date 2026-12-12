from logsentry.config import Profile
from logsentry.transport.base import (
    CommandResult,
    FileStat,
    HttpResponse,
    RemoteProcess,
    Transport,
    TransportError,
)
from logsentry.transport.local import LocalTransport


def open_transport(profile: Profile) -> Transport:
    if profile.transport == "local":
        return LocalTransport()
    # paramiko se učitava tek kad zatreba, pa lokalni rad i testovi ostaju brzi.
    from logsentry.transport.ssh import SSHTransport

    return SSHTransport(profile)


__all__ = [
    "CommandResult",
    "FileStat",
    "HttpResponse",
    "LocalTransport",
    "RemoteProcess",
    "Transport",
    "TransportError",
    "open_transport",
]
