"""Učitavanje konfiguracije iz config.toml.

Datoteka ima jedan ili više profila (npr. "local" za razvoj i "vps" za pravi server).
Svaki profil opisuje kako se spojiti na server i koje izvore logova čitati.
"""

import os
import shlex
import tomllib
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from logsentry.parsers import PARSERS

SOURCE_TYPES = ("file", "docker")
TRANSPORTS = ("ssh", "local")
HOST_KEY_POLICIES = ("strict", "accept-new")


class ConfigError(Exception):
    pass


@dataclass(frozen=True, slots=True)
class SourceConfig:
    name: str
    type: str
    parser: str
    container: str | None = None
    path: str | None = None
    docker_name: str | None = None


@dataclass(frozen=True, slots=True)
class Profile:
    name: str
    transport: str
    database: Path
    sources: tuple[SourceConfig, ...]
    host: str = "127.0.0.1"
    port: int = 22
    user: str = "logsentry"
    key_file: Path | None = None
    known_hosts: Path | None = None
    host_key_policy: str = "strict"
    connect_timeout: float = 10.0
    docker_command: tuple[str, ...] = ("sudo", "-n", "docker")

    def source(self, name: str) -> SourceConfig:
        for source in self.sources:
            if source.name == name:
                return source
        names = ", ".join(s.name for s in self.sources)
        raise ConfigError(f"profil {self.name!r} nema izvor {name!r} (postoje: {names})")


@dataclass(frozen=True, slots=True)
class Config:
    path: Path
    default_profile: str
    profiles: dict[str, Profile]

    def profile(self, name: str | None = None) -> Profile:
        name = name or self.default_profile
        try:
            return self.profiles[name]
        except KeyError:
            names = ", ".join(self.profiles) or "nijedan"
            raise ConfigError(f"nema profila {name!r} u {self.path} (postoje: {names})") from None


def _xdg_dir(variable: str, fallback: str) -> Path:
    return Path(os.environ.get(variable) or Path.home() / fallback)


def default_config_path() -> Path:
    if env := os.environ.get("LOGSENTRY_CONFIG"):
        return Path(env).expanduser()
    return _xdg_dir("XDG_CONFIG_HOME", ".config") / "logsentry" / "config.toml"


def default_data_dir() -> Path:
    return _xdg_dir("XDG_DATA_HOME", ".local/share") / "logsentry"


def load_config(path: Path | None = None) -> Config:
    path = path or default_config_path()
    try:
        data = tomllib.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        raise ConfigError(
            f"konfiguracija {path} ne postoji. Napravi je naredbom `logsentry init`."
        ) from None
    except tomllib.TOMLDecodeError as exc:
        raise ConfigError(f"{path}: neispravan TOML: {exc}") from None

    profiles_data = _require(data, "profiles", dict, "")
    profiles = {
        name: _parse_profile(name, _as_table(raw, f"profiles.{name}"), path.parent)
        for name, raw in profiles_data.items()
    }
    if not profiles:
        raise ConfigError(f"{path}: nema nijednog profila u [profiles]")

    default = data.get("default_profile", next(iter(profiles)))
    if default not in profiles:
        raise ConfigError(f"{path}: default_profile {default!r} ne postoji u [profiles]")
    return Config(path=path, default_profile=default, profiles=profiles)


def _parse_profile(name: str, data: dict[str, Any], base_dir: Path) -> Profile:
    where = f"profiles.{name}"
    transport = data.get("transport", "ssh")
    _check_choice(transport, TRANSPORTS, f"{where}.transport")
    policy = data.get("host_key_policy", "strict")
    _check_choice(policy, HOST_KEY_POLICIES, f"{where}.host_key_policy")

    database = data.get("database")
    database_path = _resolve(database, base_dir) if database else default_data_dir() / f"{name}.db"

    raw_sources = _require(data, "sources", list, where)
    sources = tuple(
        _parse_source(_as_table(raw, f"{where}.sources[{i}]"), f"{where}.sources[{i}]")
        for i, raw in enumerate(raw_sources)
    )
    names = [s.name for s in sources]
    duplicates = sorted({n for n in names if names.count(n) > 1})
    if duplicates:
        raise ConfigError(f"{where}: izvori moraju imati jedinstvena imena: {duplicates}")

    docker_command = data.get("docker_command", "sudo -n docker")
    if transport == "ssh" and "host" not in data:
        raise ConfigError(f"{where}: nedostaje host")

    key_file = data.get("key_file")
    known_hosts = data.get("known_hosts")
    return Profile(
        name=name,
        transport=transport,
        database=database_path,
        sources=sources,
        host=str(data.get("host", "127.0.0.1")),
        port=int(data.get("port", 22)),
        user=str(data.get("user", "logsentry")),
        key_file=_resolve(key_file, base_dir) if key_file else None,
        known_hosts=_resolve(known_hosts, base_dir) if known_hosts else None,
        host_key_policy=policy,
        connect_timeout=float(data.get("connect_timeout", 10)),
        docker_command=tuple(shlex.split(docker_command)),
    )


def _parse_source(data: dict[str, Any], where: str) -> SourceConfig:
    name = _require(data, "name", str, where)
    source_type = _require(data, "type", str, where)
    _check_choice(source_type, SOURCE_TYPES, f"{where}.type")
    parser = _require(data, "parser", str, where)
    _check_choice(parser, tuple(PARSERS), f"{where}.parser")

    if source_type == "file":
        path = _require(data, "path", str, where)
        return SourceConfig(name, source_type, parser, data.get("container"), path=path)

    container = data.get("container")
    docker_name = data.get("docker_name") or container
    if not docker_name:
        raise ConfigError(f"{where}: docker izvor treba container ili docker_name")
    return SourceConfig(name, source_type, parser, container, docker_name=docker_name)


def _require(data: dict[str, Any], key: str, kind: type, where: str) -> Any:
    label = f"{where}.{key}" if where else key
    if key not in data:
        raise ConfigError(f"nedostaje {label}")
    value = data[key]
    if not isinstance(value, kind):
        raise ConfigError(f"{label} mora biti {kind.__name__}")
    return value


def _as_table(value: Any, where: str) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise ConfigError(f"{where} mora biti tablica")
    return value


def _check_choice(value: str, choices: tuple[str, ...], where: str) -> None:
    if value not in choices:
        raise ConfigError(f"{where}: {value!r} nije dopušteno (dopušteno: {', '.join(choices)})")


def _resolve(value: str, base_dir: Path) -> Path:
    path = Path(value).expanduser()
    return path if path.is_absolute() else base_dir / path


def render_config(
    *,
    profile: str,
    host: str,
    port: int,
    user: str,
    key_file: str,
    host_key_policy: str,
    log_dir: str = "/var/log/demoapp",
    header: bool = True,
) -> str:
    """Profil za demo aplikaciju iz server/, koji piše `logsentry init`.

    Bez zaglavlja (header=False) rezultat se može dodati na kraj postojeće datoteke.
    """
    top = (
        "# Konfiguracija alata LogSentry. Opis svih postavki: config.example.toml u repozitoriju.\n"
        f'default_profile = "{profile}"\n'
        if header
        else ""
    )
    return (
        top
        + f"""
[profiles.{profile}]
host = "{host}"
port = {port}
user = "{user}"
key_file = "{key_file}"
host_key_policy = "{host_key_policy}"
docker_command = "sudo -n docker"

[[profiles.{profile}.sources]]
name = "app"
type = "file"
path = "{log_dir}/app.log"
parser = "json"
container = "api"

[[profiles.{profile}.sources]]
name = "nginx"
type = "file"
path = "{log_dir}/access.log"
parser = "nginx"
container = "nginx"

[[profiles.{profile}.sources]]
name = "api-stdout"
type = "docker"
docker_name = "demo-api"
parser = "python_text"
container = "api"
"""
    )
