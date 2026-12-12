from pathlib import Path

import pytest

from logsentry.config import ConfigError, load_config, render_config

SOURCE = """
[[profiles.test.sources]]
name = "app"
type = "file"
path = "/var/log/demoapp/app.log"
parser = "json"
container = "api"
"""


def test_rendered_config_loads(tmp_path: Path) -> None:
    path = tmp_path / "config.toml"
    path.write_text(
        render_config(
            profile="local",
            host="127.0.0.1",
            port=2222,
            user="logsentry",
            key_file="~/.ssh/logsentry_dev",
            host_key_policy="accept-new",
        )
    )
    profile = load_config(path).profile()

    assert profile.name == "local"
    assert profile.port == 2222
    assert profile.key_file == Path.home() / ".ssh/logsentry_dev"
    assert profile.docker_command == ("sudo", "-n", "docker")
    assert [s.name for s in profile.sources] == ["app", "nginx", "api-stdout", "docker-events"]
    assert profile.source("docker-events").type == "events"
    assert profile.health_url == "http://api:8000/health"
    assert profile.http_sources == {"nginx"}
    assert profile.source("api-stdout").docker_name == "demo-api"


def test_database_path_is_relative_to_config(write_config) -> None:
    path = write_config(SOURCE)
    path.write_text(path.read_text().replace(str(path.parent / "test.db"), "data/x.db"))

    assert load_config(path).profile().database == path.parent / "data/x.db"


@pytest.mark.parametrize(
    ("change", "message"),
    [
        (('parser = "json"', 'parser = "xml"'), "parser: 'xml' nije dopušteno"),
        (('type = "file"', 'type = "ftp"'), "type: 'ftp' nije dopušteno"),
        (('path = "/var/log/demoapp/app.log"\n', ""), "nedostaje profiles.test.sources"),
        (('transport = "local"', 'transport = "ssh"'), "nedostaje host"),
    ],
)
def test_invalid_config_is_explained(write_config, change, message) -> None:
    path = write_config(SOURCE)
    path.write_text(path.read_text().replace(*change))

    with pytest.raises(ConfigError, match=message):
        load_config(path)


def test_missing_config_suggests_init(tmp_path: Path) -> None:
    with pytest.raises(ConfigError, match="logsentry init"):
        load_config(tmp_path / "nope.toml")


def test_unknown_profile(write_config) -> None:
    config = load_config(write_config(SOURCE))
    with pytest.raises(ConfigError, match="nema profila 'vps'"):
        config.profile("vps")


def test_detector_settings_are_read_and_checked(write_config) -> None:
    path = write_config(SOURCE)
    text = path.read_text()
    path.write_text(
        text + '[detectors]\nbruteforce_threshold = 4\nbruteforce_paths = ["/prijava"]\n'
    )
    settings = load_config(path).profile().detectors
    assert settings.bruteforce_threshold == 4
    assert settings.bruteforce_paths == ("/prijava",)
    assert settings.cooldown == 300.0

    path.write_text(text + "[detectors]\nvolume = 11\n")
    with pytest.raises(ConfigError, match="nepoznata postavka"):
        load_config(path)

    path.write_text(text + "[detectors]\ncooldown = -5\n")
    with pytest.raises(ConfigError, match="veći od 0"):
        load_config(path)


def test_health_url_must_be_http(write_config) -> None:
    path = write_config(SOURCE, extra='health_url = "ftp://api/health"')
    with pytest.raises(ConfigError, match="health_url"):
        load_config(path)
