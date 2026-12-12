from logsentry.config import Profile, SourceConfig
from logsentry.parsers import create_parser
from logsentry.sources.base import Cursor, Source, SourceError
from logsentry.sources.docker import DockerSource
from logsentry.sources.events import EventsSource
from logsentry.sources.file import FileSource
from logsentry.transport import Transport


def create_source(config: SourceConfig, profile: Profile, transport: Transport) -> Source:
    if config.type == "events":
        return EventsSource(config, transport, profile.docker_command)
    parser = create_parser(config.parser, config.name, config.container)
    if config.type == "file":
        return FileSource(config, transport, parser)
    return DockerSource(config, transport, parser, profile.docker_command)


__all__ = [
    "Cursor",
    "DockerSource",
    "EventsSource",
    "FileSource",
    "Source",
    "SourceError",
    "create_source",
]
