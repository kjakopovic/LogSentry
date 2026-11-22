from logsentry.parsers.base import Parser
from logsentry.parsers.json_app import JsonParser
from logsentry.parsers.nginx import NginxParser
from logsentry.parsers.python_text import PythonTextParser

PARSERS: dict[str, type[Parser]] = {
    "nginx": NginxParser,
    "json": JsonParser,
    "python_text": PythonTextParser,
}


def create_parser(name: str, source: str, container: str | None = None) -> Parser:
    return PARSERS[name](source, container)


__all__ = ["PARSERS", "Parser", "create_parser"]
