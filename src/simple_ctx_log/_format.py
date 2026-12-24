"""
Rendering of a `LogRecord` as a human readable tree (`TextFormatter`) or as one line of JSON (`JsonFormatter`).

Every field is neutralised, so that logged data cannot forge lines, drive a terminal or reorder text.

Attributes:
    _UNSAFE: Characters escaped in text output: controls, line separators, bidirectional overrides, surrogates.
    _JSON_UNSAFE: The dangerous characters that ``json.dumps`` leaves unescaped.
    _COLORS: ANSI color of each level.
    _RESET: ANSI code ending a color.
"""

from __future__ import annotations

import json
import re
from collections.abc import Mapping
from types import MappingProxyType
from typing import Any

from ._model import Entry, ExceptionInfo, LogRecord

# Controls (C0, DEL, C1), line/paragraph separators, bidirectional overrides and
# surrogates: they can forge lines, drive a terminal, reorder text or break encoding.
_UNSAFE = re.compile("[\x00-\x1f\x7f-\x9f\u2028\u2029\u202a-\u202e\u2066-\u2069\ud800-\udfff]")

# json.dumps(ensure_ascii=False) already escapes C0 but leaves these raw.
_JSON_UNSAFE = re.compile("[\x7f-\x9f\u2028\u2029\u202a-\u202e\u2066-\u2069\ud800-\udfff]")

_COLORS: Mapping[str, str] = MappingProxyType(
    {
        "DEBUG": "\x1b[36m",
        "INFO": "\x1b[32m",
        "WARNING": "\x1b[33m",
        "ERROR": "\x1b[31m",
        "CRITICAL": "\x1b[1;31m",
    }
)
_RESET = "\x1b[0m"


def _text(value: object) -> str:
    """
    Return ``value`` as an exact ``str``, whatever the caller really passed, so that no user method runs later.
    """
    if type(value) is str:
        return value
    try:
        # type() rather than isinstance(): __class__ can be a raising property.
        if issubclass(type(value), str):
            return str.__str__(value)
        return str.__str__(str(value))
    except Exception:
        return "<unreprable>"


def _escape_char(match: re.Match[str]) -> str:
    """Visible escape sequence of one unsafe character, so that nothing is silently dropped."""
    char = match.group()
    short = {"\n": "\\n", "\r": "\\r", "\t": "\\t"}.get(char)
    if short is not None:
        return short
    code = ord(char)
    return f"\\x{code:02x}" if code < 0x100 else f"\\u{code:04x}"


def _clean(value: object) -> str:
    """Make ``value`` safe to put inside a single line."""
    text = _text(value)
    # Nothing _UNSAFE matches is printable; most text needs no regex.
    if text.isprintable():
        return text
    return _UNSAFE.sub(_escape_char, text)


def _clean_lines(value: object) -> list[str]:
    """Split on newlines and make each line safe, keeping tabs; used for messages."""
    text = _text(value)
    if text.isprintable():  # neither newline nor tab
        return [text]
    return [
        "\t".join(_clean(part) for part in line.split("\t"))
        for line in text.split("\n")
    ]


def _pairs(mapping: Mapping[str, str], separator: str) -> list[str]:
    """Cleaned ``key<separator>value`` strings of a mapping, in its order."""
    return [f"{_clean(key)}{separator}{_clean(value)}" for key, value in mapping.items()]


def _location(file: str, line: int | None) -> str:
    """``file:line``, or the file alone when the line is unknown."""
    if line is None or line < 0:
        return _clean(file)
    return f"{_clean(file)}:{line}"


def _tree(entries: tuple[Entry, ...], prefix: str) -> list[str]:
    """Lines of a stack drawn as a tree, one branch per `Entry`, the last one closing it."""
    lines: list[str] = []
    last = len(entries) - 1
    for index, entry in enumerate(entries):
        branch, vertical = ("└─", "   ") if index == last else ("├─", "│  ")
        if entry.kind == "parent":
            owner = entry.module if entry.cls is None else entry.cls
            label = f"<{_clean(owner)}> (parent object)"
        else:
            label = "<unknown>" if entry.function is None else _clean(entry.function)
            if entry.cls is not None:
                label = f"{_clean(entry.cls)}.{label}"
            if entry.args:
                label += f"({', '.join(_pairs(entry.args, '='))})"
        if entry.file is not None:
            label += f" ({_location(entry.file, entry.line)})"
        lines.append(f"{prefix}{branch} {label}")
        if entry.attrs:
            lines.append(f"{prefix}{vertical}attrs:")
            lines.extend(f"{prefix}{vertical}  {pair}" for pair in _pairs(entry.attrs, " = "))
    return lines


def _exception_lines(exception: ExceptionInfo | None) -> list[str]:
    """Lines describing an exception and then each of its causes, with their tracebacks."""
    lines: list[str] = []
    title = "exception"
    while exception is not None:
        lines.append(f"└─ {title}: {_clean(exception.type)}")
        message = _clean_lines(exception.message)
        if message != [""]:
            lines.append(f"   │ message: {message[0]}")
            lines.extend(f"   │    {line}" for line in message[1:])
        if exception.entries:
            lines.append("   │ traceback:")
            lines.extend(_tree(exception.entries, "   │ "))
        exception = exception.cause
        title = "caused by"
    return lines


class TextFormatter:
    """
    Render a record as a tree.

    Only the header starts with "[", and it starts with the timestamp: no other line
    starts at column 0 with anything a message could choose, so a message cannot
    forge a "[hash=...]" signature line.

    Attributes:
        fmt: Always "text"; tells the sinks how to attach a hash.
        color: Whether ANSI codes are added.
    """

    fmt = "text"

    def __init__(self, color: bool = False) -> None:
        """
        Choose whether to color; leave it off for output that is signed or written to a file.

        Args:
            color: Wrap each entry in the color of its level.
        """
        self.color = color

    def format(self, record: LogRecord) -> str:
        """
        Render one record.

        Args:
            record: The record.

        Returns:
            The entry, several lines without a final newline.
        """
        lines = [
            f"[{record.timestamp.isoformat(timespec='milliseconds')}] "
            f"[{_clean(record.level)}] [{_clean(record.name)}] "
            f"[thread={_clean(record.thread)}]",
            f"│ module: {_clean(record.module)}",
            f"│ location: {_location(record.file, record.line)}",
        ]
        context = [pair for data in record.context for pair in _pairs(data, "=")]
        if context:
            lines.append(f"│ context: {', '.join(context)}")
        lines.append("│ call stack:")
        lines.extend(_tree(record.entries, "│ ") or ["│ └─ <no call context>"])
        lines.append("│")
        lines.append("└─ message:")
        lines.extend(f"   {line}" for line in _clean_lines(record.message))
        lines.extend(_exception_lines(record.exception))
        text = "\n".join(lines)

        if self.color:
            color = _COLORS.get(_text(record.level).upper())
            if color is not None:
                return f"{color}{text}{_RESET}"
        return text


def _json_mapping(mapping: Mapping[str, str] | None) -> dict[str, str] | None:
    """A mapping with exact string keys and values, keeping None as null."""
    if mapping is None:
        return None
    return {_text(key): _text(value) for key, value in mapping.items()}


def _json_optional(value: str | None) -> str | None:
    """An exact string, keeping None as null."""
    return None if value is None else _text(value)


def _json_entry(entry: Entry) -> dict[str, Any]:
    """The JSON object of one stack entry; ``cls`` appears as ``class``."""
    return {
        "kind": _text(entry.kind),
        "module": _text(entry.module),
        "function": _json_optional(entry.function),
        "class": _json_optional(entry.cls),
        "file": _json_optional(entry.file),
        "line": entry.line,
        "args": _json_mapping(entry.args),
        "attrs": _json_mapping(entry.attrs),
    }


def _json_exception(exception: ExceptionInfo | None) -> dict[str, Any] | None:
    """
    The JSON object of an exception chain, built from the innermost cause so that no recursion is needed.
    """
    chain: list[ExceptionInfo] = []
    while exception is not None:
        chain.append(exception)
        exception = exception.cause
    result: dict[str, Any] | None = None
    for item in reversed(chain):
        result = {
            "type": _text(item.type),
            "message": _text(item.message),
            "stack": [_json_entry(entry) for entry in item.entries],
            "cause": result,
        }
    return result


class JsonFormatter:
    """
    Render a whole record as one line of JSON; strings are kept unaltered.

    Attributes:
        fmt: Always "json"; tells the sinks how to attach a hash.
    """

    fmt = "json"

    def format(self, record: LogRecord) -> str:
        """
        Render one record.

        Args:
            record: The record.

        Returns:
            One line of JSON with a stable key order and no "hash" key.
        """
        data = {
            "timestamp": record.timestamp.isoformat(timespec="microseconds"),
            "level": _text(record.level),
            "name": _text(record.name),
            "message": _text(record.message),
            "thread": _text(record.thread),
            "module": _text(record.module),
            "file": _text(record.file),
            "line": record.line,
            "function": _text(record.function),
            "context": [_json_mapping(item) for item in record.context],
            "stack": [_json_entry(entry) for entry in record.entries],
            "exception": _json_exception(record.exception),
        }
        line = json.dumps(data, ensure_ascii=False)
        if line.isprintable():
            return line
        # These characters can only occur inside JSON strings, where \uXXXX is equivalent.
        return _JSON_UNSAFE.sub(lambda match: f"\\u{ord(match.group()):04x}", line)
