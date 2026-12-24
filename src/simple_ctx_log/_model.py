"""
The data passed from capture to rendering.

`Logger` and `ContextFormatter` build a `LogRecord`; `TextFormatter` and `JsonFormatter`
read it. Everything in it is already a string or a number, so rendering runs no user code.
"""

from __future__ import annotations

import datetime
from collections.abc import Mapping
from dataclasses import dataclass


@dataclass(frozen=True, slots=True)
class Entry:
    """
    One line of the reconstructed stack: a call, or a parent object.

    Values are already rendered, bounded and redacted.

    Attributes:
        kind: "call" or "parent".
        module: Module of the frame, or of the class of the parent object.
        function: Name of the function; None for a parent object.
        cls: Class of the instance or class the method runs on, or of the parent object; None for a plain function.
        file: Source file of the frame; None for a parent object.
        line: Line being run in that file; None for a parent object.
        args: Rendered arguments by parameter name; None when there are none to show.
        attrs: Rendered instance attributes by name; None when there are none to show.
    """

    kind: str  # "call" or "parent"
    module: str
    function: str | None = None  # None for a parent object
    cls: str | None = None
    file: str | None = None
    line: int | None = None
    args: Mapping[str, str] | None = None
    attrs: Mapping[str, str] | None = None


@dataclass(frozen=True, slots=True)
class ExceptionInfo:
    """
    An exception and the one that led to it.

    Attributes:
        type: Qualified name of the exception class.
        message: The `str` of the exception.
        entries: Frames of its traceback, outermost first.
        cause: Its `__cause__`, or its `__context__` unless suppressed; None at the end of the chain.
    """

    type: str
    message: str
    entries: tuple[Entry, ...] = ()
    cause: ExceptionInfo | None = None  # __cause__, or __context__ unless suppressed


@dataclass(frozen=True, slots=True)
class LogRecord:
    """
    Everything one log entry shows, ready to be rendered.

    Unrelated to `logging.LogRecord`, which `ContextFormatter` converts into this.

    Attributes:
        timestamp: Local time of the log call, without a time zone.
        level: Level name, standard ones upper-cased.
        name: Name of the logger.
        message: The message text.
        thread: Name of the logging thread.
        module: Module of the logging call.
        file: Source file of the logging call.
        line: Line of the logging call, -1 if unknown.
        function: Function containing the logging call.
        context: One mapping per active `context` block, outermost first, values already rendered.
        entries: The reconstructed stack, outermost first, the logging call last.
        exception: The exception logged with the message, or None.
    """

    timestamp: datetime.datetime
    level: str
    name: str
    message: str
    thread: str
    module: str = "<unknown>"
    file: str = "<unknown>"
    line: int = -1
    function: str = "<unknown>"
    context: tuple[Mapping[str, str], ...] = ()  # outermost first, values already rendered
    entries: tuple[Entry, ...] = ()  # outermost first, the logging call last
    exception: ExceptionInfo | None = None
