"""
The `Logger`: captures a record with its call stack, renders it and writes it.

Attributes:
    _LEVELS: Rank of each standard level name, aliases included; levels without a rank are never filtered.
    _ContextToken: Type of the token that undoes one change of `context_var`.
"""

from __future__ import annotations

import dataclasses
import datetime
import os
import sys
import threading
from collections.abc import Callable, Iterable, Mapping
from contextvars import Token
from types import MappingProxyType, TracebackType
from typing import Any

from ._context import context_var, rendered_context
from ._format import JsonFormatter, TextFormatter
from ._introspect import CaptureOptions, capture_frames, find_caller, render_message, safe_repr
from ._model import LogRecord
from ._options import capture_options, check_color, check_format, check_output
from ._redact import DEFAULT_REDACT
from ._sink import FileSink, StreamSink
from .handler import build_exception_info
from .signer import LogSigner

__all__ = ["Logger"]

_LEVELS: Mapping[str, int] = MappingProxyType(
    {
        "DEBUG": 10,
        "INFO": 20,
        "WARNING": 30,
        "WARN": 30,
        "ERROR": 40,
        "CRITICAL": 50,
        "FATAL": 50,
    }
)

_ContextToken = Token[tuple[Mapping[str, Any], ...]]


def _level_rank(level: object) -> int | None:
    """
    The rank of a standard level name, or None for any other level.

    Args:
        level: Anything the caller passed as a level.

    Returns:
        The rank, without ever calling user code.
    """
    if not issubclass(type(level), str):
        return None
    return _LEVELS.get(str.upper(level))  # type: ignore[arg-type]


def _threshold(level: object) -> int:
    """
    Rank of a level used as a threshold, which must be a standard one.

    Args:
        level: A level name, in any case.

    Returns:
        Its rank.

    Raises:
        ValueError: If it is not a standard level name.
    """
    rank = _level_rank(level)
    if rank is None:
        names = ", ".join(_LEVELS)
        raise ValueError(f"level must be one of {names}, not {level!r}")
    return rank


def _stdout_is_terminal() -> bool:
    """
    Whether automatic color (``color=None``) should apply now: stdout is a terminal and ``NO_COLOR`` is unset.

    Returns:
        False whenever this cannot be determined.
    """
    if "NO_COLOR" in os.environ:
        return False
    try:
        return sys.stdout.isatty() is True
    except Exception:
        return False


class _LogicalContext:
    """
    What `Logger.context` returns: a sync and async context manager.

    It can be entered again, nested, and shared between threads and tasks.

    Attributes:
        _data: The values to add; copied on each entry.
        _entered: Token and pushed mapping of each entry not yet exited, needed to undo the right one.
    """

    __slots__ = ("_data", "_entered")

    def __init__(self, data: Mapping[str, Any]) -> None:
        """
        Keep the values until the block is entered.

        Args:
            data: Names and values to add to the context.
        """
        self._data = data
        self._entered: list[tuple[_ContextToken, Mapping[str, Any]]] = []

    def __enter__(self) -> None:
        """Push a fresh copy of the values on the context of the current thread or task."""
        entry = dict(self._data)  # its own object, so that exit can tell it apart
        token = context_var.set((*context_var.get(), entry))
        self._entered.append((token, entry))

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        tb: TracebackType | None,
    ) -> None:
        """
        Remove what the matching entry pushed, even if other threads or tasks share this object.

        Exceptions are not suppressed.

        Args:
            exc_type: Class of the exception leaving the block, or None.
            exc: That exception, or None.
            tb: Its traceback, or None.
        """
        # Other tasks and threads may have entered since: a token can only be reset
        # in the context that created it, so the newest one that resets is ours.
        for item in reversed(list(self._entered)):
            try:
                context_var.reset(item[0])
            except (ValueError, RuntimeError):
                continue
            self._entered.remove(item)
            return
        # Exited in another context than the one entered: if that context is a copy
        # which inherited the entry, drop it from the copy. Otherwise do nothing.
        current = context_var.get()
        for item in reversed(list(self._entered)):
            remaining = tuple(entry for entry in current if entry is not item[1])
            if len(remaining) != len(current):
                context_var.set(remaining)
                self._entered.remove(item)
                return

    async def __aenter__(self) -> None:
        """The same as `__enter__`, so that the object also works with ``async with``."""
        self.__enter__()

    async def __aexit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        tb: TracebackType | None,
    ) -> None:
        """
        The same as `__exit__`, for ``async with``.

        Args:
            exc_type: Class of the exception leaving the block, or None.
            exc: That exception, or None.
            tb: Its traceback, or None.
        """
        self.__exit__(exc_type, exc, tb)


class Logger:
    """
    Log messages together with the call stack and the logical context that led to them.

    Entries go to ``sys.stdout`` (unless ``stdout`` is false) and to ``log_file``.
    Invalid arguments raise ``ValueError`` here; afterwards no logging call raises.
    The options are described on `__init__`.

    ``close`` (or ``with logger:``) releases the log file; logging again reopens it.

    Attributes:
        name: Name shown in the header of each entry.
        _threshold: Rank under which standard levels are not written.
        _options: Capture options shared by every call.
        _renderer: The formatter of the chosen format, without color.
        _color_renderer: The colored text formatter for stdout, or None when color can never apply.
        _color: The ``color`` argument: True, False or None for automatic.
        _stream: Sink for stdout, or None.
        _file: Sink for ``log_file``, or None.
        _local: Per-thread flag set while a record is built, to stop a ``__repr__`` that logs from recursing.

    Example:
        with Logger("shop", log_file="shop.log", stdout=False) as logger:
            logger.info("started")
    """

    __slots__ = (
        "name",
        "_threshold",
        "_options",
        "_renderer",
        "_color_renderer",
        "_color",
        "_stream",
        "_file",
        "_local",
    )

    def __init__(
        self,
        name: str | None = None,
        log_args: bool = True,
        log_attrs: bool = True,
        log_private_attrs: bool = False,
        max_depth: int | None = None,
        log_file: str | os.PathLike[str] | None = None,
        stdout: bool = True,
        signing_key: bytes | None = None,
        *,
        level: str = "DEBUG",
        fmt: str = "text",
        color: bool | None = False,
        boundary: str | None = "app",
        parent_attrs: Iterable[str] = ("parent", "_parent", "owner", "_owner"),
        max_value_length: int = 200,
        max_items: int = 20,
        redact: Iterable[str] | None = DEFAULT_REDACT,
        hash_chain: bool = False,
        max_bytes: int = 0,
        backup_count: int = 0,
        checkpoint_file: str | os.PathLike[str] | None = None,
        on_error: Callable[[Exception], None] | None = None,
    ) -> None:
        """
        Validate the options and prepare the destinations. Nothing is opened yet.

        ``signing_key`` chains the entries with HMAC-SHA256, ``hash_chain`` without a key
        with SHA-256; stdout and the file each have their own chain.

        Args:
            name: Name in the header; "NamelessLogger" when None or empty.
            log_args: Show function and method arguments.
            log_attrs: Show instance attributes.
            log_private_attrs: Include attributes starting with an underscore.
            max_depth: Maximum stack entries, keeping those nearest the log call; None or -1 for no limit.
            log_file: File to append to; its directory must exist.
            stdout: Write to ``sys.stdout``.
            signing_key: HMAC key signing the entries; must not be empty.
            level: Lowest level written. `log` also accepts level names of your own, which are always written.
            fmt: "text" or "json".
            color: Color unsigned text on stdout; None enables it on a terminal when ``NO_COLOR`` is unset.
            boundary: Which frames are shown: "app", "package", "module" or None.
            parent_attrs: Attributes followed to find parent objects.
            max_value_length: Maximum length of one rendered value.
            max_items: Maximum items shown for a container, and attributes for an object.
            redact: Names whose values are masked; None disables masking. See `DEFAULT_REDACT`.
            hash_chain: Chain the entries with SHA-256 even without a key.
            max_bytes: Rotate ``log_file`` at this size; 0 for never.
            backup_count: Rotated files kept.
            checkpoint_file: Checkpoint of the signed log file, see `write_checkpoint`.
            on_error: Receives write errors instead of the single warning on stderr.

        Raises:
            ValueError: If an option has a wrong value or the options contradict each other.

        Example:
            logger = Logger("audit", log_file="audit.log", signing_key=b"secret", level="INFO")
        """
        if name is not None and not isinstance(name, str):
            raise ValueError(f"name must be a string, not {name!r}")
        threshold = _threshold(level)
        check_format(fmt)
        check_color(color)
        options = capture_options(
            log_args=log_args,
            log_attrs=log_attrs,
            log_private_attrs=log_private_attrs,
            max_depth=max_depth,
            boundary=boundary,
            max_value_length=max_value_length,
            max_items=max_items,
            parent_attrs=parent_attrs,
            redact=redact,
        )
        signed = check_output(
            log_file=log_file,
            signing_key=signing_key,
            hash_chain=hash_chain,
            max_bytes=max_bytes,
            backup_count=backup_count,
            checkpoint_file=checkpoint_file,
            on_error=on_error,
        )

        self.name = name or "NamelessLogger"
        self._threshold = threshold
        self._options = options
        self._renderer: TextFormatter | JsonFormatter = (
            TextFormatter() if fmt == "text" else JsonFormatter()
        )
        colorable = fmt == "text" and not signed and color is not False
        self._color_renderer = TextFormatter(color=True) if colorable else None
        self._color = color

        # Each destination has its own chain, so that each can be verified alone.
        self._stream = (
            StreamSink(signer=LogSigner(signing_key) if signed else None, on_error=on_error)
            if stdout
            else None
        )
        self._file = (
            None
            if log_file is None
            else FileSink(
                log_file,
                max_bytes=max_bytes,
                backup_count=backup_count,
                signer=LogSigner(signing_key) if signed else None,
                checkpoint_file=checkpoint_file,
                on_error=on_error,
            )
        )
        # Set while a thread builds a record, to stop a __repr__ that logs from recursing.
        self._local = threading.local()

    # --- levels -------------------------------------------------------------------------

    def set_level(self, level: str) -> None:
        """
        Change the lowest level written.

        Args:
            level: A standard level name, in any case.

        Raises:
            ValueError: If it is not a standard level name.

        Example:
            logger.set_level("WARNING")
        """
        self._threshold = _threshold(level)

    def is_enabled(self, level: str) -> bool:
        """
        Whether a message of this level would be written, to skip building an expensive one.

        Args:
            level: A level name.

        Returns:
            True for levels at or above the threshold, and for any non-standard level.

        Example:
            if logger.is_enabled("DEBUG"):
                logger.debug(expensive_dump())
        """
        rank = _level_rank(level)
        return rank is None or rank >= self._threshold

    # --- logging ------------------------------------------------------------------------

    def log(self, message: object, level: str = "INFO", *, exc_info: object = None) -> None:
        """
        Write ``message`` at any level. Never raises.

        Args:
            message: A string, or any object to convert with ``str``.
            level: A standard level name, or one of your own.
            exc_info: True (the exception being handled), an exception, or a ``sys.exc_info()`` triple.

        Example:
            logger.log("cache rebuilt", "NOTICE")
        """
        self._log(message, level, exc_info)

    def debug(self, message: object, *, exc_info: object = None) -> None:
        """
        Write ``message`` at level DEBUG. Never raises.

        Args:
            message: A string, or any object to convert with ``str``.
            exc_info: Exception to describe, as for `log`.

        Example:
            logger.debug("row loaded")
        """
        self._log(message, "DEBUG", exc_info)

    def info(self, message: object, *, exc_info: object = None) -> None:
        """
        Write ``message`` at level INFO. Never raises.

        Args:
            message: A string, or any object to convert with ``str``.
            exc_info: Exception to describe, as for `log`.

        Example:
            logger.info("order created")
        """
        self._log(message, "INFO", exc_info)

    def warning(self, message: object, *, exc_info: object = None) -> None:
        """
        Write ``message`` at level WARNING. Never raises.

        Args:
            message: A string, or any object to convert with ``str``.
            exc_info: Exception to describe, as for `log`.

        Example:
            logger.warning("disk almost full")
        """
        self._log(message, "WARNING", exc_info)

    def error(self, message: object, *, exc_info: object = None) -> None:
        """
        Write ``message`` at level ERROR. Never raises.

        Args:
            message: A string, or any object to convert with ``str``.
            exc_info: Exception to describe, as for `log`.

        Example:
            logger.error("payment refused")
        """
        self._log(message, "ERROR", exc_info)

    def critical(self, message: object, *, exc_info: object = None) -> None:
        """
        Write ``message`` at level CRITICAL. Never raises.

        Args:
            message: A string, or any object to convert with ``str``.
            exc_info: Exception to describe, as for `log`.

        Example:
            logger.critical("database unreachable")
        """
        self._log(message, "CRITICAL", exc_info)

    def exception(self, message: object, exc: BaseException | None = None) -> None:
        """
        Write ``message`` at level ERROR with a traceback that shows the arguments of each frame.

        Args:
            message: A string, or any object to convert with ``str``.
            exc: The exception to describe; None for the one being handled.

        Example:
            try:
                int("x")
            except ValueError:
                logger.exception("bad input")
        """
        self._log(message, "ERROR", True if exc is None else exc)

    def _log(self, message: object, level: object, exc_info: object) -> None:
        """
        Common path of every level: filter, build the record, write it, and never raise.

        A call made while this thread is building a record (a ``__repr__`` that logs) is written
        with its location only.

        Args:
            message: What the caller passed.
            level: What the caller passed.
            exc_info: What the caller passed.
        """
        try:
            if self._stream is None and self._file is None:
                return
            if not self.is_enabled(level):  # type: ignore[arg-type]
                return
            nested = getattr(self._local, "building", False)
            record = self._bare_record(message, level)
            if not nested:
                self._local.building = True
                try:
                    record = self._full_record(record, message, level, exc_info)
                except Exception:
                    pass  # the message and its location are still worth writing
                finally:
                    self._local.building = False
            self._write(record)
        except Exception:
            pass  # logging must never raise into the application

    def _bare_record(self, message: object, level: object) -> LogRecord:
        """
        A record built without running any user code, so it can never log again.

        Args:
            message: What the caller passed; only an actual string is kept.
            level: What the caller passed; only an actual string is kept.

        Returns:
            A record with the time, the thread and the location of the call, but no stack.
        """
        if issubclass(type(level), str):
            label = str.__str__(level)
            if label.upper() in _LEVELS:
                label = label.upper()
        else:
            label = "<custom level>"
        frame = find_caller()
        module = "<unknown>" if frame is None else frame.f_globals.get("__name__")
        return LogRecord(
            timestamp=datetime.datetime.now(),
            level=label,
            name=self.name,
            message=(
                str.__str__(message)
                if issubclass(type(message), str)
                else "<message not rendered>"
            ),
            thread=threading.current_thread().name,
            module=module if type(module) is str else "<unknown>",
            file="<unknown>" if frame is None else frame.f_code.co_filename,
            line=-1 if frame is None else frame.f_lineno,
            function="<unknown>" if frame is None else frame.f_code.co_name,
        )

    def _full_record(
        self, bare: LogRecord, message: object, level: object, exc_info: object
    ) -> LogRecord:
        """
        ``bare`` completed with everything that may run user code.

        Args:
            bare: The record from `_bare_record`.
            message: What the caller passed.
            level: What the caller passed.
            exc_info: What the caller passed.

        Returns:
            The record with its message, context, stack and exception.
        """
        options = self._options

        if issubclass(type(message), str):
            text = bare.message
        else:
            text = render_message(message, options)

        label = bare.level
        if not issubclass(type(level), str):
            label = safe_repr(level, options)

        error: object = None
        traceback: TracebackType | None = None
        if exc_info is True:
            error = sys.exc_info()[1]
        elif type(exc_info) is tuple and len(exc_info) == 3:
            error, traceback = exc_info[1], exc_info[2]
        else:
            error = exc_info

        return dataclasses.replace(
            bare,
            level=label,
            message=text,
            context=rendered_context(options),
            entries=capture_frames(find_caller(), options),
            exception=(
                build_exception_info(error, options, traceback)  # type: ignore[arg-type]
                if issubclass(type(error), BaseException)
                else None
            ),
        )

    def _write(self, record: LogRecord) -> None:
        """
        Render the record and give it to each destination, formatting only once when both take the same text.

        Args:
            record: The record to write.
        """
        fmt = self._renderer.fmt
        plain: str | None = None
        if self._stream is not None:
            colored = self._color_renderer
            if colored is not None and (self._color is True or _stdout_is_terminal()):
                self._stream.write(colored.format(record), fmt)
            else:
                plain = self._renderer.format(record)
                self._stream.write(plain, fmt)
        if self._file is not None:
            self._file.write(self._renderer.format(record) if plain is None else plain, fmt)

    # --- logical context ----------------------------------------------------------------

    def context(self, /, **data: Any) -> _LogicalContext:
        """
        A sync and async context manager adding ``data`` to the entries logged inside.

        The context is shared by all loggers and follows threads and asyncio tasks as ``contextvars`` do.

        Args:
            data: Names and values to add.

        Returns:
            The context manager.

        Example:
            with logger.context(request_id="r-1"):
                logger.info("handled")
        """
        return _LogicalContext(data)

    def push_context(self, entry: Mapping[str, Any]) -> None:
        """
        Push an entry on the logical context of the current thread or task.

        Prefer `context`, which also removes it.

        Args:
            entry: Names and values; the mapping is copied.

        Raises:
            TypeError: If ``entry`` cannot be turned into a dict.

        Example:
            logger.push_context({"job": 7})
            logger.info("running")
            logger.pop_context()
        """
        context_var.set((*context_var.get(), dict(entry)))

    def pop_context(self) -> None:
        """
        Remove the last entry of the logical context, if any.

        Example:
            logger.push_context({"job": 7})
            logger.pop_context()
        """
        context_var.set(context_var.get()[:-1])

    def get_async_context(self) -> list[dict[str, Any]]:
        """
        The logical context of the current thread or task, outermost first.

        Returns:
            A new list of copies; changing it has no effect. Values are not rendered or redacted.

        Example:
            with logger.context(user="ada"):
                assert logger.get_async_context() == [{"user": "ada"}]
        """
        return [dict(entry) for entry in context_var.get()]

    # --- resources ----------------------------------------------------------------------

    def close(self) -> None:
        """
        Release the log file. A later log call opens it again. Stdout is left open.

        Example:
            logger = Logger(log_file="app.log")
            logger.close()
        """
        if self._file is not None:
            self._file.close()

    def __enter__(self) -> Logger:
        """
        Return the logger itself, so that ``with`` closes the log file at the end.

        Returns:
            The logger.
        """
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        tb: TracebackType | None,
    ) -> None:
        """
        Call `close`. Exceptions are not suppressed.

        Args:
            exc_type: Class of the exception leaving the block, or None.
            exc: That exception, or None.
            tb: Its traceback, or None.
        """
        self.close()
