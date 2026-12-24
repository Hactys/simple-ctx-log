"""
Integration with the stdlib ``logging`` module.

`ContextFormatter` adds the reconstructed call stack to any stdlib handler;
`ContextHandler` also writes, rotates and signs the output itself.

The stack and the logical context can only be read while the logging call that made
the record is still running, that is while a ``logging.Logger`` is handling it. A record
formatted later or elsewhere (``QueueListener``, ``MemoryHandler``, another process)
or passed straight to ``handle`` or ``format`` shows only the location it stores,
and its ``extra=`` fields.

Attributes:
    _MAX_CAUSES: Bound on the chain of causes followed for one exception.
    _HANDLING_CODES: The stdlib frames that hold the record of the logging call now running.
    _LOG_CODE: Code of ``logging.Logger._log``: the frame after it belongs to the caller.
    _STANDARD_ATTRIBUTES: What a record holds without ``extra=``, including what formatters add to it.
    _BUILD_CODE: Code of `ContextFormatter._build_record`, used to detect logging from inside rendering.
"""

from __future__ import annotations

import datetime
import logging
import os
import sys
import threading
from collections.abc import Callable, Iterable, Mapping
from types import FrameType, TracebackType
from typing import Any, TextIO

from ._context import rendered_context
from ._format import JsonFormatter, TextFormatter
from ._introspect import CaptureOptions, capture_frames, capture_traceback, render_message, safe_repr
from ._model import Entry, ExceptionInfo, LogRecord
from ._options import capture_options, check_color, check_format, check_output
from ._redact import DEFAULT_REDACT
from ._sink import FileSink, StreamSink
from .signer import LogSigner

__all__ = ["ContextFormatter", "ContextHandler"]

_MAX_CAUSES = 20

# The stdlib frames that hold the record of the logging call now running.
_HANDLING_CODES = (logging.Logger.callHandlers.__code__, logging.Logger.handle.__code__)
_LOG_CODE = logging.Logger._log.__code__

# What a record holds without ``extra=``, including what formatters add to it.
_STANDARD_ATTRIBUTES = frozenset(logging.makeLogRecord({}).__dict__) | {
    "message",
    "asctime",
    "taskName",
}


def _exception_message(exc: BaseException) -> str:
    """
    The ``str`` of an exception, or a placeholder when its ``__str__`` itself fails.

    Args:
        exc: The exception.

    Returns:
        An exact string.
    """
    try:
        return str.__str__(str(exc))
    except Exception:
        return "<unprintable exception>"


def _next_exception(exc: BaseException) -> BaseException | None:
    """
    The exception that led to ``exc``, following the rules of the interpreter's own traceback.

    Args:
        exc: The exception.

    Returns:
        The cause, else the context unless suppressed, else None.
    """
    try:
        if exc.__cause__ is not None:
            return exc.__cause__
        if exc.__suppress_context__ is True:
            return None
        return exc.__context__
    except Exception:
        return None


def build_exception_info(
    exc: BaseException,
    options: CaptureOptions,
    tb: TracebackType | None = None,
) -> ExceptionInfo:
    """
    Describe ``exc`` and the chain of exceptions that led to it.

    Cycles are cut and the chain is bounded. A traceback that cannot be captured gives no frames.

    Args:
        exc: The exception to describe.
        options: Capture options for the frames.
        tb: Replaces the traceback of ``exc`` itself, as in an ``exc_info`` triple.

    Returns:
        The description of ``exc``, whose ``cause`` holds the next one.

    Example:
        try:
            1 / 0
        except ZeroDivisionError as error:
            info = build_exception_info(error, CaptureOptions())
    """
    chain: list[BaseException] = [exc]
    seen = {id(exc)}
    current = _next_exception(exc)
    while current is not None and id(current) not in seen and len(chain) <= _MAX_CAUSES:
        chain.append(current)
        seen.add(id(current))
        current = _next_exception(current)

    info: ExceptionInfo | None = None
    for index in range(len(chain) - 1, -1, -1):
        item = chain[index]
        try:
            traceback = tb if index == 0 and tb is not None else item.__traceback__
            entries = capture_traceback(traceback, options)
        except Exception:
            entries = ()
        info = ExceptionInfo(
            type=type(item).__qualname__,
            message=_exception_message(item),
            entries=entries,
            cause=info,
        )
    assert info is not None
    return info


def _string(value: object, default: str = "<unknown>") -> str:
    """
    Return ``value`` if it is a string, without ever calling user code.

    Args:
        value: An attribute of a stdlib record, which anyone may have replaced.
        default: Returned for anything that is not a string.

    Returns:
        An exact string.
    """
    if issubclass(type(value), str):
        return str.__str__(value)
    return default


def _timestamp(record: logging.LogRecord) -> datetime.datetime:
    """
    The creation time of a stdlib record, or now if that field was tampered with.

    Args:
        record: The stdlib record.

    Returns:
        A local time.
    """
    try:
        return datetime.datetime.fromtimestamp(record.created)
    except Exception:
        return datetime.datetime.now()


def _line(record: logging.LogRecord) -> int:
    """
    The line number of a stdlib record, -1 if it is not an integer.

    Args:
        record: The stdlib record.

    Returns:
        The line.
    """
    return record.lineno if type(record.lineno) is int else -1


def _bare_record(record: logging.LogRecord) -> LogRecord:
    """
    A record built without running any user code, so it can never log again.

    Args:
        record: The stdlib record.

    Returns:
        A record with what the stdlib stored, without stack or context.
    """
    return LogRecord(
        timestamp=_timestamp(record),
        level=_string(record.levelname),
        name=_string(record.name),
        message=_string(record.msg, "<message not rendered>"),
        thread=_string(record.threadName),
        module=_string(record.module),
        file=_string(record.pathname),
        line=_line(record),
        function=_string(record.funcName),
    )


def _is_detached(record: logging.LogRecord) -> bool:
    """
    Whether the record is formatted outside the thread or process that made it, where the stack is someone else's.

    Args:
        record: The stdlib record.

    Returns:
        True when the current stack must not be attributed to the record.
    """
    if record.thread is not None and record.thread != threading.get_ident():
        return True
    return record.process is not None and record.process != os.getpid()


def _is_handled_by(frame: FrameType, record: logging.LogRecord) -> bool:
    """
    Whether ``frame``, a method of a stdlib logger, is handling ``record`` or a copy of it.

    Args:
        frame: A frame running one of `_HANDLING_CODES`.
        record: The record being formatted.

    Returns:
        True if the live logging call is the one that made this record.
    """
    # Only ever read these stdlib frames: before 3.13, reading f_locals keeps a
    # snapshot on the frame, which could keep an application's objects alive.
    live = frame.f_locals.get("record")
    if not issubclass(type(live), logging.LogRecord):
        return False
    # A copy made by a filter shares the float object; no other record does.
    return live.__dict__.get("created") is record.__dict__.get("created")


def _message(record: logging.LogRecord, options: CaptureOptions) -> str:
    """
    The formatted message of a stdlib record, kept readable when its arguments are wrong.

    Args:
        record: The stdlib record.
        options: Used to render what cannot be formatted.

    Returns:
        The message, or the raw message followed by its arguments.
    """
    try:
        if not record.args and not issubclass(type(record.msg), str):
            return render_message(record.msg, options)
        return str.__str__(record.getMessage())
    except Exception:
        # Wrong %-arguments, or a __str__ that raises: show both parts instead.
        if issubclass(type(record.msg), str):
            message = str.__str__(record.msg)
        else:
            message = safe_repr(record.msg, options)
        return f"{message} (arguments: {safe_repr(record.args, options)})"


def _extra_fields(record: logging.LogRecord, options: CaptureOptions) -> Mapping[str, str]:
    """
    The fields given with ``extra=``, rendered and redacted by name.

    Args:
        record: The stdlib record.
        options: Bounds and redaction rules.

    Returns:
        Name to rendered value, in the order stored.
    """
    fields: dict[str, str] = {}
    redactor = options.redactor
    for key, value in list(record.__dict__.items()):
        name = _string(key, "")
        if not name or name.startswith("_") or name in _STANDARD_ATTRIBUTES:
            continue
        if redactor is not None and redactor.is_sensitive(name):
            fields[name] = redactor.MASK
        else:
            fields[name] = safe_repr(value, options)
    return fields


class ContextFormatter(logging.Formatter):
    """
    A ``logging.Formatter`` that renders records with their call stack.

    It never raises: if anything fails, the record is rendered with its location only.

    Attributes:
        fmt: "text" or "json", not a %-style format string.
        options: The capture options applied to every record.
        _renderer: The formatter producing the output.

    Example:
        handler = logging.StreamHandler()
        handler.setFormatter(ContextFormatter("json"))
        logging.getLogger("app").addHandler(handler)
    """

    def __init__(
        self,
        fmt: str = "text",
        *,
        color: bool = False,
        log_args: bool = True,
        log_attrs: bool = True,
        log_private_attrs: bool = False,
        max_depth: int | None = None,
        boundary: str | None = "app",
        max_value_length: int = 200,
        max_items: int = 20,
        parent_attrs: Iterable[str] = ("parent", "_parent", "owner", "_owner"),
        redact: Iterable[str] | None = DEFAULT_REDACT,
    ) -> None:
        """
        Validate the options. They mean the same as for `Logger`.

        Args:
            fmt: "text" or "json".
            color: Color the text output with ANSI codes.
            log_args: Show function and method arguments.
            log_attrs: Show instance attributes.
            log_private_attrs: Include attributes starting with an underscore.
            max_depth: Maximum stack entries; None or -1 for no limit.
            boundary: Which frames are shown: "app", "package", "module" or None.
            max_value_length: Maximum length of one rendered value.
            max_items: Maximum items shown for a container or object.
            parent_attrs: Attributes followed to find parent objects.
            redact: Names whose values are masked; None disables masking.

        Raises:
            ValueError: If an option has a wrong value.

        Example:
            formatter = ContextFormatter(boundary="package", redact=DEFAULT_REDACT | {"iban"})
        """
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
        super().__init__()
        self.fmt = fmt
        self._renderer: TextFormatter | JsonFormatter = (
            TextFormatter(color) if fmt == "text" else JsonFormatter()
        )
        self.options = options

    def format(self, record: logging.LogRecord) -> str:
        """
        Render a stdlib record, with the stack of its logging call if that call is still running.

        Args:
            record: The record to render.

        Returns:
            The entry as text or as one line of JSON.

        Example:
            text = ContextFormatter().format(logging.makeLogRecord({"msg": "offline"}))
        """
        try:
            detached = _is_detached(record)
            handled = False  # inside the logging call that made the record
            logged = False  # ... and past Logger._log, so the caller comes next
            caller: FrameType | None = None
            frame: FrameType | None = sys._getframe(1)
            while frame is not None:
                code = frame.f_code
                if code is _BUILD_CODE:
                    # A __repr__ or __str__ logged while we were rendering it:
                    # rendering again would recurse.
                    return self._renderer.format(_bare_record(record))
                if not (handled or detached) and code in _HANDLING_CODES:
                    handled = _is_handled_by(frame, record)
                elif handled and code is _LOG_CODE:
                    logged = True
                elif (
                    logged
                    and caller is None
                    and frame.f_lineno == record.lineno
                    and code.co_name == record.funcName
                    and code.co_filename == record.pathname
                ):
                    caller = frame
                frame = frame.f_back
            return self._renderer.format(self._build_record(record, caller, handled))
        except Exception:
            return self._renderer.format(_bare_record(record))

    def _build_record(
        self,
        record: logging.LogRecord,
        caller: FrameType | None,
        handled: bool,
    ) -> LogRecord:
        """
        Turn a stdlib record into the `LogRecord` of the package.

        Args:
            record: The stdlib record.
            caller: Frame of the logging call, or None when it cannot be identified.
            handled: Whether the logging call is still running, which makes the logical context meaningful.

        Returns:
            The record to render.
        """
        options = self.options
        message = _message(record, options)
        record.message = message  # as logging.Formatter does, for later consumers

        module = _string(record.module)
        entries: tuple[Entry, ...]
        if caller is not None:
            module = _string(caller.f_globals.get("__name__"), module)
            entries = capture_frames(caller, options)
        else:
            entries = (
                Entry(
                    kind="call",
                    module=module,
                    function=_string(record.funcName),
                    file=_string(record.pathname),
                    line=_line(record),
                ),
            )
            if record.stack_info:
                message = f"{message}\n{record.stack_info}"

        exception: ExceptionInfo | None = None
        if record.exc_info and record.exc_info[1] is not None:
            exception = build_exception_info(record.exc_info[1], options, record.exc_info[2])
        elif record.exc_text:
            message = f"{message}\n{record.exc_text}"

        context = rendered_context(options) if handled else ()
        # They travel with the record, so they are shown even when it is detached.
        extra = _extra_fields(record, options)
        if extra:
            context = (*context, extra)

        return LogRecord(
            timestamp=_timestamp(record),
            level=_string(record.levelname),
            name=_string(record.name),
            message=message,
            thread=_string(record.threadName),
            module=module,
            file=_string(record.pathname),
            line=_line(record),
            function=_string(record.funcName),
            context=context,
            entries=entries,
            exception=exception,
        )


_BUILD_CODE = ContextFormatter._build_record.__code__


class ContextHandler(logging.Handler):
    """
    A ``logging.Handler`` writing records with their call stack.

    Output goes to ``log_file``, to ``stream``, or to both; with neither, to the
    current ``sys.stdout``. A "[hash=...]" chain is added only if ``signing_key``
    is given or ``hash_chain`` is true.

    Attributes:
        _on_error: Receives the errors met while formatting or writing, or None.
        _sinks: The destinations, each with its own signing chain.

    Example:
        log = logging.getLogger("worker")
        log.addHandler(ContextHandler(log_file="worker.log", hash_chain=True))
        log.warning("slow item %s", "A-1")
    """

    def __init__(
        self,
        fmt: str = "text",
        *,
        log_file: str | os.PathLike[str] | None = None,
        stream: TextIO | None = None,
        signing_key: bytes | None = None,
        hash_chain: bool = False,
        max_bytes: int = 0,
        backup_count: int = 0,
        checkpoint_file: str | os.PathLike[str] | None = None,
        color: bool = False,
        on_error: Callable[[Exception], None] | None = None,
        **capture_options: Any,
    ) -> None:
        """
        Validate the options and prepare the destinations.

        Args:
            fmt: "text" or "json".
            log_file: File to append to.
            stream: Text stream to write to; it is never closed by the handler.
            signing_key: HMAC key signing the entries.
            hash_chain: Chain the entries with SHA-256 even without a key.
            max_bytes: Rotate ``log_file`` at this size; 0 for never.
            backup_count: Rotated files kept.
            checkpoint_file: Checkpoint of the signed log file.
            color: Color the output; ignored for files and signed output.
            on_error: Receives formatting and writing errors instead of the default handling.
            capture_options: The other keyword options of `ContextFormatter`, such as ``boundary`` or ``redact``.

        Raises:
            ValueError: If an option has a wrong value or the options contradict each other.
            TypeError: If a capture option does not exist.

        Example:
            handler = ContextHandler("json", log_file="app.log", max_bytes=1_000_000, backup_count=3)
        """
        signed = check_output(
            log_file=log_file,
            signing_key=signing_key,
            hash_chain=hash_chain,
            max_bytes=max_bytes,
            backup_count=backup_count,
            checkpoint_file=checkpoint_file,
            on_error=on_error,
        )
        check_color(color)
        formatter = ContextFormatter(
            fmt, color=color and log_file is None and not signed, **capture_options
        )
        # Each destination has its own chain, so that each can be verified alone.
        sinks: list[FileSink | StreamSink] = []
        if log_file is not None:
            sinks.append(
                FileSink(
                    log_file,
                    max_bytes=max_bytes,
                    backup_count=backup_count,
                    signer=LogSigner(signing_key) if signed else None,
                    checkpoint_file=checkpoint_file,
                    on_error=on_error,
                )
            )
        if stream is not None or log_file is None:
            signer = LogSigner(signing_key) if signed else None
            sinks.append(StreamSink(stream, signer=signer, on_error=on_error))
        super().__init__()
        self._on_error = on_error
        self._sinks = tuple(sinks)
        self.setFormatter(formatter)

    def emit(self, record: logging.LogRecord) -> None:
        """
        Format the record and write it to each destination. Called by ``logging``.

        Args:
            record: The record to write.

        Example:
            ContextHandler().handle(logging.makeLogRecord({"msg": "hello"}))
        """
        try:
            text = self.format(record)
            fmt = getattr(self.formatter, "fmt", "text")
            for sink in self._sinks:
                sink.write(text, fmt)
        except Exception as error:
            if self._on_error is None:
                self.handleError(record)
                return
            try:
                self._on_error(error)
            except Exception:
                pass

    def close(self) -> None:
        """
        Release the log file and unregister the handler. Streams belong to the caller and stay open.

        Example:
            ContextHandler(log_file="app.log").close()
        """
        self.acquire()
        try:
            for sink in self._sinks:
                if isinstance(sink, FileSink):  # a stream belongs to the caller
                    sink.close()
        finally:
            self.release()
            super().close()
