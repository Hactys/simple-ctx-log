import asyncio
import copy
import gc
import inspect
import io
import json
import logging
import logging.handlers
import queue
import sys
import threading
import weakref

import pytest

from simple_ctx_log._context import context_var, rendered_context
from simple_ctx_log._introspect import CaptureOptions
from simple_ctx_log.handler import ContextFormatter, ContextHandler, build_exception_info
from simple_ctx_log.signer import parse_signed_logs, recompute_hash_chain


@pytest.fixture
def make_logger(request):
    created = []

    def make(*handlers):
        logger = logging.getLogger(f"test_handler.{request.node.name}.{len(created)}")
        logger.setLevel(logging.DEBUG)
        logger.propagate = False
        for handler in handlers:
            logger.addHandler(handler)
        created.append(logger)
        return logger

    yield make
    for logger in created:
        for handler in list(logger.handlers):
            logger.removeHandler(handler)
            handler.close()


# Tests that log records which cannot be formatted create their logger in the test
# body: pytest >= 9.2 attaches its own handler, which raises on such records, to the
# non-propagating loggers that exist when the test starts.
@pytest.fixture
def stream():
    return io.StringIO()


@pytest.fixture
def json_logger(make_logger, stream):
    return make_logger(ContextHandler("json", stream=stream))


def records(stream):
    return [json.loads(line) for line in stream.getvalue().split("\n") if line.startswith("{")]


def line_here():
    return inspect.currentframe().f_back.f_lineno


def functions(record):
    return [entry["function"] for entry in record["stack"] if entry["kind"] == "call"]


def test_record_fields_and_stack(json_logger, stream):
    def inner(count):
        json_logger.warning("got %d items", count)
        return line_here() - 1

    line = inner(3)

    (record,) = records(stream)
    assert record["level"] == "WARNING"
    assert record["name"] == json_logger.name
    assert record["message"] == "got 3 items"
    assert record["thread"] == threading.current_thread().name
    assert record["module"] == __name__
    assert record["file"] == __file__
    assert record["line"] == line
    assert record["function"] == "inner"
    assert functions(record)[-2:] == ["test_record_fields_and_stack", "inner"]
    assert record["stack"][-1]["line"] == line
    assert record["stack"][-1]["args"] == {"count": "3"}
    assert not any(entry["module"].startswith("logging") for entry in record["stack"])


def test_text_format_in_any_stdlib_handler(make_logger, stream):
    handler = logging.StreamHandler(stream)
    handler.setFormatter(ContextFormatter())
    logger = make_logger(handler)

    logger.info("hello")

    output = stream.getvalue()
    assert "[INFO]" in output
    assert "test_text_format_in_any_stdlib_handler" in output
    assert output.endswith("└─ message:\n   hello\n")


def test_rotating_file_handler(make_logger, tmp_path):
    handler = logging.handlers.RotatingFileHandler(
        tmp_path / "app.log", maxBytes=400, backupCount=2, encoding="utf-8"
    )
    handler.setFormatter(ContextFormatter("json"))
    logger = make_logger(handler)

    for number in range(5):
        logger.info("n=%s", number)
    handler.flush()

    last = json.loads((tmp_path / "app.log").read_text(encoding="utf-8").splitlines()[-1])
    assert last["message"] == "n=4"
    assert functions(last)[-1] == "test_rotating_file_handler"
    assert (tmp_path / "app.log.1").exists()


def test_logger_adapter_and_logger_exception(json_logger, stream):
    adapter = logging.LoggerAdapter(json_logger, {"request": 1})
    adapter.info("adapted")
    try:
        raise KeyError("missing")
    except KeyError:
        adapter.exception("failed")

    for record in records(stream):
        assert functions(record)[-1] == "test_logger_adapter_and_logger_exception"
        assert record["stack"][-1]["file"] == __file__
    assert records(stream)[1]["exception"]["type"] == "KeyError"


def test_module_level_logging_functions(stream):
    root = logging.getLogger()
    handler = ContextHandler("json", stream=stream)
    root.addHandler(handler)
    try:
        try:
            1 / 0
        except ZeroDivisionError:
            logging.exception("boom")
    finally:
        root.removeHandler(handler)

    (record,) = records(stream)
    assert functions(record)[-1] == "test_module_level_logging_functions"
    assert record["exception"]["type"] == "ZeroDivisionError"


def test_custom_wrapper(json_logger, stream):
    def wrapper(message):
        json_logger.info(message)

    def skipping_wrapper(message):
        json_logger.info(message, stacklevel=2)

    def business():
        wrapper("plain")
        skipping_wrapper("skipped")

    business()

    plain, skipped = records(stream)
    assert functions(plain)[-2:] == ["business", "wrapper"]
    assert functions(skipped)[-1] == "business"


def test_instance_attributes_are_redacted(json_logger, stream):
    class Service:
        def __init__(self):
            self.name = "svc"
            self.password = "hunter2"

        def run(self, token):
            json_logger.info("run")

    Service().run("abc123")

    assert "hunter2" not in stream.getvalue()
    assert "abc123" not in stream.getvalue()
    assert records(stream)[0]["stack"][-1]["class"] == "Service"


def test_capture_options_are_applied(make_logger, stream):
    logger = make_logger(
        ContextHandler("json", stream=stream, max_depth=1, log_args=False, redact=None)
    )

    def inner(value):
        logger.info("x")

    inner(1)

    (record,) = records(stream)
    assert functions(record) == ["inner"]
    assert not record["stack"][0]["args"]


def test_context_is_rendered_and_redacted(json_logger, stream):
    token = context_var.set(({"request_id": 7, "password": "hunter2"}, {"user": "bob"}))
    try:
        json_logger.info("in context")
    finally:
        context_var.reset(token)

    (record,) = records(stream)
    assert record["context"] == [{"request_id": "7", "password": "***"}, {"user": "'bob'"}]


def test_rendered_context_survives_hostile_values():
    class Hostile:
        def __repr__(self):
            raise RuntimeError

    token = context_var.set(({"bad": Hostile()},))
    try:
        (rendered,) = rendered_context(CaptureOptions())
    finally:
        context_var.reset(token)

    assert list(rendered) == ["bad"]


@pytest.mark.parametrize(
    "arguments",
    [("%d", "not a number"), ("%s %s", "one"), ("no placeholder", 1), ("%(a)s", {"b": 1})],
)
def test_bad_arguments_do_not_raise(make_logger, stream, capsys, arguments):
    json_logger = make_logger(ContextHandler("json", stream=stream))
    json_logger.info(*arguments)

    (record,) = records(stream)
    assert record["message"].startswith(arguments[0])
    assert "arguments:" in record["message"]
    assert capsys.readouterr().err == ""


def test_unprintable_message_and_hostile_argument(make_logger, stream):
    json_logger = make_logger(ContextHandler("json", stream=stream))

    class Hostile:
        def __str__(self):
            raise RuntimeError

        __repr__ = __str__

    json_logger.info(Hostile())
    json_logger.info("value %s", Hostile())

    first, second = records(stream)
    assert "unreprable" in first["message"]
    assert second["message"].startswith("value %s")


def test_exception_chain(json_logger, stream):
    def load():
        try:
            {}["key"]
        except KeyError as error:
            raise ValueError("bad config") from error

    try:
        try:
            load()
        except ValueError:
            raise RuntimeError("startup failed")
    except RuntimeError:
        json_logger.exception("cannot start")

    exception = records(stream)[0]["exception"]
    assert exception["type"] == "RuntimeError"
    assert exception["message"] == "startup failed"
    assert exception["cause"]["type"] == "ValueError"
    assert exception["cause"]["cause"]["type"] == "KeyError"
    assert exception["cause"]["cause"]["cause"] is None
    assert exception["cause"]["stack"][-1]["function"] == "load"


def test_suppressed_context_is_not_followed():
    try:
        try:
            1 / 0
        except ZeroDivisionError:
            raise ValueError("clean") from None
    except ValueError as error:
        info = build_exception_info(error, CaptureOptions())

    assert info.cause is None
    assert info.entries


def test_cyclic_and_long_chains_are_bounded():
    first, second = ValueError("a"), ValueError("b")
    first.__cause__, second.__cause__ = second, first
    info = build_exception_info(first, CaptureOptions())
    assert info.cause.message == "b"
    assert info.cause.cause is None

    head = ValueError(0)
    for number in range(1, 50):
        error = ValueError(number)
        error.__cause__ = head
        head = error
    info = build_exception_info(head, CaptureOptions())
    causes = 0
    while info.cause is not None:
        info = info.cause
        causes += 1
    assert causes == 20


def test_unprintable_exception():
    class Broken(Exception):
        def __str__(self):
            raise RuntimeError

    info = build_exception_info(Broken(), CaptureOptions())

    assert info.type.endswith("Broken")
    assert info.message == "<unprintable exception>"


def test_exception_outside_except_block(json_logger, stream):
    json_logger.exception("nothing to report")

    assert records(stream)[0]["exception"] is None


def test_queue_listener_shows_only_the_call_site(make_logger, stream):
    records_queue = queue.Queue()
    handler = ContextHandler("json", stream=stream)
    listener = logging.handlers.QueueListener(records_queue, handler)
    logger = make_logger(logging.handlers.QueueHandler(records_queue))
    token = context_var.set(({"request": 1},))
    listener.start()
    try:
        logger.info("queued")
        line = line_here() - 1
    finally:
        listener.stop()
        context_var.reset(token)
        handler.close()

    (record,) = records(stream)
    assert record["message"] == "queued"
    assert record["context"] == []
    (entry,) = record["stack"]
    assert (entry["function"], entry["file"], entry["line"]) == (
        "test_queue_listener_shows_only_the_call_site",
        __file__,
        line,
    )


def test_deferred_formatting_in_same_thread(make_logger, stream):
    target = ContextHandler("json", stream=stream)
    buffer = logging.handlers.MemoryHandler(10, target=target)
    logger = make_logger(buffer)

    def producer():
        logger.info("buffered")

    producer()
    buffer.flush()
    target.close()

    (record,) = records(stream)
    assert functions(record) == ["producer"]


@pytest.mark.parametrize("message", ["plain", "with %s"])
def test_repr_that_logs_does_not_recurse(make_logger, stream, capsys, message):
    json_logger = make_logger(ContextHandler("json", stream=stream))
    calls = []

    class Chatty:
        def __repr__(self):
            calls.append(1)
            args = (self,) if "%" in message else ()
            json_logger.info(message, *args)
            return "Chatty()"

    def use(value):
        json_logger.info("outer")

    use(Chatty())

    output = records(stream)
    assert output[-1]["message"] == "outer"
    assert output[-1]["stack"][-1]["args"] == {"value": "Chatty()"}
    assert len(output) == len(calls) + 1
    assert len(calls) <= 2
    assert capsys.readouterr().err == ""


def test_asyncio_task(json_logger, stream):
    async def work():
        json_logger.info("async")

    asyncio.run(work())

    assert functions(records(stream)[0])[-1] == "work"


def test_default_stream_is_current_stdout(make_logger, capsys):
    logger = make_logger(ContextHandler())

    logger.info("to stdout")

    assert "to stdout" in capsys.readouterr().out


def test_unsigned_by_default(json_logger, stream):
    json_logger.info("x")

    assert "hash" not in stream.getvalue()


@pytest.mark.parametrize("fmt", ["text", "json"])
@pytest.mark.parametrize("key", [None, b"secret-key"])
def test_signed_file_and_stream(make_logger, stream, tmp_path, fmt, key):
    path = tmp_path / "signed.log"
    handler = ContextHandler(
        fmt, log_file=path, stream=stream, signing_key=key, hash_chain=True, color=True
    )
    logger = make_logger(handler)

    logger.info("one")
    logger.error("two")
    handler.close()

    for output in (stream.getvalue(), path.read_bytes().decode("utf-8")):
        assert "\x1b" not in output
        pairs = parse_signed_logs(output)
        assert len(pairs) == 2
        assert recompute_hash_chain([text for text, _ in pairs], key) == [h for _, h in pairs]


def test_file_only_and_checkpoint(make_logger, tmp_path, capsys):
    path = tmp_path / "app.log"
    handler = ContextHandler(
        log_file=path,
        signing_key=b"k",
        max_bytes=300,
        backup_count=3,
        checkpoint_file=tmp_path / "check.json",
    )
    logger = make_logger(handler)

    for number in range(3):
        logger.info("n=%s", number)
    handler.close()

    assert capsys.readouterr().out == ""
    assert "n=2" in path.read_text(encoding="utf-8")
    assert (tmp_path / "app.log.1").exists()
    assert (tmp_path / "check.json").exists()


def test_color_on_unsigned_stream(make_logger, stream):
    logger = make_logger(ContextHandler(stream=stream, color=True))

    logger.info("x")

    assert "\x1b[32m" in stream.getvalue()


@pytest.mark.parametrize("factory", [ContextFormatter, ContextHandler])
def test_invalid_format_is_rejected(factory):
    with pytest.raises(ValueError):
        factory("%(message)s")


def test_extra_fields_are_context(json_logger, stream):
    token = context_var.set(({"request": 1},))
    try:
        json_logger.info("x", extra={"user": "bob", "api_key": "k-123", "_private": 1})
    finally:
        context_var.reset(token)
    json_logger.info("y")

    first, second = records(stream)
    assert first["context"] == [{"request": "1"}, {"user": "'bob'", "api_key": "***"}]
    assert second["context"] == []
    assert "k-123" not in stream.getvalue()


def test_extra_fields_survive_a_queue(make_logger, stream):
    records_queue = queue.Queue()
    handler = ContextHandler("json", stream=stream)
    listener = logging.handlers.QueueListener(records_queue, handler)
    logger = make_logger(logging.handlers.QueueHandler(records_queue))
    listener.start()
    try:
        logger.info("queued", extra={"job": 5})
    finally:
        listener.stop()
        handler.close()

    assert records(stream)[0]["context"] == [{"job": "5"}]


def test_standard_record_attributes_are_not_extra(make_logger, stream):
    other = logging.StreamHandler(io.StringIO())
    other.setFormatter(logging.Formatter("%(asctime)s %(message)s"))
    logger = make_logger(other, ContextHandler("json", stream=stream))

    async def work():
        logger.info("x %s", 1, stack_info=True)

    asyncio.run(work())

    assert records(stream)[0]["context"] == []


def test_on_error_receives_write_errors(make_logger, tmp_path, capsys):
    errors = []
    logger = make_logger(ContextHandler(log_file=tmp_path, on_error=errors.append))

    logger.info("x")

    assert len(errors) == 1
    assert capsys.readouterr().err == ""


def test_on_error_receives_formatting_errors(make_logger, stream, monkeypatch, capsys):
    def fail(record):
        raise RuntimeError("format")

    def on_error(error):
        errors.append(error)
        raise RuntimeError("on_error itself")

    errors = []
    handler = ContextHandler(stream=stream, on_error=on_error)
    monkeypatch.setattr(handler, "format", fail)
    logger = make_logger(handler)

    logger.info("x")

    assert [str(error) for error in errors] == ["format"]
    assert capsys.readouterr().err == ""


def test_buffered_record_does_not_borrow_a_later_call(make_logger, stream):
    target = ContextHandler("json", stream=stream)
    logger = make_logger(logging.handlers.MemoryHandler(3, target=target))

    def work(number):
        token = context_var.set(({"number": number},))
        try:
            logger.info("item %s", number)
        finally:
            context_var.reset(token)

    for number in (1, 2, 3):
        work(number)
    target.close()

    first, second, third = records(stream)
    for record in (first, second):
        assert functions(record) == ["work"]
        assert not record["stack"][0]["args"]
        assert record["context"] == []
    # The third one triggers the flush, so its own call is still running.
    assert third["stack"][-1]["args"] == {"number": "3"}
    assert third["context"] == [{"number": "3"}]


@pytest.mark.parametrize("direct", ["handle", "format"])
def test_record_passed_straight_in_shows_only_its_location(stream, direct):
    handler = ContextHandler("json", stream=stream)

    def make_and_pass(number):
        line = inspect.currentframe().f_lineno + 2
        record = logging.LogRecord("n", 20, __file__, line, "m", None, None, "make_and_pass")
        handler.handle(record) if direct == "handle" else stream.write(handler.format(record))

    make_and_pass(5)

    (record,) = records(stream)
    assert functions(record) == ["make_and_pass"]
    assert not record["stack"][0]["args"]
    handler.close()


def test_replayed_record_shows_only_its_location(make_logger, stream):
    kept = []

    class Keep(logging.Handler):
        def emit(self, record):
            kept.append(record)

    collector = make_logger(Keep())
    replayer = make_logger(ContextHandler("json", stream=stream))

    def work(number):
        collector.info("x")
        if number == 2:
            replayer.handle(kept[0])

    work(1)
    work(2)

    (record,) = records(stream)
    assert not record["stack"][-1]["args"]


def test_propagation_and_logger_subclass(make_logger, stream):
    class Custom(logging.Logger):
        def handle(self, record):
            super().handle(record)

        def _log(self, *args, **kwargs):
            super()._log(*args, stacklevel=2, **kwargs)  # not this override

    parent = make_logger(ContextHandler("json", stream=stream))
    custom = Custom("custom")
    custom.parent = parent
    child = logging.getLogger(f"{parent.name}.child")

    def work(number):
        custom.warning("custom")
        child.warning("child")

    work(4)

    assert len(records(stream)) == 2
    for record in records(stream):
        assert record["stack"][-1]["args"] == {"number": "4"}


def test_handler_filter_returning_a_copy_keeps_the_stack(make_logger, stream):
    handler = ContextHandler("json", stream=stream)
    logger = make_logger(handler)

    def copying(record):
        handler.emit(copy.copy(record))
        return False

    handler.addFilter(copying)

    def work(number):
        logger.info("x")

    work(6)

    assert records(stream)[0]["stack"][-1]["args"] == {"number": "6"}


@pytest.mark.parametrize("failing", [False, True])
def test_locals_are_released_after_logging(make_logger, stream, failing):
    # Created here so that pytest's handler, which keeps records, is not attached.
    json_logger = make_logger(ContextHandler("json", stream=stream))

    class Payload:
        pass

    references = []

    def work():
        payload = Payload()
        references.append(weakref.ref(payload))
        if failing:
            try:
                raise KeyError("k")
            except KeyError:
                json_logger.exception("x")
        else:
            json_logger.info("x")

    gc.disable()
    try:
        work()
        if sys.implementation.name == "pypy":  # no reference counts
            gc.collect()
        assert references[0]() is None
    finally:
        gc.enable()
