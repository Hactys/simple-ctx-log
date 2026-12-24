import asyncio
import contextvars
import io
import json
import logging
import sys

import pytest

import simple_ctx_log
from simple_ctx_log import ContextHandler, Logger
from simple_ctx_log._format import TextFormatter


def records(output):
    return [json.loads(line) for line in output.split("\n") if line.startswith("{")]


class Terminal(io.StringIO):
    def isatty(self):
        return True


@pytest.mark.parametrize(
    "options",
    [
        {"level": "LOUD"},
        {"level": 10},
        {"fmt": "xml"},
        {"boundary": "world"},
        {"max_depth": -2},
        {"max_depth": "3"},
        {"max_value_length": -1},
        {"max_items": None},
        {"color": "yes"},
        {"name": 3},
        {"signing_key": b""},
        {"signing_key": "text"},
        {"parent_attrs": "parent"},
        {"redact": [1]},
        {"log_file": 3},
        {"on_error": 3},
        {"max_bytes": 10},
        {"max_bytes": 10, "log_file": "unused.log"},
        {"checkpoint_file": "c.json", "log_file": "unused.log"},
    ],
)
def test_invalid_arguments(options):
    with pytest.raises(ValueError):
        Logger(**options)


def test_level_filtering_runs_no_user_code(capsys):
    calls = []

    class Spy:
        def __repr__(self):
            calls.append(1)
            return "Spy()"

        __str__ = __repr__

    logger = Logger(level="warning")

    def quiet(value):
        logger.debug(value)
        logger.info(value)
        logger.log(value, "debug")

    quiet(Spy())

    assert calls == []
    assert capsys.readouterr().out == ""


def test_levels(capsys):
    logger = Logger(fmt="json", level="ERROR")

    for method in (logger.debug, logger.info, logger.warning, logger.error, logger.critical):
        method("x")
    logger.log("own", "Audit")

    assert [r["level"] for r in records(capsys.readouterr().out)] == ["ERROR", "CRITICAL", "Audit"]
    assert not logger.is_enabled("info")
    assert logger.is_enabled("Audit")

    logger.set_level("DEBUG")
    assert logger.is_enabled("DEBUG")
    with pytest.raises(ValueError):
        logger.set_level("Audit")


def test_hostile_message_and_level_do_not_raise(capsys):
    class Hostile:
        def __str__(self):
            raise RuntimeError

        __repr__ = __str__

        @property
        def __class__(self):
            raise RuntimeError

    logger = Logger(fmt="json")
    logger.log(Hostile(), Hostile(), exc_info=Hostile())

    (record,) = records(capsys.readouterr().out)
    assert "unreprable" in record["message"]


def test_exception(capsys):
    logger = Logger(fmt="json")

    def load():
        raise KeyError("missing")

    try:
        load()
    except KeyError as error:
        caught = error
        logger.exception("current")
        logger.error("flag", exc_info=True)
        logger.log("triple", exc_info=sys.exc_info())
        logger.critical("instance", exc_info=error)
    logger.exception("given", caught)
    logger.exception("none")

    output = records(capsys.readouterr().out)
    assert [r["exception"] and r["exception"]["type"] for r in output] == ["KeyError"] * 5 + [None]
    assert output[0]["level"] == output[4]["level"] == "ERROR"
    assert output[0]["exception"]["stack"][-1]["function"] == "load"


def test_repr_that_logs_does_not_recurse(capsys):
    logger = Logger(fmt="json")

    class Chatty:
        def __repr__(self):
            logger.info("from repr")
            return "Chatty()"

    def use(value):
        logger.info("outer")

    use(Chatty())

    output = records(capsys.readouterr().out)
    assert [r["message"] for r in output] == ["from repr", "outer"]
    assert output[0]["stack"] == []
    assert output[0]["function"] == "__repr__"


@pytest.mark.parametrize(
    ("options", "no_color", "colored"),
    [
        ({}, False, False),
        ({"color": None}, False, True),
        ({"color": None}, True, False),
        ({"color": True}, True, True),
        ({"color": True, "hash_chain": True}, False, False),
        ({"color": True, "fmt": "json"}, False, False),
    ],
)
def test_color(monkeypatch, tmp_path, options, no_color, colored):
    terminal = Terminal()
    monkeypatch.setattr(sys, "stdout", terminal)
    monkeypatch.delenv("NO_COLOR", raising=False)
    if no_color:
        monkeypatch.setenv("NO_COLOR", "1")
    path = tmp_path / "color.log"

    with Logger(log_file=path, **options) as logger:
        logger.info("x")

    assert ("\x1b[" in terminal.getvalue()) is colored
    assert "\x1b" not in path.read_text(encoding="utf-8")


def test_automatic_color_is_off_without_a_terminal(capsys):
    Logger(color=None).info("x")

    assert "\x1b" not in capsys.readouterr().out


def test_close_releases_the_file_and_logging_reopens_it(tmp_path):
    path = tmp_path / "closed.log"
    with Logger(log_file=path, stdout=False) as logger:
        logger.info("one")
        sink = logger._file
        assert sink._fd is not None
    assert sink._fd is None

    logger.info("two")
    logger.close()
    logger.close()

    assert "two" in path.read_text(encoding="utf-8")


def test_on_error(tmp_path):
    errors = []
    logger = Logger(log_file=tmp_path, stdout=False, on_error=errors.append)

    logger.info("one")
    logger.info("two")

    assert len(errors) == 2


def test_push_and_pop_context():
    logger = Logger()
    logger.pop_context()

    logger.push_context({"a": 1})
    logger.push_context({"b": 2})
    assert logger.get_async_context() == [{"a": 1}, {"b": 2}]
    logger.pop_context()
    logger.pop_context()

    assert logger.get_async_context() == []


def test_context_manager_is_reusable_and_nestable():
    logger = Logger()
    manager = logger.context(a=1)

    with manager:
        with manager:
            assert logger.get_async_context() == [{"a": 1}, {"a": 1}]
        assert logger.get_async_context() == [{"a": 1}]
    with manager:
        assert logger.get_async_context() == [{"a": 1}]

    assert logger.get_async_context() == []


def test_context_manager_shared_by_tasks():
    logger = Logger()
    shared = logger.context(shared=True)

    async def task(number, first, second):
        with logger.context(task=number):
            async with shared:
                first.set()
                await second.wait()
                assert logger.get_async_context() == [{"task": number}, {"shared": True}]
            assert logger.get_async_context() == [{"task": number}]

    async def main():
        one, two = asyncio.Event(), asyncio.Event()
        # The first to enter is the first to leave: not the order of a stack.
        await asyncio.gather(task(1, one, two), task(2, two, one))

    asyncio.run(main())

    assert logger.get_async_context() == []


def test_context_exited_in_another_context():
    logger = Logger()
    manager = logger.context(a=1)
    manager.__enter__()
    copy = contextvars.copy_context()

    copy.run(manager.__exit__, None, None, None)
    contextvars.Context().run(manager.__exit__, None, None, None)

    assert copy.run(logger.get_async_context) == []
    logger.pop_context()


def test_context_handler_sees_logger_context():
    stream = io.StringIO()
    handler = ContextHandler("json", stream=stream)
    stdlib = logging.getLogger("test_logger_api.context")
    stdlib.propagate = False
    stdlib.addHandler(handler)

    try:
        with Logger().context(request_id=7):
            stdlib.warning("x")
    finally:
        stdlib.removeHandler(handler)

    assert records(stream.getvalue())[0]["context"] == [{"request_id": "7"}]


@pytest.mark.parametrize(
    ("destination", "color", "renders"),
    [("none", True, 0), ("stdout", True, 1), ("stdout", False, 1), ("file", True, 1), ("both", True, 2)],
)
def test_renders_only_what_a_destination_needs(tmp_path, monkeypatch, destination, color, renders):
    calls = []
    original = TextFormatter.format

    def counting(self, record):
        calls.append(1)
        return original(self, record)

    monkeypatch.setattr(TextFormatter, "format", counting)
    path = tmp_path / "x.log" if destination in ("file", "both") else None

    with Logger(log_file=path, stdout=destination in ("stdout", "both"), color=color) as logger:
        logger.info("x")

    assert len(calls) == renders


def test_no_destination_captures_nothing():
    calls = []

    class Spy:
        def __repr__(self):
            calls.append(1)
            return "Spy()"

    def work(value):
        Logger(stdout=False).error("x")

    work(Spy())

    assert calls == []


def test_version_and_exports():
    assert isinstance(simple_ctx_log.__version__, str)
    for name in simple_ctx_log.__all__:
        assert getattr(simple_ctx_log, name) is not None
    with pytest.raises(AttributeError):
        simple_ctx_log.nothing
