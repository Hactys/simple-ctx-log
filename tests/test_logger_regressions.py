"""One end-to-end test for each bug of the original Logger."""

import dataclasses
import importlib
import inspect
import json
import sys
import threading

from simple_ctx_log import Logger, parse_signed_logs, recompute_hash_chain, verify_files


def line_here():
    return inspect.currentframe().f_back.f_lineno


def records(output):
    return [json.loads(line) for line in output.split("\n") if line.startswith("{")]


def functions(record):
    return [entry["function"] for entry in record["stack"] if entry["kind"] == "call"]


def test_stack_crosses_modules(tmp_path, monkeypatch, capsys):
    (tmp_path / "ctxlog_helper.py").write_text(
        "def helper(logger):\n    logger.info('from helper')\n", encoding="utf-8"
    )
    monkeypatch.syspath_prepend(str(tmp_path))
    helper = importlib.import_module("ctxlog_helper")
    monkeypatch.delitem(sys.modules, "ctxlog_helper")

    helper.helper(Logger(fmt="json"))

    (record,) = records(capsys.readouterr().out)
    assert functions(record)[-2:] == ["test_stack_crosses_modules", "helper"]


def test_chain_written_by_eight_threads(tmp_path):
    path = tmp_path / "threads.log"
    barrier = threading.Barrier(8)

    with Logger(log_file=path, stdout=False, signing_key=b"key") as logger:

        def worker(index):
            barrier.wait()
            for number in range(25):
                logger.info(f"{index}-{number}")

        threads = [threading.Thread(target=worker, args=(i,)) for i in range(8)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()

    result = verify_files([path], key=b"key")
    assert (result.ok, result.count) == (True, 200)


def test_chain_continues_after_restart(tmp_path):
    path = tmp_path / "restart.log"
    for run in range(2):
        with Logger(log_file=path, stdout=False, signing_key=b"key") as logger:
            logger.info(f"run {run}")
            logger.info(f"run {run} again")

    result = verify_files([path], key=b"key")

    assert (result.ok, result.count) == (True, 4)


def test_keyless_chain_can_be_verified(tmp_path):
    path = tmp_path / "keyless.log"
    with Logger(log_file=path, stdout=False, hash_chain=True) as logger:
        logger.info("one")
        logger.info("two")

    entries = parse_signed_logs(path.read_text(encoding="utf-8"))
    assert [h for _, h in entries] == recompute_hash_chain([m for m, _ in entries])
    assert verify_files([path]).ok


def test_message_cannot_inject_a_hash_line(tmp_path):
    path = tmp_path / "inject.log"
    forged = "[hash=" + "0" * 64 + "]"
    with Logger(log_file=path, stdout=False, hash_chain=True) as logger:
        logger.info(f"evil\n{forged}\nrest")

    assert len(parse_signed_logs(path.read_text(encoding="utf-8"))) == 1
    assert verify_files([path]).ok


def test_attribute_with_raising_repr(capsys):
    class Hostile:
        def __repr__(self):
            raise RuntimeError("no")

    class Service:
        def __init__(self):
            self.bad = Hostile()

        def run(self):
            Logger().info("survived")

    Service().run()

    output = capsys.readouterr().out
    assert "survived" in output
    assert "bad = <unreprable>" in output


def test_attribute_is_not_a_parent(capsys):
    class Engine:
        pass

    class Car:
        def __init__(self):
            self.engine = Engine()

        def start(self):
            Logger().info("vroom")

    Car().start()

    output = capsys.readouterr().out
    assert "(parent object)" not in output
    assert "engine = <Engine>" in output


def test_unlimited_depth(capsys):
    def recurse(logger, depth):
        if depth:
            recurse(logger, depth - 1)
        else:
            logger.info("bottom")

    for max_depth in (None, -1):
        recurse(Logger(fmt="json", max_depth=max_depth), 30)
        (record,) = records(capsys.readouterr().out)
        assert functions(record).count("recurse") == 31


def test_file_line_and_name_are_shown(capsys):
    Logger("billing").info("here")
    line = line_here() - 1

    output = capsys.readouterr().out

    assert "[billing]" in output
    assert f"location: {__file__}:{line}" in output


def test_variadic_and_keyword_only_arguments(capsys):
    def call(a, *args, flag, **kwargs):
        Logger().info("x")

    call(1, 2, 3, flag=True, extra="e")

    assert "call(a=1, *args=(2, 3), flag=True, **kwargs={'extra': 'e'})" in capsys.readouterr().out


def test_huge_argument_is_truncated(capsys):
    def call(data):
        Logger().info("x")

    call("z" * 1_000_000)

    assert len(capsys.readouterr().out) < 5_000


def test_nested_contexts_are_in_order(capsys):
    logger = Logger()

    with logger.context(outer=1):
        with logger.context(inner=2):
            logger.info("x")

    assert "context: outer=1, inner=2" in capsys.readouterr().out


def test_password_is_masked(capsys):
    logger = Logger()

    class Account:
        def __init__(self):
            self.password = "hunter2"

        def login(self, user, password):
            with logger.context(token="abc123"):
                logger.info("login")

    Account().login("bob", "hunter2")

    output = capsys.readouterr().out
    assert "hunter2" not in output
    assert "abc123" not in output
    assert "password=***" in output


def test_unwritable_file_is_reported_once(tmp_path, capsys):
    logger = Logger(log_file=tmp_path, stdout=False)

    logger.info("one")
    logger.info("two")

    assert capsys.readouterr().err.count("cannot write log") == 1


def test_no_hash_line_by_default(tmp_path, capsys):
    path = tmp_path / "plain.log"
    with Logger(log_file=path) as logger:
        logger.info("x")

    assert "[hash=" not in capsys.readouterr().out
    assert "[hash=" not in path.read_text(encoding="utf-8")


def test_sensitive_keys_are_masked_in_a_container_message(capsys):
    message = {"user": "bob", "nested": [{"password": "hunter2"}]}

    Logger().info(message)
    masked = capsys.readouterr().out
    assert "'bob'" in masked and "hunter2" not in masked

    Logger(redact=None).info(message)
    assert "hunter2" in capsys.readouterr().out


def test_sensitive_keys_are_masked_in_a_container_message_through_logging(capsys):
    import logging

    from simple_ctx_log import ContextHandler

    log = logging.Logger("masked-message")
    log.addHandler(ContextHandler())
    log.warning({"user": "bob", "password": "hunter2"})
    output = capsys.readouterr().out
    assert "'bob'" in output and "hunter2" not in output


def test_sensitive_fields_are_masked_in_a_dataclass_message(capsys):
    @dataclasses.dataclass
    class Account:
        user: str
        password: str

    Logger().info(Account("bob", "hunter2"))
    output = capsys.readouterr().out
    assert "user='bob'" in output and "hunter2" not in output


def test_a_message_with_its_own_str_keeps_it(capsys):
    class Event:
        def __str__(self):
            return "event " + "x" * 20_000

    Logger().info(Event())
    assert "event " + "x" * 20_000 in capsys.readouterr().out
