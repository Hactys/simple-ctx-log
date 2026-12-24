import io
import multiprocessing
import os
import sys
import threading

import pytest

from simple_ctx_log._sink import RECOVERED_MARKER, FileSink, StreamSink
from simple_ctx_log.signer import (
    GENESIS,
    LogSigner,
    parse_signed_logs,
    read_checkpoint,
    write_checkpoint,
)
from simple_ctx_log.verify import verify_files

KEY = b"secret-key"
WINDOWS = os.name == "nt"
cannot_remove_open_files = pytest.mark.skipif(
    WINDOWS, reason="Windows refuses to delete or rename an open file"
)


def signed(path, **kwargs):
    return FileSink(path, signer=LogSigner(KEY), **kwargs)


def messages(path):
    return [m for m, _ in parse_signed_logs(path.read_text(encoding="utf-8"))]


def rotated(path):
    """All the files of a rotating log, oldest first."""
    backups = []
    number = 1
    while (backup := path.with_name(f"{path.name}.{number}")).exists():
        backups.append(backup)
        number += 1
    return backups[::-1] + ([path] if path.exists() else [])


def check(paths, count, **kwargs):
    result = verify_files(paths, KEY, **kwargs)
    assert result.ok, result
    assert result.count == count, result


@pytest.fixture
def log(tmp_path):
    return tmp_path / "app.log"


@pytest.fixture
def fast_switching():
    previous = sys.getswitchinterval()
    sys.setswitchinterval(1e-6)
    yield
    sys.setswitchinterval(previous)


def hammer(sinks, per_thread=100, threads=8):
    def work(number):
        for i in range(per_thread):
            sinks[number % len(sinks)].write(f"t{number}-{i}\nsecond line", "text")

    workers = [threading.Thread(target=work, args=(n,)) for n in range(threads)]
    for worker in workers:
        worker.start()
    for worker in workers:
        worker.join()


# --- chain ---------------------------------------------------------------------------


@pytest.mark.parametrize("sinks", [1, 2])
def test_threads_keep_one_chain(log, fast_switching, sinks):
    errors = []
    hammer([signed(log, on_error=errors.append) for _ in range(sinks)])
    assert errors == []
    check([log], 800)


def test_stream_threads_keep_one_chain(fast_switching):
    stream = io.StringIO()
    hammer([StreamSink(stream, LogSigner(KEY))])
    pairs = parse_signed_logs(stream.getvalue())
    signer = LogSigner(KEY)
    assert [signer.sign(m) for m, _ in pairs] == [d for _, d in pairs]
    assert len(pairs) == 800


@pytest.mark.parametrize("fmt", ["text", "json"])
def test_restart_resumes_chain(log, fmt):
    for run in range(3):
        sink = signed(log)
        sink.write(f'{{"run": {run}}}', fmt)
        sink.close()
    check([log], 3)


def test_close_then_write_reopens(log):
    sink = signed(log)
    sink.write("a", "text")
    sink.close()
    sink.write("b", "text")
    check([log], 2)


def test_surrogates_and_newlines(log):
    signed(log).write("bad \udcff é", "text")
    assert b"\r" not in log.read_bytes()
    assert "bad \\udcff é" in log.read_text(encoding="utf-8")
    check([log], 1)


def test_unsigned_file_is_appended_to(log):
    FileSink(log).write("a", "text")
    FileSink(log).write("b", "text")
    assert log.read_bytes() == b"a\nb\n"


# --- processes and fork --------------------------------------------------------------


def _child(path, number, max_bytes, checkpoint):
    errors = []
    sink = FileSink(
        path,
        max_bytes=max_bytes,
        backup_count=1000 if max_bytes else 0,
        signer=LogSigner(KEY),
        checkpoint_file=checkpoint,
        on_error=errors.append,
    )
    for i in range(40):
        sink.write(f"p{number}-{i}", "text")
    sys.exit(1 if errors else 0)


@pytest.mark.parametrize("max_bytes", [0, 600])
def test_processes_keep_one_chain(tmp_path, log, max_bytes):
    checkpoint = tmp_path / "check.json"
    context = multiprocessing.get_context("spawn")
    processes = [
        context.Process(target=_child, args=(str(log), n, max_bytes, str(checkpoint)))
        for n in range(4)
    ]
    for process in processes:
        process.start()
    for process in processes:
        process.join(60)
    assert [p.exitcode for p in processes] == [0, 0, 0, 0]
    files = rotated(log)
    assert (len(files) > 3) == bool(max_bytes)
    check(files, 160, checkpoint=checkpoint)
    assert read_checkpoint(checkpoint, KEY).count == 160


@pytest.mark.skipif(not hasattr(os, "fork"), reason="needs fork")
@pytest.mark.filterwarnings("ignore::DeprecationWarning")
def test_fork_shares_the_chain(log):
    sink = signed(log)
    sink.write("before", "text")
    pid = os.fork()
    if pid == 0:
        status = 1
        try:
            for i in range(200):
                sink.write(f"child {i}", "text")
            status = 0
        finally:
            os._exit(status)
    for i in range(200):
        sink.write(f"parent {i}", "text")
    assert os.waitpid(pid, 0)[1] == 0
    check([log], 401)


def _unsigned_child(path, number):
    errors = []
    sink = FileSink(path, on_error=errors.append)
    for i in range(50):
        sink.write(f"{number}-{i}:" + str(number) * 20000 + ":end", "text")
    sys.exit(1 if errors else 0)


def test_processes_do_not_interleave_unsigned_entries(log):
    context = multiprocessing.get_context("spawn")
    processes = [context.Process(target=_unsigned_child, args=(str(log), n)) for n in range(4)]
    for process in processes:
        process.start()
    for process in processes:
        process.join(60)
    assert [p.exitcode for p in processes] == [0, 0, 0, 0]
    expected = {f"{n}-{i}:" + str(n) * 20000 + ":end" for n in range(4) for i in range(50)}
    lines = log.read_text(encoding="utf-8").splitlines()
    assert len(lines) == 200 and set(lines) == expected
    assert os.path.exists(f"{log}.lock") == WINDOWS


@pytest.mark.parametrize(
    "options, locked",
    [({}, WINDOWS), ({"signer": LogSigner(KEY)}, True), ({"max_bytes": 99, "backup_count": 1}, True)],
)
def test_lock_file_only_when_needed(log, options, locked):
    FileSink(log, **options).write("a", "text")
    assert os.path.exists(f"{log}.lock") == locked


def test_windows_mode_releases_the_file_between_rotating_writes(log, monkeypatch):
    monkeypatch.setattr("simple_ctx_log._sink._WINDOWS", True)
    sink = signed(log, max_bytes=600, backup_count=50)
    for i in range(20):
        sink.write(f"entry {i}", "text")
        assert sink._fd is None
    check(rotated(log), 20)


def test_unsigned_failed_write_is_not_truncated(log, monkeypatch):
    monkeypatch.setattr("simple_ctx_log._sink._WINDOWS", False)  # where a lock is always held
    sink = FileSink(log, on_error=lambda error: None)
    sink.write("a", "text")
    real_write = os.write

    def disk_full(fd, data):
        real_write(fd, data[:3])
        with log.open("ab") as other:  # another process appends before we react
            other.write(b" other\n")
        real_write(fd, data[:2])
        raise OSError(28, "No space left on device")

    with monkeypatch.context() as patch:
        patch.setattr(os, "write", disk_full)
        sink.write("lost entry", "text")
    sink.write("b", "text")
    assert log.read_bytes() == b"a\nlos other\nlo\nb\n"


# --- rotation ------------------------------------------------------------------------


def test_rotation_continues_chain(log):
    sink = signed(log, max_bytes=200, backup_count=100)
    for i in range(30):
        sink.write(f"entry {i}", "text")
    files = rotated(log)
    assert len(files) > 3
    assert all(f.stat().st_size < 200 for f in files)
    check(files, 30)


def test_rotation_drops_oldest(log):
    sink = signed(log, max_bytes=200, backup_count=2)
    for i in range(30):
        sink.write(f"entry {i}", "text")
    files = rotated(log)
    assert [f.name for f in files] == ["app.log.2", "app.log.1", "app.log"]
    assert verify_files(files, KEY, initial=None).ok


@pytest.mark.parametrize("leave_empty_file", [False, True])
def test_restart_just_after_rotation(log, leave_empty_file):
    signed(log).write("a", "text")
    os.replace(log, f"{log}.1")
    if leave_empty_file:
        log.touch()
    signed(log).write("b", "text")
    check(rotated(log), 2)


def test_rotation_requires_backups(log):
    with pytest.raises(ValueError):
        FileSink(log, max_bytes=10)


# --- external changes ----------------------------------------------------------------


@cannot_remove_open_files
@pytest.mark.parametrize("action", ["delete", "rename"])
def test_file_removed_while_open(log, action):
    sink = signed(log)
    sink.write("a", "text")
    if action == "delete":
        log.unlink()
    else:
        os.replace(log, f"{log}.1")
    sink.write("b", "text")
    assert messages(log) == ["b"]
    if action == "rename":
        check(rotated(log), 2)


@cannot_remove_open_files
def test_lock_file_removed(log):
    first = signed(log)
    first.write("a", "text")
    os.unlink(f"{log}.lock")
    signed(log).write("b", "text")
    first.write("c", "text")
    check([log], 3)


# --- crash leftovers -----------------------------------------------------------------


@pytest.mark.parametrize(
    "leftover",
    [
        b"half an ent",
        b"\n",
        b"two\nlines\n",
        b"[hash=ab12",
        "│ cut".encode()[:2],
        "\U0001f600".encode()[:1],
        b"x" * 30000,
    ],
)
@pytest.mark.parametrize("restart", [False, True])
def test_partial_entry_is_sealed(log, leftover, restart):
    sink = signed(log)
    sink.write("a", "text")
    with log.open("ab") as stream:
        stream.write(leftover)
    (signed(log) if restart else sink).write("b", "text")
    check([log], 3)
    assert RECOVERED_MARKER in messages(log)[1]
    assert leftover in log.read_bytes()
    assert messages(log)[2] == "b"


def test_partial_entry_without_any_hash(log):
    log.write_bytes(b'{"cut": ')
    signed(log).write('{"a": 1}', "json")
    check([log], 2)


def test_partial_entry_after_rotation(log):
    signed(log).write("a", "text")
    os.replace(log, f"{log}.1")
    log.write_bytes(b"cut")
    signed(log).write("b", "text")
    check(rotated(log), 3)


def test_hash_line_without_newline(log):
    signed(log).write("a", "text")
    log.write_bytes(log.read_bytes().rstrip(b"\n"))
    signed(log).write("b", "text")
    check([log], 2)
    assert RECOVERED_MARKER not in log.read_text(encoding="utf-8")


def test_partial_line_unsigned(log):
    log.write_bytes(b"cut")
    FileSink(log).write("next", "text")
    assert log.read_bytes() == b"cut\nnext\n"


# --- checkpoint ----------------------------------------------------------------------


def test_checkpoint_follows_every_write(tmp_path, log):
    path = tmp_path / "c.json"
    for number in range(1, 7):
        sink = signed(log, checkpoint_file=path, max_bytes=100, backup_count=10)
        sink.write(f"entry {number}", "text")
        assert read_checkpoint(path, KEY).count == number
    check(rotated(log), 6, checkpoint=path)


def test_two_sinks_one_checkpoint(tmp_path, log, fast_switching):
    path = tmp_path / "c.json"
    errors = []
    hammer(
        [signed(log, checkpoint_file=path, on_error=errors.append) for _ in range(2)],
        per_thread=20,
    )
    assert errors == []
    assert read_checkpoint(path, KEY).count == 160
    check([log], 160, checkpoint=path)


def test_checkpoint_behind_the_log(tmp_path, log):
    path = tmp_path / "c.json"
    signed(log, checkpoint_file=path).write("a", "text")
    signed(log).write("b", "text")
    signed(log).write("c", "text")
    signed(log, checkpoint_file=path).write("d", "text")
    assert read_checkpoint(path, KEY).count == 4


def test_checkpoint_enabled_on_existing_log(tmp_path, log):
    path = tmp_path / "c.json"
    signed(log).write("a", "text")
    signed(log, checkpoint_file=path).write("b", "text")
    assert read_checkpoint(path, KEY).count == 2


@pytest.mark.parametrize("damage", ["forged", "garbage", "truncated log", "deleted log"])
def test_evidence_is_not_overwritten(tmp_path, log, damage):
    path = tmp_path / "c.json"
    sink = signed(log, checkpoint_file=path)
    sink.write("a", "text")
    first = log.read_bytes()
    sink.write("b", "text")
    sink.close()
    if damage == "forged":
        write_checkpoint(path, 1, GENESIS, b"other key")
    elif damage == "garbage":
        path.write_text("nonsense")
    elif damage == "truncated log":
        log.write_bytes(first)
    else:
        log.unlink()
    before = path.read_bytes()

    errors = []
    for _ in range(2):
        sink = signed(log, checkpoint_file=path, on_error=errors.append)
        sink.write("c", "text")
        sink.write("d", "text")
        sink.close()
    assert path.read_bytes() == before
    assert errors
    assert messages(log)[-1] == "d"  # logging goes on
    assert not verify_files([log], KEY, checkpoint=path).ok


def test_failed_checkpoint_keeps_the_entry(tmp_path, log):
    errors = []
    sink = signed(log, checkpoint_file=tmp_path / "no" / "c.json", on_error=errors.append)
    sink.write("a", "text")
    sink.write("b", "text")
    assert len(errors) == 2
    check([log], 2)


def test_checkpoint_needs_signer(log):
    with pytest.raises(ValueError):
        FileSink(log, checkpoint_file="c.json")


# --- errors --------------------------------------------------------------------------


@pytest.mark.parametrize("partial", [0, 5])
def test_failed_write_keeps_chain_valid(log, monkeypatch, partial):
    errors = []
    sink = signed(log, on_error=errors.append)
    sink.write("a", "text")
    real_write = os.write

    def disk_full(fd, data):
        if partial:
            real_write(fd, data[:partial])
        raise OSError(28, "No space left on device")

    with monkeypatch.context() as patch:
        patch.setattr(os, "write", disk_full)
        sink.write("lost", "text")
    sink.write("b", "text")
    assert [type(e) for e in errors] == [OSError]
    assert messages(log) == ["a", "b"]
    check([log], 2)


def test_unwritable_path_warns_once(tmp_path, capsys):
    sink = signed(tmp_path / "missing" / "app.log")
    sink.write("a", "text")
    sink.write("b", "text")
    assert capsys.readouterr().err.count("cannot write log") == 1


def test_unwritable_path_calls_on_error(tmp_path, capsys):
    errors = []
    signer = LogSigner(KEY)
    sink = FileSink(tmp_path, signer=signer, on_error=errors.append)  # a directory
    sink.write("a", "text")
    sink.write("b", "text")
    assert len(errors) == 2 and all(isinstance(e, OSError) for e in errors)
    assert signer.last_hash == GENESIS
    assert capsys.readouterr().err == ""


def test_raising_on_error_is_swallowed(tmp_path):
    def broken(error):
        raise RuntimeError("handler")

    FileSink(tmp_path, on_error=broken).write("a", "text")


def test_on_error_may_log_to_the_same_sink(tmp_path):
    calls = []

    def log_it(error):
        calls.append(error)
        sink.write("about the error", "text")

    sink = FileSink(tmp_path, on_error=log_it)
    sink.write("a", "text")
    assert len(calls) == 1


def test_stderr_none(tmp_path, monkeypatch):
    monkeypatch.setattr(sys, "stderr", None)
    FileSink(tmp_path).write("a", "text")


@pytest.mark.skipif(not os.path.exists("/dev/full"), reason="needs /dev/full")
def test_full_device():
    errors = []
    signer = LogSigner(KEY)
    FileSink("/dev/full", signer=signer, on_error=errors.append).write("a", "text")
    assert len(errors) == 1 and signer.last_hash == GENESIS
    assert not os.path.exists("/dev/full.lock")


# --- streams -------------------------------------------------------------------------


def test_stream_follows_replaced_stdout(monkeypatch):
    sink = StreamSink()
    first, second = io.StringIO(), io.StringIO()
    monkeypatch.setattr(sys, "stdout", first)
    sink.write("a", "text")
    monkeypatch.setattr(sys, "stdout", second)
    sink.write("b", "text")
    assert (first.getvalue(), second.getvalue()) == ("a\n", "b\n")


def test_stdout_none(monkeypatch, capsys):
    monkeypatch.setattr(sys, "stdout", None)
    signer = LogSigner(KEY)
    StreamSink(signer=signer).write("a", "text")
    assert signer.last_hash == GENESIS
    assert capsys.readouterr().err == ""


@pytest.mark.parametrize("error", [ValueError, BrokenPipeError])
def test_broken_stream(error):
    class Broken(io.StringIO):
        def write(self, text):
            raise error()

    errors = []
    signer = LogSigner(KEY)
    StreamSink(Broken(), signer, errors.append).write("a", "text")
    assert [type(e) for e in errors] == [error]
    assert signer.last_hash == GENESIS


def test_closed_stream(capsys):
    stream = io.StringIO()
    stream.close()
    StreamSink(stream).write("a", "text")
    assert "cannot write log" in capsys.readouterr().err


def test_narrow_console_gets_escapes():
    raw = io.BytesIO()
    stream = io.TextIOWrapper(raw, encoding="ascii", newline="")
    StreamSink(stream, LogSigner(KEY)).write("└─ é", "text")
    [(message, digest)] = parse_signed_logs(raw.getvalue().decode("ascii"))
    assert message == "\\u2514\\u2500 \\xe9"
    assert LogSigner(KEY).sign(message) == digest


# --- finalisation, nested calls, flush, large tails ----------------------------------


@pytest.mark.parametrize("options", [{}, {"signer": LogSigner(KEY)}])
def test_write_after_finalisation_leaves_other_files_alone(tmp_path, log, options):
    sink = FileSink(log, **options)
    sink.write("a", "text")
    sink.__del__()
    with (tmp_path / "one").open("w+") as one, (tmp_path / "two").open("w+") as two:
        one.write("mine")  # these two reuse the numbers the sink had
        sink.write("b", "text")
        for stream, expected in ((one, "mine"), (two, "")):
            stream.seek(0)
            assert stream.read() == expected
    assert "b\n" in log.read_text(encoding="utf-8")


def within(seconds, function):
    """Run in a thread, so that a deadlock fails the test instead of hanging it."""
    worker = threading.Thread(target=function, daemon=True)
    worker.start()
    worker.join(seconds)
    assert not worker.is_alive(), "deadlock"


def log_during_write(monkeypatch, action):
    """Call action once, from inside the next os.write of the current write."""
    real_write = os.write
    pending = [action]

    def write(fd, data):
        if pending:
            pending.pop()()
        return real_write(fd, data)

    monkeypatch.setattr(os, "write", write)


@pytest.mark.parametrize("same_sink", [False, True])
def test_nested_call_is_written_next(log, monkeypatch, same_sink):
    errors = []
    first = signed(log, on_error=errors.append)
    second = first if same_sink else signed(log, on_error=errors.append)
    log_during_write(monkeypatch, lambda: second.write("nested", "text"))
    within(10, lambda: first.write("outer", "text"))
    assert messages(log) == ["outer", "nested"]
    assert errors == []
    check([log], 2)


def test_opposite_lock_orders_do_not_deadlock(tmp_path, monkeypatch):
    one, two = tmp_path / "one", tmp_path / "two"
    sinks = [signed(one), signed(two)]
    others = [signed(two), signed(one)]
    inside = threading.Barrier(2)
    seen = threading.local()
    real_write = os.write

    def write(fd, data):
        number = getattr(seen, "number", None)
        if number is not None:
            seen.number = None
            inside.wait(10)  # both threads now hold their first file
            others[number].write(f"nested {number}", "text")
        return real_write(fd, data)

    monkeypatch.setattr(os, "write", write)

    def work(number):
        seen.number = number
        sinks[number].write(f"outer {number}", "text")

    workers = [threading.Thread(target=work, args=(n,), daemon=True) for n in range(2)]
    for worker in workers:
        worker.start()
    for worker in workers:
        worker.join(10)
    assert not any(worker.is_alive() for worker in workers)
    check([one], 2)
    check([two], 2)


def test_nested_calls_are_bounded():
    errors = []

    class Echo(io.StringIO):
        def write(self, text):
            sink.write("echo", "text")
            return super().write(text)

    stream = Echo()
    sink = StreamSink(stream, on_error=errors.append)
    sink.write("first", "text")
    assert stream.getvalue() == "first\n" + "echo\n" * 100
    assert [str(e) for e in errors] == ["1 nested log calls dropped"]
    sink.write("again", "text")  # the thread is not left in the writing state
    assert "again" in stream.getvalue()


def test_entry_logged_by_an_exiting_handler_is_kept(log, monkeypatch):
    sink = signed(log)

    def handler():
        sink.write("terminating", "text")
        raise SystemExit

    log_during_write(monkeypatch, handler)
    with pytest.raises(SystemExit):
        sink.write("interrupted", "text")
    sink.write("after", "text")
    assert messages(log) == ["terminating", "after"]
    check([log], 2)


def test_close_during_write_waits(log, monkeypatch):
    errors = []
    sink = signed(log, on_error=errors.append)
    log_during_write(monkeypatch, sink.close)
    sink.write("a", "text")
    assert errors == []
    check([log], 1)


def test_failed_flush_keeps_the_chain():
    class Flaky(io.StringIO):
        flushes = 0

        def flush(self):
            self.flushes += 1
            if self.flushes == 2:
                raise BlockingIOError("EAGAIN")

    errors = []
    stream = Flaky()
    sink = StreamSink(stream, LogSigner(KEY), errors.append)
    for message in "abc":
        sink.write(message, "text")
    pairs = parse_signed_logs(stream.getvalue())
    signer = LogSigner(KEY)
    assert [signer.sign(m) for m, _ in pairs] == [d for _, d in pairs]
    assert [type(e) for e in errors] == [BlockingIOError]


@pytest.mark.parametrize("end", [b"\n", b"", "\u2502".encode()[:1]])
def test_large_unsigned_log_is_sealed(log, end):
    content = b"old unsigned line\n" * 1_000_000 + b"last" + end
    log.write_bytes(content)
    errors = []
    sink = signed(log, on_error=errors.append)
    sink.write("new", "text")
    sink.write("new2", "text")
    assert errors == []
    assert log.read_bytes().startswith(content)
    result = verify_files([log], KEY)
    assert result.ok and result.count == 3 and len(result.recovered) == 1, result


def test_old_log_not_utf8_is_set_aside(log):
    content = "caf\u00e9 cr\u00e8me\n".encode("latin-1")
    for suffix in (".unsigned", ".unsigned.2"):
        log.write_bytes(content)
        errors = []
        signed(log, on_error=errors.append).write("new", "text")
        assert log.with_name("app.log" + suffix).read_bytes() == content
        assert len(errors) == 1 and "moved to" in str(errors[0])
        check([log], 1)
        log.unlink()


def test_damaged_signed_log_is_not_moved(log):
    signed(log).write("a", "text")
    with log.open("ab") as stream:
        stream.write(b"\xff\xfe junk")
    errors = []
    signed(log, on_error=errors.append).write("b", "text")
    assert len(errors) == 1
    assert not log.with_name("app.log.unsigned").exists()
    assert b"\xff\xfe junk\n" in log.read_bytes()
    assert not verify_files([log], KEY).ok
