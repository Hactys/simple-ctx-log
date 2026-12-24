"""
Where signed entries end up: a log file (`FileSink`) or a stream (`StreamSink`).

A write goes through `_run`, which queues it if the same thread is already writing, so that
no thread ever waits for a lock while it holds one.

Attributes:
    _MAX_NESTED: Entries logged while writing one; bounds a stream that logs its own writes.
    _CHUNK: Bytes read at a time when sealing unsigned text.
    _LOCK_TIMEOUT: Seconds to wait for the lock on Windows, which has no blocking lock without a short timeout.
    _O_BINARY: Flag that stops Windows from translating newlines; 0 elsewhere.
    ErrorHandler: Signature of ``on_error``.
    _ADVISORY_LOCKS: Whether the log itself may be locked: only where locks are advisory.
    _WINDOWS: Appends of several processes can overwrite each other, and an open file cannot be renamed.
    fcntl: The POSIX locking module, None where it does not exist.
    _writing: The queue of each thread that is inside a write; the only shared state.
"""

from __future__ import annotations

import codecs
import os
import stat
import sys
import threading
import time
from collections import deque
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from itertools import chain
from typing import TextIO

from .signer import (
    RECOVERED_MARKER,
    CheckpointError,
    LogSigner,
    attach_hash,
    iter_records,
    read_checkpoint,
    read_last_hash,
    unsigned_tail_offset,
    write_checkpoint,
)

_MAX_NESTED = 100  # entries logged while writing one; bounds a stream that logs its writes
_CHUNK = 1 << 16
_LOCK_TIMEOUT = 30.0  # only for Windows, which has no blocking lock without a short timeout
_O_BINARY = getattr(os, "O_BINARY", 0)
_WINDOWS = os.name == "nt"

ErrorHandler = Callable[[Exception], None]

# Tested through sys.platform so that type checkers follow the right branch.
if sys.platform == "win32":
    import msvcrt

    _ADVISORY_LOCKS = False  # Windows locks are mandatory: never lock the log itself

    def _lock(fd: int) -> None:
        """
        Take an exclusive lock on a descriptor, blocking until it is free.

        Where neither ``fcntl`` nor ``msvcrt`` exists, only threads are serialised.

        Args:
            fd: Descriptor of the lock file.
        """
        deadline = time.monotonic() + _LOCK_TIMEOUT
        while True:
            os.lseek(fd, 0, os.SEEK_SET)
            try:
                msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)
                return
            except OSError:
                if time.monotonic() > deadline:
                    raise
                time.sleep(0.001)

    def _unlock(fd: int) -> None:
        """
        Release the lock taken by `_lock`.

        Args:
            fd: The same descriptor.
        """
        os.lseek(fd, 0, os.SEEK_SET)
        msvcrt.locking(fd, msvcrt.LK_UNLCK, 1)

else:
    try:
        import fcntl
    except ImportError:  # no locking on this platform: only threads are serialised
        fcntl = None  # type: ignore[assignment]

    _ADVISORY_LOCKS = fcntl is not None

    def _lock(fd: int) -> None:
        """
        Take an exclusive lock on a descriptor, blocking until it is free.

        Where neither ``fcntl`` nor ``msvcrt`` exists, only threads are serialised.

        Args:
            fd: Descriptor of the lock file.
        """
        if fcntl is not None:
            fcntl.flock(fd, fcntl.LOCK_EX)

    def _unlock(fd: int) -> None:
        """
        Release the lock taken by `_lock`.

        Args:
            fd: The same descriptor.
        """
        if fcntl is not None:
            fcntl.flock(fd, fcntl.LOCK_UN)


class _Queue:
    """
    What one thread has to write, including what gets logged while it is writing.

    Attributes:
        pid: Process that created the queue, so that a forked child does not use it.
        items: Pending writes as (sink, text, format); a text of None means close.
        nested: Number of writes queued while another was running.
        dropped: Writes refused per sink because the limit was reached.
        errors: Errors per sink, reported after the queue is emptied.
    """

    def __init__(self) -> None:
        """Create an empty queue owned by the current process."""
        self.pid = os.getpid()
        self.items: deque[tuple[_Sink, str | None, str]] = deque()  # text None: close
        self.nested = 0
        self.dropped: dict[_Sink, int] = {}
        self.errors: list[tuple[_Sink, list[Exception]]] = []


# The one piece of shared state: the queue of each thread that is inside a write. A nested
# call (signal handler, __del__, a stream that logs) is queued instead of run, so a thread
# never waits for a lock while it holds one, whatever the sinks and files involved.
_writing = threading.local()


def _active_queue() -> _Queue | None:
    """
    The queue of the write this thread is inside, ignoring one inherited through ``fork``.

    Returns:
        The queue, or None when the thread is not writing.
    """
    queue: _Queue | None = getattr(_writing, "queue", None)
    # After a fork from inside a write, the child must not queue behind its parent.
    return queue if queue is not None and queue.pid == os.getpid() else None


def _drain(queue: _Queue) -> None:
    """
    Run every queued write, collecting errors instead of raising them.

    Args:
        queue: The queue of the current thread.
    """
    while queue.items:  # looked at again: a signal may arrive just before the reset
        _writing.queue = queue
        try:
            while queue.items:
                sink, text, fmt = queue.items.popleft()
                errors: list[Exception] = []
                try:
                    if text is None:
                        sink._close_now()
                    else:
                        sink._write_now(text, fmt, errors)
                except Exception as error:
                    errors.append(error)
                if errors:
                    queue.errors.append((sink, errors))
        finally:
            _writing.queue = None


def _run(sink: _Sink, text: str | None, fmt: str) -> None:
    """
    Write or close now, or queue the request if this thread is already writing.

    Errors are reported once the queue is empty, when no lock is held.

    Args:
        sink: Target of the request.
        text: Entry to write, or None to close the sink.
        fmt: Format of the entry, "text" or "json".
    """
    queue = _active_queue()
    if queue is not None:
        if text is None or queue.nested < _MAX_NESTED:
            queue.nested += text is not None
            queue.items.append((sink, text, fmt))
        else:
            queue.dropped[sink] = queue.dropped.get(sink, 0) + 1
        return
    queue = _Queue()
    queue.items.append((sink, text, fmt))
    try:
        _drain(queue)
    except BaseException:
        _drain(queue)  # what a signal handler logged before raising SystemExit
        raise
    for failed, errors in queue.errors:  # no lock is held: on_error may log
        failed._report(errors)
    for full, count in queue.dropped.items():
        full._report([RuntimeError(f"{count} nested log calls dropped")])


class _Sink:
    """
    Common part of the sinks: queuing, per-process thread lock and error reporting.

    Attributes:
        _signer: Chain of this destination, or None when unsigned.
        _on_error: User callback for write errors, or None.
        _warned: Whether the single warning on stderr was already printed.
        _reporting: Per-thread flag preventing an ``on_error`` that logs from recursing.
        _locks: One lock per process id.
    """

    def __init__(self, signer: LogSigner | None, on_error: ErrorHandler | None) -> None:
        """
        Keep the signer and the error callback.

        Args:
            signer: Chain of this destination, or None.
            on_error: Receives write errors, or None for one warning on stderr.
        """
        self._signer = signer
        self._on_error = on_error
        self._warned = False
        self._reporting = threading.local()
        self._locks: dict[int, threading.RLock] = {}

    def write(self, text: str, fmt: str) -> None:
        """
        Write one entry. Never raises ``Exception``: errors are reported through `_report`.

        Args:
            text: The rendered entry, without hash.
            fmt: "text" or "json", which decides how the hash is attached.
        """
        _run(self, text, fmt)

    def _write_now(self, text: str, fmt: str, errors: list[Exception]) -> None:
        """
        Do the write itself; implemented by each sink.

        Args:
            text: The rendered entry.
            fmt: Its format.
            errors: Receives errors that do not stop the write.

        Raises:
            NotImplementedError: In this base class.
        """
        raise NotImplementedError

    def _close_now(self) -> None:
        """
        Release resources; implemented by sinks that hold any.

        Raises:
            NotImplementedError: In this base class.
        """
        raise NotImplementedError

    def _thread_lock(self) -> threading.RLock:
        """
        The thread lock of this process: one inherited through ``fork`` may be held by a thread that no longer exists.

        Returns:
            A reentrant lock.
        """
        # One lock per process: a lock inherited through fork may be held by a thread
        # that does not exist in the child. setdefault is atomic.
        pid = os.getpid()
        lock = self._locks.get(pid)
        if lock is None:
            lock = self._locks.setdefault(pid, threading.RLock())
        return lock

    def _report(self, errors: list[Exception]) -> None:
        """
        Give errors to ``on_error``, or print one warning per sink. Called without the lock, so that ``on_error`` may log.

        Args:
            errors: What went wrong.
        """
        if not errors or getattr(self._reporting, "active", False):
            return
        self._reporting.active = True
        try:
            for error in errors:
                try:
                    if self._on_error is not None:
                        self._on_error(error)
                    elif not self._warned:
                        self._warned = True
                        if sys.stderr is not None:
                            sys.stderr.write(
                                f"simple_ctx_log: cannot write log "
                                f"({type(error).__name__}: {error}); "
                                "further errors are not shown\n"
                            )
                except Exception:
                    pass
        finally:
            self._reporting.active = False


class FileSink(_Sink):
    """
    Appends entries to a file, optionally signed and rotated.

    With a signer or rotation, threads, sinks and processes using the same path are
    serialised with an advisory lock on ``<path>.lock``, a file left next to the log, so
    the order in the file is the order of the chain. Without either, no lock is taken and
    no such file is created: each entry is appended with one ``os.write``. All the writers
    of one file should be configured alike.

    A sink with a signer resumes the chain found in the file, or in ``<path>.1`` if the file has none.

    Unsigned text after the last hash (a write cut short by a crash) is neither deleted
    nor merged with the next entry: it is signed as an entry of its own, ending with
    `RECOVERED_MARKER`. The marker means that this text was not vouched for when it was
    written: it may also have been appended by someone else.

    Such text that is not UTF-8 cannot be sealed: see `_give_up_sealing`. Verifying a
    sealed text needs as much memory as its size.

    A call made while this thread is already writing (signal handler, ``__del__``) is
    written right after the current entry.

    ``checkpoint_file`` is rewritten after every entry. Each rewrite calls ``fsync``,
    which can cost milliseconds per entry. A checkpoint that cannot be trusted, or whose
    hash is no longer in the log, is reported and left untouched.

    Nothing is raised by ``write``: errors go to ``on_error``, or to one warning on stderr.

    Attributes:
        _path: Absolute path of the log file.
        _lock_path: Path of the lock file.
        _checkpoint: Absolute path of the checkpoint, or None.
        _max_bytes: Rotation size, 0 for never.
        _backup_count: Rotated files kept.
        _needs_lock: Whether writers must be serialised across processes.
        _locked: Whether the current write holds the file lock; only then may a failed write be truncated away.
        _pid: Process that opened the descriptors.
        _fd: Descriptor of the log, or None when closed.
        _lock_fd: Descriptor of the lock file, or None when closed.
        _stamp: What the file looked like after our last write; None means "read it again".
        _needs_newline: Whether the file ends in the middle of a line.
        _count: Entries in the chain for the checkpoint; None keeps off the checkpoint.

    Example:
        sink = FileSink("app.log", signer=LogSigner(b"secret"))
        sink.write("user created", "text")
        sink.close()
    """

    def __init__(
        self,
        path: str | os.PathLike[str],
        max_bytes: int = 0,
        backup_count: int = 0,
        signer: LogSigner | None = None,
        checkpoint_file: str | os.PathLike[str] | None = None,
        on_error: ErrorHandler | None = None,
    ) -> None:
        """
        Keep the settings; the file is opened by the first write.

        Args:
            path: The log file.
            max_bytes: Rotate at this size, 0 for never.
            backup_count: Rotated files kept.
            signer: Signs each entry, or None.
            checkpoint_file: Checkpoint rewritten after each entry, or None.
            on_error: Receives write errors, or None for one warning on stderr.

        Raises:
            ValueError: If rotation has no backup, or a checkpoint has no signer.
        """
        if max_bytes > 0 and backup_count <= 0:
            raise ValueError("max_bytes needs a backup_count of at least 1")
        if checkpoint_file is not None and signer is None:
            raise ValueError("checkpoint_file needs a signer")
        super().__init__(signer, on_error)
        self._path = os.path.abspath(os.fspath(path))
        self._lock_path = self._path + ".lock"
        self._checkpoint = (
            None if checkpoint_file is None else os.path.abspath(os.fspath(checkpoint_file))
        )
        self._max_bytes = max_bytes
        self._backup_count = backup_count
        # Windows emulates O_APPEND with a seek and a write: not atomic between processes.
        self._needs_lock = signer is not None or max_bytes > 0 or _WINDOWS
        self._locked = False  # only then may a failed write be truncated away
        self._pid = os.getpid()
        self._fd: int | None = None
        self._lock_fd: int | None = None
        # What the file looked like after our last write; None means "read it again".
        self._stamp: tuple[int, int, int, int] | None = None
        self._needs_newline = False
        self._count: int | None = None  # entries in the chain; None: keep off the checkpoint

    def close(self) -> None:
        """
        Release the files. A later write opens them again.

        Example:
            sink = FileSink("app.log")
            sink.close()
        """
        _run(self, None, "")

    def _write_now(self, text: str, fmt: str, errors: list[Exception]) -> None:
        """
        Write under the thread lock and, when needed, the file lock.

        Args:
            text: The rendered entry.
            fmt: Its format.
            errors: Receives errors that do not stop the write.
        """
        with self._thread_lock():
            self._forget_parent_files()
            with self._file_lock():
                try:
                    self._write_locked(text, fmt, errors)
                finally:
                    if _WINDOWS and self._max_bytes > 0:
                        # Another process could not rotate a file that we keep open.
                        stamp = self._stamp
                        self._close_log()
                        self._stamp = stamp

    def _close_now(self) -> None:
        """Close the descriptors under the thread lock."""
        with self._thread_lock():
            self._close_log()
            self._close_lock()

    def __del__(self) -> None:
        """Close the descriptors of a sink that was not closed, without ever raising."""
        # The attributes are cleared before closing: the sink may still be used after this
        # (resurrection, cycles), and the numbers then belong to other files.
        for close in (self._close_log, self._close_lock):
            try:
                close()
            except (OSError, AttributeError):  # AttributeError: __init__ raised
                pass

    # --- files and locking -------------------------------------------------------------

    def _forget_parent_files(self) -> None:
        """
        Reopen after ``fork``: a lock belongs to the open file, which parent and child would otherwise share.
        """
        # An flock belongs to the open file, which fork shares with the parent: the child
        # must open its own, or the two would not exclude each other.
        pid = os.getpid()
        if pid != self._pid:
            self._pid = pid
            self._close_log()
            self._close_lock()

    def _close_log(self) -> None:
        """Close the log descriptor if open, and forget what the file looked like."""
        fd, self._fd = self._fd, None
        self._stamp = None
        if fd is not None:
            os.close(fd)

    def _close_lock(self) -> None:
        """Close the lock file descriptor if open."""
        fd, self._lock_fd = self._lock_fd, None
        if fd is not None:
            os.close(fd)

    @contextmanager
    def _file_lock(self) -> Iterator[None]:
        """
        Hold the inter-process lock for one write, when one is needed and possible.

        Devices and pipes are not locked. If the lock file cannot be created, the log itself is
        locked where locks are advisory.

        Yields:
            Nothing; `_locked` tells whether a lock is held.
        """
        try:
            special = not stat.S_ISREG(os.stat(self._path).st_mode)
        except OSError:
            special = False
        # A device or a pipe has nothing to lock, and must not get a file next to it.
        self._locked = False
        if special or not self._needs_lock:
            yield
            return

        while True:
            if self._lock_fd is None:
                try:
                    self._lock_fd = self._open_lock()
                except OSError:
                    break
            fd = self._lock_fd
            _lock(fd)
            if _is_file(fd, self._lock_path):
                break
            self._close_lock()  # the lock file was removed: others lock a new one

        if self._lock_fd is not None:
            fd = self._lock_fd
            self._locked = True
            try:
                yield
            finally:
                _unlock(fd)
            return

        # The lock file cannot be created: lock the log itself where locks are advisory.
        self._open_log()
        assert self._fd is not None
        fd = self._fd
        if _ADVISORY_LOCKS:
            _lock(fd)
            self._locked = True
        try:
            yield
        finally:
            if _ADVISORY_LOCKS and self._fd == fd:
                _unlock(fd)

    def _open_lock(self) -> int:
        """
        Open or create the lock file, read-only if that is all another user's file allows.

        Returns:
            The descriptor.

        Raises:
            OSError: If it can be neither created nor opened.
        """
        try:
            return os.open(self._lock_path, os.O_RDWR | os.O_CREAT, 0o666)
        except PermissionError:
            return os.open(self._lock_path, os.O_RDONLY)

    def _open_log(self) -> None:
        """
        Make sure the descriptor is the file now found at the path, so that an external rotation is followed.

        Raises:
            OSError: If the file cannot be opened.
        """
        if self._fd is not None and not _is_file(self._fd, self._path):
            self._close_log()
        if self._fd is None:
            flags = os.O_APPEND | os.O_CREAT | _O_BINARY
            try:
                self._fd = os.open(self._path, os.O_RDWR | flags, 0o666)
            except PermissionError:
                self._fd = os.open(self._path, os.O_WRONLY | flags, 0o666)

    # --- writing -----------------------------------------------------------------------

    def _write_locked(self, text: str, fmt: str, errors: list[Exception]) -> None:
        """
        Catch up with the file, rotate if needed, sign and append. The chain does not advance if the write fails.

        Args:
            text: The rendered entry.
            fmt: Its format.
            errors: Receives errors that do not stop the write.
        """
        self._open_log()
        assert self._fd is not None
        info = os.fstat(self._fd)
        regular = stat.S_ISREG(info.st_mode)
        # Without a lock, a change may be another process in the middle of its write.
        if regular and (
            self._stamp is None or (self._needs_lock and _stamp(info) != self._stamp)
        ):
            self._resume(info.st_size, errors)
            info = os.fstat(self._fd)

        signer = self._signer
        previous = None if signer is None else signer.last_hash
        try:
            data = self._encode(text, fmt)
            if (
                regular
                and self._max_bytes > 0
                and info.st_size > 0
                and info.st_size + len(data) >= self._max_bytes
            ):
                info = self._rotate(info, errors)
            if self._needs_newline:
                data = b"\n" + data
            self._append(data, info.st_size if regular else None)
        except BaseException:
            if signer is not None and previous is not None:
                signer.last_hash = previous
            raise
        self._needs_newline = False
        self._advance(errors)

    def _encode(self, text: str, fmt: str) -> bytes:
        """
        The bytes to append. The signature covers exactly what the file will hold, escaped surrogates included.

        Args:
            text: The rendered entry.
            fmt: Its format.

        Returns:
            The entry, signed if there is a signer, with its final newline.
        """
        # Sign exactly what the file will hold, lone surrogates included.
        text = text.encode("utf-8", "backslashreplace").decode("utf-8")
        if self._signer is not None:
            text = attach_hash(text, self._signer.sign(text), fmt)
        return (text + "\n").encode("utf-8")

    def _append(self, data: bytes, size: int | None) -> None:
        """
        Write all the bytes; on failure remove the partial write, if the lock guarantees it is ours.

        Args:
            data: Bytes to append.
            size: Size of the file before the write, None if it cannot be truncated.

        Raises:
            OSError: If the write fails.
        """
        assert self._fd is not None
        try:
            view = memoryview(data)
            while view:
                view = view[os.write(self._fd, view) :]
        except BaseException:
            self._stamp = None
            # Without the lock, others may have appended since `size` was read.
            if size is not None and self._locked:
                try:
                    os.ftruncate(self._fd, size)
                except OSError:
                    pass  # the next write seals what is left
            raise
        self._stamp = _stamp(os.fstat(self._fd))

    def _advance(self, errors: list[Exception]) -> None:
        """
        Count the entry just written and rewrite the checkpoint.

        Args:
            errors: Receives a checkpoint write error.
        """
        if self._checkpoint is None or self._count is None:
            return
        assert self._signer is not None
        self._count += 1
        try:
            write_checkpoint(
                self._checkpoint, self._count, self._signer.last_hash, self._signer.key
            )
        except Exception as error:
            errors.append(error)

    def _rotate(self, info: os.stat_result, errors: list[Exception]) -> os.stat_result:
        """
        Shift ``path.1`` to ``path.2`` and so on, and start a new file. The chain continues over it.

        Args:
            info: Status of the current file.
            errors: Receives rotation errors; writing then continues in the current file.

        Returns:
            Status of the file to write to.
        """
        if self._lock_fd is None:  # no lock file: the directory is not writable anyway
            errors.append(OSError(f"cannot rotate {self._path}: no lock file"))
            return info
        self._close_log()  # Windows cannot rename an open file
        try:
            for number in range(self._backup_count - 1, 0, -1):
                source = f"{self._path}.{number}"
                if os.path.exists(source):
                    os.replace(source, f"{self._path}.{number + 1}")
            os.replace(self._path, f"{self._path}.1")
            self._needs_newline = False
        except OSError as error:
            errors.append(error)  # keep writing to the current file
        self._open_log()
        assert self._fd is not None
        info = os.fstat(self._fd)
        self._stamp = _stamp(info)
        return info

    # --- resuming ----------------------------------------------------------------------

    def _resume(self, size: int, errors: list[Exception]) -> None:
        """
        Catch up with a file that we did not leave in this state.

        Args:
            size: Current size of the file.
            errors: Receives checkpoint and sealing errors.
        """
        self._needs_newline = self._ends_mid_line(size)
        signer = self._signer
        if signer is None:
            return
        found = read_last_hash(self._path)
        if found is None:  # just rotated: the chain is in the previous file
            found = read_last_hash(self._path + ".1")
        if found is not None:
            signer.last_hash = found
        if self._checkpoint is not None:
            self._count = self._resume_count(found, errors)
        if size > 0:
            self._seal_tail(size, errors)

    def _ends_mid_line(self, size: int) -> bool:
        """
        Whether the file ends without a newline, waiting out a write in progress when no lock is held.

        Args:
            size: Current size of the file.

        Returns:
            True if the next entry needs a newline first.
        """
        assert self._fd is not None
        for _ in range(100):
            if size == 0 or _last_byte(self._path, size) == b"\n":
                return False
            if self._locked:
                break
            # Without the lock this may be a write in progress: a leftover does not grow.
            time.sleep(0.01)
            previous, size = size, os.fstat(self._fd).st_size
            if size == previous:
                break
        return True

    def _resume_count(self, last: bytes | None, errors: list[Exception]) -> int | None:
        """
        Recover the number of entries in the chain, from the checkpoint or by counting the files.

        Args:
            last: Last hash found in the log, or None.
            errors: Receives an untrustworthy checkpoint.

        Returns:
            The count, or None if the checkpoint must be left untouched.
        """
        assert self._checkpoint is not None and self._signer is not None
        try:
            checkpoint = read_checkpoint(self._checkpoint, self._signer.key)
        except FileNotFoundError:
            return sum(len(digests) for digests in self._digests_newest_first())
        except (OSError, CheckpointError) as error:
            errors.append(error)
            return None
        if checkpoint.last_hash == last:
            return checkpoint.count

        wanted = checkpoint.last_hash.hex()
        after = 0
        for digests in self._digests_newest_first():
            if wanted in digests:
                return checkpoint.count + after + digests[::-1].index(wanted)
            after += len(digests)
        if checkpoint.count == 0:
            return after
        errors.append(
            CheckpointError("checkpointed hash not found in the log; checkpoint left untouched")
        )
        return None

    def _digests_newest_first(self) -> Iterator[list[str]]:
        """
        Hashes of the log and its backups, one list per file, so that counting stops as early as possible.

        Yields:
            The digests of one file in order, the current file first.
        """
        path, number = self._path, 0
        while os.path.exists(path):
            with open(path, "rb") as stream:
                lines = (raw.removesuffix(b"\n").decode("utf-8", "replace") for raw in stream)
                yield [digest for _, digest, _ in iter_records(lines) if digest is not None]
            number += 1
            path = f"{self._path}.{number}"

    def _seal_tail(self, size: int, errors: list[Exception]) -> None:
        """
        Sign the text following the last hash, reading it piece by piece.

        Args:
            size: Current size of the file.
            errors: Receives the reason when the text cannot be sealed.
        """
        signer = self._signer
        assert signer is not None
        start = unsigned_tail_offset(self._path)
        if start >= size:
            return
        newline = b"" if _last_byte(self._path, size) == b"\n" else b"\n"
        end = size if newline else size - 1  # the signed text stops before the newline
        padding = _check_utf8(self._path, start, end)
        if padding is None:
            self._give_up_sealing(errors)
            return
        previous = signer.last_hash
        try:
            marker = b"\n" + RECOVERED_MARKER.encode("utf-8")
            digest = signer.sign_chunks(
                chain(_read_range(self._path, start, end), (padding, marker))
            )
            seal = attach_hash(RECOVERED_MARKER, digest, "text") + "\n"
            self._append(padding + newline + seal.encode("utf-8"), size)
        except BaseException:
            signer.last_hash = previous
            raise
        self._needs_newline = False
        if self._count is not None:
            self._count += 1

    def _give_up_sealing(self, errors: list[Exception]) -> None:
        """
        Deal with unsigned text that is not UTF-8, which `verify_files` cannot accept.

        A file with no signed entry (an old log in another encoding) is renamed to
        ``<path>.unsigned``, unchanged, so that the new file verifies. A file that also
        holds signed entries stays where it is: it may be evidence of damage.

        Args:
            errors: Receives what was done or what could not be done.
        """
        if self._lock_fd is None or read_last_hash(self._path) is not None:
            errors.append(ValueError(f"unsigned text in {self._path} is not UTF-8"))
            return
        target, number = f"{self._path}.unsigned", 1
        while os.path.exists(target):
            number += 1
            target = f"{self._path}.unsigned.{number}"
        self._close_log()  # Windows cannot rename an open file
        os.replace(self._path, target)
        self._open_log()
        self._needs_newline = False
        errors.append(ValueError(f"{self._path} is not UTF-8: moved to {target}"))


class StreamSink(_Sink):
    """
    Writes entries to a stream, by default whatever ``sys.stdout`` is at each write.

    Nothing is raised by ``write``. Without a stream (``sys.stdout`` is None, as under
    pythonw) the entry is discarded silently.

    Attributes:
        _stream: The stream, or None for the current ``sys.stdout``.

    Example:
        StreamSink().write("hello", "text")
    """

    def __init__(
        self,
        stream: TextIO | None = None,
        signer: LogSigner | None = None,
        on_error: ErrorHandler | None = None,
    ) -> None:
        """
        Keep the stream; it is never closed here.

        Args:
            stream: Where to write; None for ``sys.stdout``.
            signer: Signs each entry, or None.
            on_error: Receives write errors, or None for one warning on stderr.
        """
        super().__init__(signer, on_error)
        self._stream = stream

    def _write_now(self, text: str, fmt: str, errors: list[Exception]) -> None:
        """
        Write under the thread lock.

        Args:
            text: The rendered entry.
            fmt: Its format.
            errors: Unused: this sink has no non-fatal errors.
        """
        with self._thread_lock():
            self._write_locked(text, fmt)

    def _write_locked(self, text: str, fmt: str) -> None:
        """
        Escape what the stream cannot encode, sign what it will receive, and write.

        Args:
            text: The rendered entry.
            fmt: Its format.
        """
        stream = sys.stdout if self._stream is None else self._stream
        if stream is None:
            return
        # A console that is not UTF-8 gets escapes instead of losing the entry, and the
        # signature covers what it receives.
        encoding = getattr(stream, "encoding", None) or "utf-8"
        text = text.encode(encoding, "backslashreplace").decode(encoding)
        signer = self._signer
        previous = None if signer is None else signer.last_hash
        try:
            if signer is not None:
                text = attach_hash(text, signer.sign(text), fmt)
            stream.write(text + "\n")
        except BaseException:
            if signer is not None and previous is not None:
                signer.last_hash = previous
            raise
        stream.flush()  # outside: the stream has the entry, so the chain has moved


def _stamp(info: os.stat_result) -> tuple[int, int, int, int]:
    """
    What identifies a state of a file: if it is unchanged, nobody else wrote to it.

    Args:
        info: Status of the file.

    Returns:
        Device, inode, size and modification time.
    """
    return info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns


def _is_file(fd: int, path: str) -> bool:
    """
    Whether the descriptor is still the file found at the path, which detects deletion and renaming.

    Args:
        fd: Open descriptor.
        path: Expected path.

    Returns:
        False if the path no longer exists or names another file.
    """
    try:
        return os.path.samestat(os.fstat(fd), os.stat(path))
    except FileNotFoundError:
        return False


def _last_byte(path: str, size: int) -> bytes:
    """
    The last byte of a file, assumed to be a newline if the file may not be read.

    Args:
        path: The file.
        size: Its size, greater than 0.

    Returns:
        One byte.
    """
    try:
        with open(path, "rb") as stream:
            stream.seek(size - 1)
            return stream.read(1)
    except PermissionError:
        return b"\n"  # write-only file: nothing can be checked


def _read_range(path: str, start: int, end: int) -> Iterator[bytes]:
    """
    Read a byte range in chunks, so that sealing never holds the whole text.

    Args:
        path: The file.
        start: First offset.
        end: Offset after the last byte.

    Yields:
        Chunks covering the range.

    Raises:
        OSError: If the file shrank meanwhile.
    """
    with open(path, "rb") as stream:
        stream.seek(start)
        while start < end:
            chunk = stream.read(min(_CHUNK, end - start))
            if not chunk:
                raise OSError(f"{path} shrank while being read")
            start += len(chunk)
            yield chunk


def _check_utf8(path: str, start: int, end: int) -> bytes | None:
    """
    What must be appended to this range to make it UTF-8, or None if nothing can.

    Args:
        path: The file.
        start: First offset.
        end: Offset after the last byte.

    Returns:
        Possibly empty padding bytes, or None.
    """
    decoder = codecs.getincrementaldecoder("utf-8")()
    try:
        for chunk in _read_range(path, start, end):
            decoder.decode(chunk)
    except UnicodeDecodeError:
        return None
    return _utf8_padding(decoder.getstate()[0])


def _utf8_padding(data: bytes) -> bytes | None:
    """
    Bytes that complete a character cut short at the end of ``data``.

    Appending them keeps the file readable without touching what is there.

    Args:
        data: The incomplete bytes left by the decoder.

    Returns:
        The padding, or None if the data is invalid in another way.
    """
    padding = b""
    for _ in range(4):
        for byte in (b"", b"\x80", b"\xa0", b"\x90"):
            try:
                (data + padding + byte).decode("utf-8")
                return padding + byte
            except UnicodeDecodeError as error:
                if byte and error.reason == "unexpected end of data":
                    padding += byte
                    break
        else:
            return None
    return None
