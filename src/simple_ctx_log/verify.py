"""
Verification of signed log files.

`verify_files` recomputes the hash chain written by `FileSink` and reports the first bad entry.
"""

from __future__ import annotations

import hmac
import os
from collections.abc import Iterator, Sequence
from dataclasses import dataclass
from typing import BinaryIO

from .signer import (
    GENESIS,
    RECOVERED_MARKER,
    Checkpoint,
    CheckpointError,
    LogSigner,
    iter_records,
    read_checkpoint,
)


@dataclass(frozen=True, slots=True)
class EntryLocation:
    """
    Where an entry of a signed log is.

    Attributes:
        index: Position counted over all the files, from 0.
        file: Path of the file, as given.
        line: First line of the entry, from 1.

    Example:
        EntryLocation(index=0, file="app.log", line=1)
    """

    index: int  # 0-based, counted over all the files
    file: str
    line: int  # 1-based first line of the entry


@dataclass(frozen=True, slots=True)
class VerifyResult:
    """
    Outcome of `verify_files`.

    Attributes:
        ok: Whether the chain is intact and matches the checkpoint.
        count: Entries accepted, including the anchor if there is one.
        first_bad: Where verification stopped, or None when no single entry is at fault.
        reason: Human readable summary of the outcome.
        recovered: Accepted entries made of text that was unsigned until a writer recovered it.

    Example:
        result = verify_files(["app.log"])
        if not result.ok:
            print(result.reason, result.first_bad)
    """

    ok: bool
    count: int  # entries accepted, including the anchor if there is one
    first_bad: EntryLocation | None
    reason: str
    # Accepted entries made of text that was unsigned until the writer recovered it.
    recovered: tuple[EntryLocation, ...] = ()


class _InvalidUtf8(Exception):
    """
    A signed file holds bytes that are not UTF-8, which means they were altered.

    Attributes:
        line: Line where decoding failed.
    """

    def __init__(self, line: int) -> None:
        """
        Remember where decoding failed, for the `EntryLocation` of the failure.

        Args:
            line: Line number, from 1.
        """
        self.line = line


def _decoded_lines(stream: BinaryIO) -> Iterator[str]:
    """
    Lines of a file, split on newline only and decoded strictly.

    Args:
        stream: The file, opened in binary mode.

    Yields:
        Each line without its newline.

    Raises:
        _InvalidUtf8: At the first line that cannot be decoded.
    """
    # A binary stream splits on "\n" only; strict decoding refuses altered bytes.
    for number, raw in enumerate(stream, 1):
        try:
            yield raw.removesuffix(b"\n").decode("utf-8")
        except UnicodeDecodeError:
            raise _InvalidUtf8(number) from None


def verify_files(
    paths: Sequence[str | os.PathLike[str]],
    key: bytes | None = None,
    initial: bytes | None = GENESIS,
    checkpoint: str | os.PathLike[str] | None = None,
    strict: bool = False,
) -> VerifyResult:
    """
    Verify the chain over ``paths``, given oldest first.

    With ``initial=None`` the start of the chain is unknown (old backups were deleted):
    the first entry is taken as the anchor and its content is not verified.

    Entries after the checkpoint are accepted, since the writer may have stopped between
    the entry and the checkpoint.

    Entries ending with `RECOVERED_MARKER` are listed in ``recovered``: their text may
    come from a crash or from someone appending to the file.

    Args:
        paths: Log files, oldest first; the chain continues from one to the next.
        key: HMAC key the log was signed with, or None for a plain SHA-256 chain.
        initial: Hash preceding the first entry, or None if unknown.
        checkpoint: Checkpoint file written beside the log, or None.
        strict: Treat recovered entries as a failure.

    Returns:
        The outcome. A broken chain is reported there, not raised.

    Raises:
        OSError: If a file or the checkpoint cannot be read.
        ValueError: If ``key`` is empty or ``initial`` has the wrong length.

    Example:
        result = verify_files(["app.log.1", "app.log"], key=b"secret")
        print(result.ok, result.reason)
    """
    signer = LogSigner(key, GENESIS if initial is None else initial)

    # Read first, so that entries appended during the verification come after it.
    expected: Checkpoint | None = None
    if checkpoint is not None:
        try:
            expected = read_checkpoint(checkpoint, key)
        except CheckpointError as error:
            return VerifyResult(False, 0, None, str(error))

    count = 0
    recovered: list[EntryLocation] = []

    def failure(reason: str, bad: EntryLocation | None = None) -> VerifyResult:
        """
        A failed `VerifyResult` carrying what was accepted before the failure.

        Args:
            reason: What went wrong.
            bad: The entry at fault, if one can be named.

        Returns:
            The result to return.
        """
        return VerifyResult(False, count, bad, reason, tuple(recovered))

    anchored = False
    found: int | None = None  # number of entries up to the checkpointed hash
    if expected is not None and initial is not None:
        if hmac.compare_digest(expected.last_hash, signer.last_hash):
            found = 0

    for path in paths:
        name = os.fspath(path)
        with open(path, "rb") as stream:
            try:
                for message, digest, line in iter_records(_decoded_lines(stream)):
                    here = EntryLocation(count, name, line)
                    if digest is None:
                        return failure("unsigned text after the last hash", here)
                    if initial is None and not anchored:
                        signer.last_hash = bytes.fromhex(digest)
                        anchored = True
                    elif not hmac.compare_digest(signer.sign(message), digest):
                        return failure("hash mismatch", here)
                    count += 1
                    if message.rpartition("\n")[2] == RECOVERED_MARKER:
                        recovered.append(here)
                    if expected is not None and hmac.compare_digest(
                        signer.last_hash, expected.last_hash
                    ):
                        found = count
            except _InvalidUtf8 as error:
                return failure("invalid UTF-8", EntryLocation(count, name, error.line))

    reason = f"{count} entries verified" if count else "no entries"
    if anchored:
        reason = f"{count - 1} entries verified after the first, taken as anchor and not verified"
    if expected is not None:
        if found is None:
            return failure("checkpointed hash not found: entries are missing")
        # A partial chain does not know how many entries came before it.
        if initial is not None and found < expected.count:
            return failure(f"checkpoint counts {expected.count} entries, the chain has {found}")
        if count > found:
            reason += f"; {count - found} written after the checkpoint"
    if recovered:
        reason += f"; {len(recovered)} recovered from unsigned text"
        if strict:
            return failure(reason, recovered[0])
    return VerifyResult(True, count, None, reason, tuple(recovered))
