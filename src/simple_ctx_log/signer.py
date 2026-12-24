"""
Hash chain for log integrity: signing, the on-disk formats and the checkpoint.

Each hash covers the previous one and the entry text. With a key the hash is HMAC-SHA256;
without one it is plain SHA-256, which detects accidents but not a deliberate rewrite.

A signed entry is followed by a newline in the log file and takes one of two forms:

* text: the entry, then a line ``[hash=<64 hex>]``;
* json: the one-line object with ``"hash": "<64 hex>"`` added as its last key.

Attributes:
    GENESIS: The hash preceding the first entry of a new chain: 32 zero bytes.
    RECOVERED_MARKER: Last line of an entry signing text that was found unsigned, so was never vouched for.
    _TEXT_HASH_LINE: A hash line of the text format.
    _JSON_SIGNED_LINE: A signed JSON line: the object without its end, and the hash.
    _JSON_EMPTY_LINE: A signed JSON object that had no key of its own.
    _LAST_HASH_LINE: Either kind of line carrying a hash, matched on bytes when reading a file backwards.
    _READ_BLOCK: Bytes read at a time from the end of a file.
    _CHECKPOINT_DOMAIN: Prefix of the checkpoint HMAC, so that it can never pass for an entry's.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
import tempfile
from collections.abc import Iterable, Iterator
from typing import NamedTuple

GENESIS: bytes = bytes(hashlib.sha256().digest_size)
# Last line of an entry signing text that was found unsigned, so was never vouched for.
RECOVERED_MARKER = "[recovered: unsigned text above]"

_TEXT_HASH_LINE = re.compile(r"\[hash=([0-9a-f]{64})\]")
_JSON_SIGNED_LINE = re.compile(r'(\{.*), "hash": "([0-9a-f]{64})"\}')
_JSON_EMPTY_LINE = re.compile(r'\{"hash": "([0-9a-f]{64})"\}')
_LAST_HASH_LINE = re.compile(
    rb'\[hash=([0-9a-f]{64})\]|\{(?:.*, )?"hash": "([0-9a-f]{64})"\}'
)
_READ_BLOCK = 8192
_CHECKPOINT_DOMAIN = b"simple_ctx_log:checkpoint:"


class LogSigner:
    """
    Computes the successive hashes of a chain. The same class signs and verifies.

    Not thread-safe: the caller must serialise ``sign`` with the write of the entry.

    Attributes:
        _key: The HMAC key, or None.
        _last_hash: Digest of the last entry signed.

    Example:
        signer = LogSigner(b"secret")
        first = signer.sign("user created")
        second = signer.sign("user deleted")
    """

    def __init__(self, key: bytes | None = None, last_hash: bytes = GENESIS) -> None:
        """
        Start or resume a chain.

        Args:
            key: HMAC-SHA256 key, or None for plain SHA-256.
            last_hash: Digest preceding the next entry.

        Raises:
            ValueError: If the key is empty or ``last_hash`` is not 32 bytes.

        Example:
            signer = LogSigner(b"secret", bytes.fromhex("00" * 32))
        """
        if key is not None:
            key = bytes(memoryview(key))
            if not key:
                raise ValueError("signing key must not be empty")
        self._key = key
        self.last_hash = last_hash

    @property
    def key(self) -> bytes | None:
        """
        The HMAC key, or None.

        Returns:
            The key given at construction.

        Example:
            assert LogSigner().key is None
        """
        return self._key

    @property
    def last_hash(self) -> bytes:
        """
        Digest of the last entry: what the next one will be chained to. Can be set to resume a chain.

        Returns:
            32 bytes.

        Raises:
            ValueError: When set to anything but 32 bytes.

        Example:
            signer = LogSigner()
            signer.last_hash = GENESIS
        """
        return self._last_hash

    @last_hash.setter
    def last_hash(self, value: bytes) -> None:
        """
        Digest of the last entry: what the next one will be chained to. Can be set to resume a chain.

        Returns:
            32 bytes.

        Raises:
            ValueError: When set to anything but 32 bytes.

        Example:
            signer = LogSigner()
            signer.last_hash = GENESIS
        """
        if len(value) != len(GENESIS):
            raise ValueError(f"last_hash must be {len(GENESIS)} bytes")
        self._last_hash = bytes(value)

    def sign_chunks(self, chunks: Iterable[bytes]) -> str:
        """
        Like `sign`, for a text too large to hold, given as pieces of its UTF-8 bytes.

        The chain does not advance if the iteration raises.

        Args:
            chunks: The bytes of the entry, in order.

        Returns:
            The new digest in hexadecimal.

        Example:
            digest = LogSigner().sign_chunks([b"first part, ", b"second part"])
        """
        state: hashlib._Hash | hmac.HMAC
        if self._key is None:
            state = hashlib.sha256(self._last_hash)
        else:
            state = hmac.new(self._key, self._last_hash, hashlib.sha256)
        for chunk in chunks:
            state.update(chunk)
        self._last_hash = state.digest()
        return self._last_hash.hex()

    def sign(self, text: str) -> str:
        """
        Advance the chain with ``text`` and return the hexadecimal digest.

        Args:
            text: The entry exactly as written, without its hash.

        Returns:
            64 hexadecimal characters.

        Example:
            digest = LogSigner(b"secret").sign("user created")
        """
        # backslashreplace matches what the sinks write for lone surrogates.
        data = self._last_hash + text.encode("utf-8", "backslashreplace")
        if self._key is None:
            digest = hashlib.sha256(data).digest()
        else:
            digest = hmac.new(self._key, data, hashlib.sha256).digest()
        self._last_hash = digest
        return digest.hex()


def attach_hash(text: str, digest: str, fmt: str) -> str:
    """
    Return the signed form of ``text``, without the terminating newline.

    Args:
        text: The entry that was signed.
        digest: Its hexadecimal digest.
        fmt: "text" or "json".

    Returns:
        The text to write.

    Raises:
        ValueError: If the format is unknown, or a JSON entry is not a one-line object.

    Example:
        attach_hash('{"a": 1}', "0" * 64, "json")
    """
    if fmt == "text":
        return f"{text}\n[hash={digest}]"
    if fmt == "json":
        if not (text.startswith("{") and text.endswith("}")) or "\n" in text:
            raise ValueError("a json entry must be a one-line object")
        separator = "" if text == "{}" else ", "
        return f'{text[:-1]}{separator}"hash": "{digest}"}}'
    raise ValueError(f"unknown format: {fmt!r}")


def iter_records(lines: Iterable[str]) -> Iterator[tuple[str, str | None, int]]:
    r"""
    Group lines (without their "\n") into ``(message, digest, first_line_number)``.

    Lines left over after the last hash are yielded last, with a digest of None.

    Args:
        lines: Lines of signed output, text and JSON entries possibly mixed.

    Yields:
        One tuple per entry: the exact signed message, its digest, its first line.

    Example:
        for message, digest, line in iter_records(["hello", "[hash=" + "0" * 64 + "]"]):
            print(line, message, digest)
    """
    pending: list[str] = []
    start = 1
    for number, line in enumerate(lines, 1):
        if not pending:
            start = number
            # A JSON record is one whole line, so it is only recognised between records.
            if match := _JSON_SIGNED_LINE.fullmatch(line):
                yield match[1] + "}", match[2], start
                continue
            if match := _JSON_EMPTY_LINE.fullmatch(line):
                yield "{}", match[1], start
                continue
        if match := _TEXT_HASH_LINE.fullmatch(line):
            yield "\n".join(pending), match[1], start
            pending = []
        else:
            pending.append(line)
    if pending:
        yield "\n".join(pending), None, start


def parse_signed_logs(output: str) -> list[tuple[str, str]]:
    r"""
    Parse signed output into ``(exact_signed_message, hash)`` pairs.

    Text and JSON entries may be mixed. Unsigned text after the last hash is ignored here;
    `verify_files` reports it.

    Args:
        output: Signed output, for example captured from stdout.

    Returns:
        The pairs in order.

    Example:
        pairs = parse_signed_logs("hello\n[hash=" + "0" * 64 + "]\n")
        messages = [message for message, _ in pairs]
    """
    lines = output.split("\n")
    if lines[-1] == "":
        lines.pop()
    return [(message, digest) for message, digest, _ in iter_records(lines) if digest is not None]


def recompute_hash_chain(
    messages: list[str], key: bytes | None = None, initial: bytes = GENESIS
) -> list[str]:
    """
    The hashes that ``messages`` should carry, to compare with those of `parse_signed_logs`.

    Args:
        messages: The signed messages, in order.
        key: HMAC key, or None for plain SHA-256.
        initial: Digest preceding the first message.

    Returns:
        One hexadecimal digest per message.

    Raises:
        ValueError: If the key is empty or ``initial`` is not 32 bytes.

    Example:
        hashes = recompute_hash_chain(["user created", "user deleted"], key=b"secret")
    """
    signer = LogSigner(key, initial)
    return [signer.sign(message) for message in messages]


def _lines_from_end(path: str | os.PathLike[str]) -> Iterator[bytes]:
    """
    Read a file backwards line by line, holding only one line and one block at a time.

    Args:
        path: The file.

    Yields:
        Lines without their newline, last one first.

    Raises:
        OSError: If the file cannot be read.
    """
    with open(path, "rb") as stream:
        position = stream.seek(0, os.SEEK_END)
        tail: list[bytes] = []  # pieces of the line that crosses blocks, last piece first
        while position > 0:
            size = min(_READ_BLOCK, position)
            position -= size
            stream.seek(position)
            pieces = stream.read(size).split(b"\n")
            if len(pieces) == 1:
                tail.append(pieces[0])
                continue
            pieces[-1] += b"".join(reversed(tail))
            tail = [pieces[0]]
            yield from reversed(pieces[1:])
        yield b"".join(reversed(tail))


def read_last_hash(path: str | os.PathLike[str]) -> bytes | None:
    """
    Return the last complete hash of a log file, or None if it has none or does not exist.

    Reads backwards from the end. A record cut short after that hash is skipped.

    Args:
        path: The log file.

    Returns:
        The digest as bytes, or None.

    Raises:
        OSError: For I/O errors other than a missing file.

    Example:
        previous = read_last_hash("app.log") or GENESIS
    """
    try:
        for line in _lines_from_end(path):
            if match := _LAST_HASH_LINE.fullmatch(line):
                return bytes.fromhex((match[1] or match[2]).decode("ascii"))
    except FileNotFoundError:
        pass
    return None


def unsigned_tail_offset(path: str | os.PathLike[str]) -> int:
    """
    Return where the text following the last hash line starts, 0 if there is no hash.

    It is the size of the file when nothing follows. Only one line is held at a time.

    Args:
        path: The log file.

    Returns:
        A byte offset.

    Raises:
        OSError: If the file cannot be read.

    Example:
        open("app.log", "a").close()
        start = unsigned_tail_offset("app.log")
    """
    end = os.path.getsize(path)  # of the line being looked at, its newline excluded
    size = end
    for line in _lines_from_end(path):
        if _LAST_HASH_LINE.fullmatch(line):
            return min(end + 1, size)
        end -= len(line) + 1
    return 0


class Checkpoint(NamedTuple):
    """
    What a checkpoint file records.

    Attributes:
        count: Number of entries in the chain.
        last_hash: Digest of the last of them.

    Example:
        Checkpoint(count=0, last_hash=GENESIS)
    """

    count: int  # type: ignore[assignment]  # hides tuple.count, on purpose
    last_hash: bytes


class CheckpointError(ValueError):
    """
    The checkpoint is malformed or does not authenticate.

    Example:
        try:
            read_checkpoint("app.checkpoint", b"secret")
        except (OSError, CheckpointError) as error:
            print(error)
    """


def _checkpoint_mac(key: bytes, count: int, last_hash: str) -> str:
    """
    Authentication code of a checkpoint, bound to its domain so it cannot be swapped with an entry hash.

    Args:
        key: HMAC key.
        count: Number of entries.
        last_hash: Last digest in hexadecimal.

    Returns:
        The code in hexadecimal.
    """
    payload = _CHECKPOINT_DOMAIN + f"{count}:{last_hash}".encode("ascii")
    return hmac.new(key, payload, hashlib.sha256).hexdigest()


def write_checkpoint(
    path: str | os.PathLike[str], count: int, last_hash: bytes, key: bytes | None = None
) -> None:
    """
    Atomically record that the chain holds ``count`` entries and ends with ``last_hash``.

    Kept apart from the log, it reveals the removal of the last entries. Rolling back
    the log and the checkpoint together to an earlier state is not detected.

    Args:
        path: The checkpoint file, replaced atomically.
        count: Number of entries.
        last_hash: Digest of the last entry.
        key: HMAC key authenticating the checkpoint, or None.

    Raises:
        OSError: If it cannot be written; the previous checkpoint is then left in place.

    Example:
        write_checkpoint("app.checkpoint", 0, GENESIS, key=b"secret")
    """
    data: dict[str, object] = {"count": count, "last_hash": last_hash.hex()}
    if key is not None:
        data["hmac"] = _checkpoint_mac(key, count, last_hash.hex())

    target = os.fspath(path)
    descriptor, temporary = tempfile.mkstemp(
        prefix=".checkpoint-", suffix=".tmp", dir=os.path.dirname(target) or "."
    )
    try:
        with os.fdopen(descriptor, "w", encoding="ascii", newline="") as stream:
            stream.write(json.dumps(data) + "\n")
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, target)
    except BaseException:
        try:
            os.unlink(temporary)
        except OSError:
            pass
        raise


def read_checkpoint(path: str | os.PathLike[str], key: bytes | None = None) -> Checkpoint:
    """
    Read and authenticate a checkpoint.

    Args:
        path: The checkpoint file.
        key: The key it was written with, or None.

    Returns:
        The recorded count and digest.

    Raises:
        OSError: If it cannot be read.
        CheckpointError: If it cannot be trusted: malformed, wrong key, or a key on one side only.

    Example:
        write_checkpoint("app.checkpoint", 0, GENESIS)
        assert read_checkpoint("app.checkpoint").count == 0
    """
    with open(path, "rb") as stream:
        raw = stream.read(4096)
    try:
        data = json.loads(raw.decode("ascii"))
        count = data["count"]
        hexadecimal = data["last_hash"]
        mac = data.get("hmac")
        last_hash = bytes.fromhex(hexadecimal)
    except (ValueError, KeyError, TypeError, AttributeError, RecursionError) as error:
        raise CheckpointError("malformed checkpoint") from error
    if type(count) is not int or count < 0 or len(last_hash) != len(GENESIS):
        raise CheckpointError("malformed checkpoint")

    if key is None:
        if mac is not None:
            raise CheckpointError("checkpoint is authenticated but no key was given")
    else:
        if not isinstance(mac, str) or not mac.isascii():
            raise CheckpointError("checkpoint is not authenticated")
        if not hmac.compare_digest(mac, _checkpoint_mac(key, count, hexadecimal)):
            raise CheckpointError("checkpoint authentication failed")
    return Checkpoint(count, last_hash)
