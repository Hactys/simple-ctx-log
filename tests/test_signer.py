import datetime
import hashlib
import hmac
import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

import simple_ctx_log.signer as signer_module
from simple_ctx_log.__main__ import main
from simple_ctx_log._format import JsonFormatter, TextFormatter
from simple_ctx_log._model import LogRecord
from simple_ctx_log.signer import (
    GENESIS,
    RECOVERED_MARKER,
    CheckpointError,
    LogSigner,
    attach_hash,
    parse_signed_logs,
    read_checkpoint,
    read_last_hash,
    recompute_hash_chain,
    write_checkpoint,
    unsigned_tail_offset,
)
from simple_ctx_log.verify import EntryLocation, verify_files

KEY = b"super-secret-key"
KEYS = pytest.mark.parametrize("key", [None, KEY], ids=["keyless", "hmac"])
FORMATS = pytest.mark.parametrize("fmt", ["text", "json"])


def message(word: str, fmt: str) -> str:
    if fmt == "json":
        return json.dumps({"message": word}, ensure_ascii=False)
    return f"[2026-01-01] [INFO]\n└─ message:\n   {word}"


def signed(messages, key=KEY, fmt="text", signer=None) -> list[str]:
    signer = signer or LogSigner(key)
    return [attach_hash(m, signer.sign(m), fmt) + "\n" for m in messages]


def write(path: Path, records) -> Path:
    path.write_bytes("".join(records).encode("utf-8"))
    return path


WORDS = ["one", "two", "three", "four"]


# --- LogSigner ---------------------------------------------------------------


def test_keyless_signing_is_plain_sha256_of_previous_hash_and_text():
    assert LogSigner().sign("x") == hashlib.sha256(GENESIS + b"x").hexdigest()


def test_keyed_signing_is_hmac_sha256():
    assert LogSigner(KEY).sign("x") == hmac.new(KEY, GENESIS + b"x", "sha256").hexdigest()


def test_signer_resumes_from_last_hash():
    first = LogSigner(KEY)
    first.sign("a")
    assert LogSigner(KEY, first.last_hash).sign("b") == first.sign("b")


def test_empty_key_and_bad_hash_length_are_rejected():
    with pytest.raises(ValueError):
        LogSigner(b"")
    with pytest.raises(ValueError):
        LogSigner(last_hash=b"short")
    with pytest.raises(ValueError):
        recompute_hash_chain(["a"], key=b"")


def test_lone_surrogate_is_signed_as_written(tmp_path):
    text = "bad \udcff"
    record = attach_hash(text, LogSigner(KEY).sign(text), "text") + "\n"
    path = tmp_path / "log"
    path.write_bytes(record.encode("utf-8", "backslashreplace"))
    assert verify_files([path], KEY).ok


def test_key_property_is_read_only_and_not_in_repr():
    signer = LogSigner(bytearray(KEY))
    assert signer.key == KEY and type(signer.key) is bytes
    assert LogSigner().key is None
    with pytest.raises(AttributeError):
        signer.key = b"other"  # type: ignore[misc]
    assert "secret" not in repr(signer) + str(signer)


# --- attach_hash / parse_signed_logs -----------------------------------------


@pytest.mark.parametrize(
    "text",
    [
        "",
        "plain",
        "multi\nline\n",
        "carriage\rreturn\r\nand \u2028 é 漢字 \U0001f600",
        "ends with cr\r",
    ],
)
def test_text_round_trip_is_exact(text):
    assert parse_signed_logs(attach_hash(text, "a" * 64, "text") + "\n") == [(text, "a" * 64)]


@pytest.mark.parametrize(
    "text",
    [
        "{}",
        '{"message": "é \u2028 漢"}',
        json.dumps({"message": f'"hash": "{"b" * 64}"}}'}),
        json.dumps({"message": "m", "context": {"a": 1, "hash": "b" * 64}}),
    ],
)
def test_json_round_trip_is_exact(text):
    record = attach_hash(text, "a" * 64, "json")
    assert json.loads(record)["hash"] == "a" * 64
    assert parse_signed_logs(record + "\n") == [(text, "a" * 64)]


@pytest.mark.parametrize("text", ["plain", '{"a":\n1}'])
def test_attach_hash_rejects_non_json_line(text):
    with pytest.raises(ValueError):
        attach_hash(text, "a" * 64, "json")


def test_attach_hash_rejects_unknown_format():
    with pytest.raises(ValueError):
        attach_hash("x", "a" * 64, "xml")


@KEYS
def test_mixed_formats_in_one_file(tmp_path, key):
    signer = LogSigner(key)
    messages = [message("a", "text"), message("b", "json"), message("c", "text")]
    records = [
        signed([m], fmt=fmt, signer=signer)[0]
        for m, fmt in zip(messages, ["text", "json", "text"])
    ]
    path = write(tmp_path / "log", records)
    assert [m for m, _ in parse_signed_logs("".join(records))] == messages
    assert verify_files([path], key).count == 3
    assert verify_files([path], key).ok
    assert read_last_hash(path) == signer.last_hash


# --- tampering ---------------------------------------------------------------


@KEYS
@FORMATS
@pytest.mark.parametrize(
    "tamper, index",
    [
        (lambda r: [r[0], r[1].replace("two", "TWO"), *r[2:]], 1),
        (lambda r: [r[0], *r[2:]], 1),
        (lambda r: r[1:], 0),
        (lambda r: [r[0], signed(["{}"], key=b"x", fmt="json")[0], *r[1:]], 1),
        (lambda r: [r[0], r[2], r[1], r[3]], 1),
        (lambda r: [r[0], r[1], r[1], *r[2:]], 2),
    ],
    ids=["edited", "removed", "removed-first", "inserted", "swapped", "duplicated"],
)
def test_tampering_is_located(tmp_path, key, fmt, tamper, index):
    records = signed([message(w, fmt) for w in WORDS], key, fmt)
    path = write(tmp_path / "log", records)
    assert verify_files([path], key).ok, "the untouched chain must verify"

    write(path, tamper(records))
    result = verify_files([path], key)
    assert not result.ok
    assert result.reason == "hash mismatch"
    assert result.count == index
    assert result.first_bad is not None
    assert (result.first_bad.index, result.first_bad.file) == (index, str(path))


def test_first_bad_line_is_the_start_of_the_entry(tmp_path):
    records = signed([message(w, "text") for w in WORDS])
    path = write(tmp_path / "log", [records[0], records[1].replace("two", "2"), *records[2:]])
    assert verify_files([path], KEY).first_bad == EntryLocation(1, str(path), 5)


@FORMATS
def test_wrong_or_missing_key(tmp_path, fmt):
    path = write(tmp_path / "log", signed([message(w, fmt) for w in WORDS], KEY, fmt))
    assert verify_files([path], KEY).ok
    assert not verify_files([path], b"other").ok
    assert not verify_files([path], None).ok


@pytest.mark.parametrize(
    "injected",
    [f"[hash={'0' * 64}]", "[hash=zz]", f"[hash={'0' * 64}] ", f"  [hash={'0' * 64}]"],
)
def test_injected_hash_line(tmp_path, injected):
    records = signed([message(w, "text") for w in WORDS])
    path = write(tmp_path / "log", records)
    assert verify_files([path], KEY).ok

    write(path, [records[0], injected + "\n", *records[1:]])
    assert not verify_files([path], KEY).ok


@pytest.mark.parametrize(
    "garbage", ["junk\n", "junk", "\n", "[hash=abc", '{"message": "unsigned"}\n']
)
def test_trailing_unsigned_text_fails(tmp_path, garbage):
    records = signed(["a", "b"])
    path = write(tmp_path / "log", records)
    assert verify_files([path], KEY).ok

    write(path, [*records, garbage])
    result = verify_files([path], KEY)
    assert (result.ok, result.count) == (False, 2)
    assert result.reason == "unsigned text after the last hash"
    assert read_last_hash(path) == bytes.fromhex(parse_signed_logs("".join(records))[-1][1])


def test_truncated_last_entry_fails(tmp_path):
    records = signed([message(w, "text") for w in WORDS])
    path = write(tmp_path / "log", records)
    assert verify_files([path], KEY).ok

    path.write_bytes(path.read_bytes()[:-20])
    assert not verify_files([path], KEY).ok
    assert read_last_hash(path) == bytes.fromhex(parse_signed_logs("".join(records))[-2][1])


def test_crlf_conversion_is_detected(tmp_path):
    path = write(tmp_path / "log", signed(["a"]))
    path.write_bytes(path.read_bytes().replace(b"\n", b"\r\n"))
    assert not verify_files([path], KEY).ok


def test_invalid_utf8_is_reported_not_raised(tmp_path):
    path = write(tmp_path / "log", signed(["a", "b"]))
    path.write_bytes(path.read_bytes().replace(b"b\n", b"\xff\n"))
    result = verify_files([path], KEY)
    assert (result.ok, result.reason, result.count) == (False, "invalid UTF-8", 1)


# --- several files and partial verification ----------------------------------


def rotated(tmp_path, key=KEY):
    records = signed([message(w, "text") for w in WORDS], key)
    old = write(tmp_path / "log.1", records[:2])
    new = write(tmp_path / "log", records[2:])
    return old, new


@KEYS
def test_chain_continues_across_files(tmp_path, key):
    old, new = rotated(tmp_path, key)
    result = verify_files([old, new], key)
    assert (result.ok, result.count) == (True, 4)
    assert not verify_files([new, old], key).ok
    assert not verify_files([new], key).ok


def test_partial_verification_anchors_on_first_entry(tmp_path):
    _, new = rotated(tmp_path)
    result = verify_files([new], KEY, initial=None)
    assert (result.ok, result.count) == (True, 2)
    assert "anchor" in result.reason

    new.write_bytes(new.read_bytes().replace(b"four", b"FOUR"))
    result = verify_files([new], KEY, initial=None)
    assert not result.ok
    assert result.first_bad is not None and result.first_bad.index == 1


def test_explicit_initial_hash(tmp_path):
    old, new = rotated(tmp_path)
    initial = read_last_hash(old)
    assert initial is not None
    assert verify_files([new], KEY, initial=initial).ok


def test_empty_file_is_valid_without_checkpoint(tmp_path):
    path = write(tmp_path / "log", [])
    result = verify_files([path], KEY)
    assert (result.ok, result.count, result.reason) == (True, 0, "no entries")


def test_missing_log_raises(tmp_path):
    with pytest.raises(FileNotFoundError):
        verify_files([tmp_path / "absent"], KEY)


# --- read_last_hash ----------------------------------------------------------


@pytest.mark.parametrize("content", [b"", b"no hash here\n", b"\n\n", b"[hash=abc"])
def test_read_last_hash_without_hash(tmp_path, content):
    path = tmp_path / "log"
    path.write_bytes(content)
    assert read_last_hash(path) is None


def test_read_last_hash_of_missing_file(tmp_path):
    assert read_last_hash(tmp_path / "absent") is None


@FORMATS
@pytest.mark.parametrize("block", [1, 7, 64, 8192])
def test_read_last_hash_across_blocks(tmp_path, monkeypatch, fmt, block):
    monkeypatch.setattr(signer_module, "_READ_BLOCK", block)
    signer = LogSigner(KEY)
    records = signed([message(w, fmt) for w in WORDS], fmt=fmt, signer=signer)
    path = write(tmp_path / "log", [*records, "x" * 300 + "\n", "cut"])
    assert read_last_hash(path) == signer.last_hash


def test_read_last_hash_reads_only_the_end_of_a_large_file(tmp_path, monkeypatch):
    signer = LogSigner(KEY)
    records = signed(["x" * 1000] * 2000 + ['{"m": "%s"}' % ("y" * 50_000)], signer=signer)
    path = write(tmp_path / "log", records)
    read = 0
    real_open = open

    def counting_open(*args, **kwargs):
        stream = real_open(*args, **kwargs)
        real_read = stream.read

        class Counting:
            def __enter__(self):
                return self

            def __exit__(self, *exc):
                stream.close()

            seek = stream.seek

            def read(self, size):
                nonlocal read
                read += size
                return real_read(size)

        return Counting()

    monkeypatch.setattr(signer_module, "open", counting_open, raising=False)
    assert read_last_hash(path) == signer.last_hash
    assert read < 100_000 < path.stat().st_size


# --- checkpoint --------------------------------------------------------------


def checkpointed(tmp_path, key=KEY, count=4):
    signer = LogSigner(key)
    records = signed([message(w, "text") for w in WORDS], signer=signer)
    path = write(tmp_path / "log", records)
    checkpoint = tmp_path / "log.checkpoint"
    write_checkpoint(checkpoint, count, signer.last_hash, key)
    return records, path, checkpoint, signer


@KEYS
def test_checkpoint_detects_removed_last_entries(tmp_path, key):
    records, path, checkpoint, signer = checkpointed(tmp_path, key)
    assert read_checkpoint(checkpoint, key) == (4, signer.last_hash)
    assert verify_files([path], key, checkpoint=checkpoint).ok

    write(path, records[:-1])
    assert verify_files([path], key).ok, "undetectable without the checkpoint"
    result = verify_files([path], key, checkpoint=checkpoint)
    assert not result.ok and "missing" in result.reason

    write(path, [])
    assert not verify_files([path], key, checkpoint=checkpoint).ok


def test_checkpoint_write_is_atomic_replacement(tmp_path):
    _, _, checkpoint, _ = checkpointed(tmp_path)
    write_checkpoint(checkpoint, 1, GENESIS, KEY)
    assert read_checkpoint(checkpoint, KEY) == (1, GENESIS)
    assert sorted(p.name for p in tmp_path.iterdir()) == ["log", "log.checkpoint"]


def test_checkpoint_write_failure_leaves_no_temporary_file(tmp_path, monkeypatch):
    def fail(*args):
        raise OSError("boom")

    monkeypatch.setattr(os, "replace", fail)
    with pytest.raises(OSError):
        write_checkpoint(tmp_path / "cp", 1, GENESIS, KEY)
    assert list(tmp_path.iterdir()) == []


def test_entries_after_the_checkpoint_are_accepted(tmp_path):
    records, path, checkpoint, signer = checkpointed(tmp_path)
    write(path, [*records, *signed(["late"], signer=signer)])
    result = verify_files([path], KEY, checkpoint=checkpoint)
    assert result.ok and "1 written after the checkpoint" in result.reason


def test_checkpoint_count_larger_than_the_chain_fails(tmp_path):
    _, path, checkpoint, _ = checkpointed(tmp_path, count=5)
    assert not verify_files([path], KEY, checkpoint=checkpoint).ok
    assert verify_files([path], KEY, initial=None, checkpoint=checkpoint).ok


@pytest.mark.parametrize(
    "change",
    [
        {"count": 3},
        {"last_hash": "0" * 64},
        {"hmac": "0" * 64},
        {"hmac": None},
        {"hmac": "é"},
        {"hmac": 1},
    ],
)
def test_forged_checkpoint(tmp_path, change):
    _, path, checkpoint, _ = checkpointed(tmp_path)
    assert verify_files([path], KEY, checkpoint=checkpoint).ok

    data = json.loads(checkpoint.read_text())
    data.update(change)
    checkpoint.write_text(json.dumps(data))
    with pytest.raises(CheckpointError):
        read_checkpoint(checkpoint, KEY)
    assert not verify_files([path], KEY, checkpoint=checkpoint).ok


def test_authenticated_checkpoint_needs_the_key(tmp_path):
    _, _, checkpoint, _ = checkpointed(tmp_path)
    with pytest.raises(CheckpointError):
        read_checkpoint(checkpoint, None)


@pytest.mark.parametrize(
    "content",
    [
        b"",
        b"{",
        b"[]",
        b"null",
        b"{}",
        b"\xff",
        b"[" * 4000,
        b'{"count": true, "last_hash": "' + b"0" * 64 + b'"}',
        b'{"count": -1, "last_hash": "' + b"0" * 64 + b'"}',
        b'{"count": 1, "last_hash": "00"}',
        b'{"count": 1, "last_hash": 5}',
    ],
)
def test_malformed_checkpoint(tmp_path, content):
    path = write(tmp_path / "log", signed(["a"], key=None))
    checkpoint = tmp_path / "cp"
    checkpoint.write_bytes(content)
    result = verify_files([path], None, checkpoint=checkpoint)
    assert (result.ok, result.reason) == (False, "malformed checkpoint")


def test_missing_checkpoint_raises(tmp_path):
    path = write(tmp_path / "log", signed(["a"]))
    with pytest.raises(FileNotFoundError):
        verify_files([path], KEY, checkpoint=tmp_path / "absent")


# --- command line ------------------------------------------------------------


def test_cli_ok_and_broken(tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("LOG_KEY", KEY.decode())
    records, path, checkpoint, _ = checkpointed(tmp_path)
    arguments = ["verify", str(path), "--key-env", "LOG_KEY", "--checkpoint", str(checkpoint)]
    assert main(arguments) == 0
    assert "OK: 4 entries verified" in capsys.readouterr().out

    write(path, [records[0], records[1].replace("two", "2"), *records[2:]])
    assert main(arguments) == 1
    assert f"{path}:5 (entry 2)" in capsys.readouterr().err


def test_cli_several_files_and_partial(tmp_path, monkeypatch):
    monkeypatch.setenv("LOG_KEY", KEY.decode())
    old, new = rotated(tmp_path)
    key = ["--key-env", "LOG_KEY"]
    assert main(["verify", str(old), str(new), *key]) == 0
    assert main(["verify", str(new), *key]) == 1
    assert main(["verify", str(new), "--partial", *key]) == 0


@pytest.mark.parametrize(
    "key, content",
    [
        (KEY, KEY),
        (KEY, KEY + b"\n"),
        (KEY, KEY + b"\r\n"),
        (b"\x00\x01binary\n", b"\x00\x01binary\n"),
    ],
)
def test_cli_key_file(tmp_path, key, content):
    path = write(tmp_path / "log", signed(["a"], key=key))
    key_file = tmp_path / "key"
    key_file.write_bytes(content)
    assert main(["verify", str(path), "--key-file", str(key_file)]) == 0


def test_cli_io_and_key_errors(tmp_path, monkeypatch, capsys):
    monkeypatch.delenv("LOG_KEY", raising=False)
    path = str(write(tmp_path / "log", signed(["a"], key=None)))
    empty = tmp_path / "empty"
    empty.write_bytes(b"")
    assert main(["verify", path]) == 0
    assert main(["verify", str(tmp_path / "absent")]) == 2
    assert main(["verify", str(tmp_path)]) == 2
    assert main(["verify", path, "--checkpoint", str(tmp_path / "absent")]) == 2
    assert main(["verify", path, "--key-env", "LOG_KEY"]) == 2
    assert main(["verify", path, "--key-file", str(tmp_path / "absent")]) == 2
    assert main(["verify", path, "--key-file", str(empty)]) == 2
    assert "error:" in capsys.readouterr().err


@pytest.mark.parametrize(
    "arguments",
    [
        [],
        ["verify"],
        ["verify", "f", "--key", "secret"],
        ["verify", "f", "--key-env", "A", "--key-file", "B"],
    ],
)
def test_cli_usage_errors(arguments):
    with pytest.raises(SystemExit) as caught:
        main(arguments)
    assert caught.value.code == 2


def test_cli_as_module(tmp_path):
    path = write(tmp_path / "log", signed(["a"], key=None))
    source = str(Path(signer_module.__file__).parents[1])
    environment = {**os.environ, "PYTHONPATH": source, "PYTHONDONTWRITEBYTECODE": "1"}
    command = [sys.executable, "-m", "simple_ctx_log", "verify", str(path)]
    assert subprocess.run(command, env=environment, capture_output=True).returncode == 0
    path.write_bytes(path.read_bytes() + b"junk\n")
    assert subprocess.run(command, env=environment, capture_output=True).returncode == 1


# --- recovered entries -------------------------------------------------------


def recovered_log(tmp_path):
    leftover = f"appended by hand\n{RECOVERED_MARKER}"
    signer = LogSigner(KEY)
    records = signed(["a"], signer=signer)
    records += [f"appended by hand\n{attach_hash(RECOVERED_MARKER, signer.sign(leftover), 'text')}\n"]
    records += signed(["b"], signer=signer)
    return write(tmp_path / "log", records)


def test_recovered_entry_is_reported(tmp_path):
    path = recovered_log(tmp_path)
    result = verify_files([path], KEY)
    assert (result.ok, result.count) == (True, 3)
    assert result.recovered == (EntryLocation(1, str(path), 3),)
    assert "1 recovered" in result.reason

    strict = verify_files([path], KEY, strict=True)
    assert not strict.ok
    assert strict.first_bad == result.recovered[0]
    assert strict.recovered == result.recovered


def test_recovered_entries_are_kept_when_a_later_entry_is_broken(tmp_path):
    path = recovered_log(tmp_path)
    path.write_bytes(path.read_bytes() + b"junk\n")
    result = verify_files([path], KEY)
    assert not result.ok and len(result.recovered) == 1


@pytest.mark.parametrize("formatter", [TextFormatter(), JsonFormatter()], ids=["text", "json"])
@pytest.mark.parametrize(
    "content", [RECOVERED_MARKER, f"x\n{RECOVERED_MARKER}", f"x\r{RECOVERED_MARKER}"]
)
def test_marker_in_an_ordinary_message_does_not_count(tmp_path, formatter, content):
    record = LogRecord(datetime.datetime(2026, 1, 1), "INFO", "app", content, "MainThread")
    fmt = formatter.fmt
    path = write(tmp_path / "log", signed([formatter.format(record)], fmt=fmt))
    assert RECOVERED_MARKER.encode() in path.read_bytes()
    result = verify_files([path], KEY, strict=True)
    assert (result.ok, result.count, result.recovered) == (True, 1, ())


def test_cli_warns_about_recovered_entries(tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("LOG_KEY", KEY.decode())
    path = recovered_log(tmp_path)
    arguments = ["verify", str(path), "--key-env", "LOG_KEY"]
    assert main(arguments) == 0
    output = capsys.readouterr()
    assert f"warning: recovered unsigned text at {path}:3 (entry 2)" in output.err
    assert "1 recovered" in output.out

    assert main([*arguments, "--strict"]) == 1
    output = capsys.readouterr()
    assert output.out == ""
    assert f"warning: recovered unsigned text at {path}:3" in output.err
    assert "BROKEN" in output.err


@pytest.mark.parametrize("key", [None, b"k"])
def test_sign_chunks_matches_sign(key):
    whole, pieces = LogSigner(key), LogSigner(key)
    whole.sign("first")
    pieces.sign("first")
    assert pieces.sign_chunks([b"a\xc3", b"", b"\xa9\nb"]) == whole.sign("a\u00e9\nb")
    assert pieces.last_hash == whole.last_hash


@pytest.mark.parametrize(
    "content, offset",
    [
        (b"", 0),
        (b"junk\n", 0),
        (b"a\n[hash=" + b"0" * 64 + b"]\n", 74),
        (b"a\n[hash=" + b"0" * 64 + b"]", 73),
        (b"a\n[hash=" + b"0" * 64 + b"]\ntail", 74),
        (b'{"hash": "' + b"0" * 64 + b'"}\n\n', 77),
    ],
)
def test_unsigned_tail_offset(tmp_path, content, offset):
    path = tmp_path / "log"
    path.write_bytes(content)
    assert unsigned_tail_offset(path) == offset
