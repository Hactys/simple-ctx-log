"""Validation of the options that `Logger` and the stdlib integration share."""

from __future__ import annotations

import os
from collections.abc import Iterable

from ._introspect import CaptureOptions
from ._redact import Redactor


def check_count(name: str, value: object, minimum: int = 0) -> None:
    """
    Reject anything but an integer of at least ``minimum`` (a bool is not one).

    Args:
        name: Option name, for the message.
        value: What the caller passed.
        minimum: Smallest value accepted.

    Raises:
        ValueError: If the value is not accepted.
    """
    if not isinstance(value, int) or isinstance(value, bool) or value < minimum:
        raise ValueError(f"{name} must be an integer >= {minimum}, not {value!r}")


def check_format(fmt: object) -> None:
    """
    Reject any output format other than "text" and "json" at construction, not at the first log call.

    Args:
        fmt: What the caller passed.

    Raises:
        ValueError: If the format is unknown.
    """
    if fmt not in ("text", "json"):
        raise ValueError(f"fmt must be 'text' or 'json', not {fmt!r}")


def check_color(color: object) -> None:
    """
    Reject a ``color`` that is not True, False or None, so that a string such as "no" cannot enable it.

    Args:
        color: What the caller passed.

    Raises:
        ValueError: If the value is not accepted.
    """
    if color is not None and not isinstance(color, bool):
        raise ValueError(f"color must be True, False or None, not {color!r}")


def _names(option: str, value: object) -> tuple[str, ...]:
    """
    Freeze a user collection of names, refusing a bare string that would be read letter by letter.

    Args:
        option: Option name, for the message.
        value: What the caller passed.

    Returns:
        The names as a tuple.

    Raises:
        ValueError: If the value is not a collection of strings.
    """
    if not isinstance(value, str) and isinstance(value, Iterable):
        names = tuple(value)
        if all(isinstance(name, str) for name in names):
            return names
    raise ValueError(f"{option} must be a collection of strings, not {value!r}")


def capture_options(
    *,
    log_args: bool = True,
    log_attrs: bool = True,
    log_private_attrs: bool = False,
    max_depth: int | None = None,
    boundary: str | None = "app",
    max_value_length: int = 200,
    max_items: int = 20,
    parent_attrs: Iterable[str] = ("parent", "_parent", "owner", "_owner"),
    redact: Iterable[str] | None,
) -> CaptureOptions:
    """
    Validate the capture options and build the `CaptureOptions` they describe.

    Args:
        log_args: Show function arguments.
        log_attrs: Show instance attributes.
        log_private_attrs: Include attributes starting with an underscore.
        max_depth: Maximum stack entries; None or -1 for no limit.
        boundary: "app", "package", "module" or None.
        max_value_length: Maximum length of one rendered value.
        max_items: Maximum items shown for a container or attributes for an object.
        parent_attrs: Attribute names followed to find parent objects.
        redact: Names whose values are masked; None disables masking.

    Returns:
        The validated options.

    Raises:
        ValueError: If a value is not accepted.
    """
    if boundary not in ("app", "package", "module", None):
        raise ValueError(f"boundary must be 'app', 'package', 'module' or None, not {boundary!r}")
    if max_depth is not None:
        check_count("max_depth", max_depth, -1)
    check_count("max_value_length", max_value_length)
    check_count("max_items", max_items)
    return CaptureOptions(
        log_args=log_args,
        log_attrs=log_attrs,
        log_private_attrs=log_private_attrs,
        max_depth=max_depth,
        boundary=boundary,
        max_value_length=max_value_length,
        max_items=max_items,
        parent_attrs=_names("parent_attrs", parent_attrs),
        redactor=None if redact is None else Redactor(_names("redact", redact)),
    )


def check_output(
    *,
    log_file: object,
    signing_key: object,
    hash_chain: bool,
    max_bytes: int,
    backup_count: int,
    checkpoint_file: object,
    on_error: object,
) -> bool:
    """
    Check where and how to write. Return whether the output is signed.

    Args:
        log_file: Path of the log file, or None.
        signing_key: HMAC key, or None.
        hash_chain: Chain the entries even without a key.
        max_bytes: Size at which the file is rotated, 0 for never.
        backup_count: Number of rotated files kept.
        checkpoint_file: Path of the checkpoint, or None.
        on_error: Callback for write errors, or None.

    Returns:
        True if a `LogSigner` is needed.

    Raises:
        ValueError: If a value has the wrong type, or the options contradict each other.
    """
    check_count("max_bytes", max_bytes)
    check_count("backup_count", backup_count)
    for option, path in (("log_file", log_file), ("checkpoint_file", checkpoint_file)):
        if path is not None and not isinstance(path, (str, os.PathLike)):
            raise ValueError(f"{option} must be a path, not {path!r}")
    if signing_key is not None:
        if not isinstance(signing_key, (bytes, bytearray, memoryview)):
            raise ValueError("signing_key must be bytes")
        if not bytes(signing_key):
            raise ValueError("signing key must not be empty")
    if on_error is not None and not callable(on_error):
        raise ValueError("on_error must be callable")
    signed = signing_key is not None or bool(hash_chain)
    if log_file is None and (max_bytes or backup_count or checkpoint_file is not None):
        raise ValueError("max_bytes, backup_count and checkpoint_file need a log_file")
    if max_bytes and not backup_count:
        raise ValueError("max_bytes needs a backup_count of at least 1")
    if checkpoint_file is not None and not signed:
        raise ValueError("checkpoint_file needs a signer")
    return signed
