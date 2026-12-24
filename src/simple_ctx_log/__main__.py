"""
Command line: ``python -m simple_ctx_log verify FILE...``, also installed as ``simple-ctx-log``.

Attributes:
    EXIT_OK: Exit status of an intact log.
    EXIT_BROKEN: Exit status of a broken chain.
    EXIT_ERROR: Exit status of a usage or I/O error.
"""

from __future__ import annotations

import argparse
import os
import sys
from collections.abc import Sequence

from .signer import GENESIS
from .verify import verify_files

EXIT_OK = 0
EXIT_BROKEN = 1
EXIT_ERROR = 2


def _parser() -> argparse.ArgumentParser:
    """
    Build the argument parser. Abbreviations are refused and the key is never an argument.

    Returns:
        The parser.
    """
    parser = argparse.ArgumentParser(prog="simple-ctx-log", allow_abbrev=False)
    commands = parser.add_subparsers(dest="command", required=True)
    verify = commands.add_parser(
        "verify",
        help="check the hash chain of signed log files",
        allow_abbrev=False,
        epilog="exit status: 0 intact, 1 broken, 2 usage or I/O error",
    )
    verify.add_argument("files", nargs="+", metavar="FILE", help="log files, oldest first")
    key = verify.add_mutually_exclusive_group()
    key.add_argument("--key-env", metavar="VAR", help="environment variable holding the key")
    key.add_argument(
        "--key-file",
        metavar="PATH",
        help="file holding the key; the final newline of a text key is ignored",
    )
    verify.add_argument("--checkpoint", metavar="PATH", help="checkpoint file of the log")
    verify.add_argument(
        "--partial",
        action="store_true",
        help="older files are gone: trust the first entry and verify from there",
    )
    verify.add_argument(
        "--strict",
        action="store_true",
        help="fail on entries recovered from unsigned text instead of warning",
    )
    return parser


def _load_key(variable: str | None, path: str | None) -> bytes | None:
    """
    Get the key from an environment variable or a file, so that it never shows in the process list.

    Args:
        variable: Name of the environment variable, or None.
        path: Path of the key file, or None.

    Returns:
        The key, or None when neither is given.

    Raises:
        ValueError: If the variable is not set.
        OSError: If the file cannot be read.
    """
    if variable is not None:
        value = os.environ.get(variable)
        if value is None:
            raise ValueError(f"environment variable {variable} is not set")
        return os.fsencode(value)
    if path is None:
        return None
    with open(path, "rb") as stream:
        data = stream.read()
    # Only strip from a text key: a binary key may well end with byte 0x0A.
    stripped = data.removesuffix(b"\n").removesuffix(b"\r")
    if data.endswith(b"\n") and all(0x20 <= byte < 0x7F for byte in stripped):
        return stripped
    return data


def main(argv: Sequence[str] | None = None) -> int:
    """
    Run the ``verify`` command and print its outcome.

    Args:
        argv: Arguments after the program name; None for those of the process.

    Returns:
        `EXIT_OK`, `EXIT_BROKEN` or `EXIT_ERROR`.

    Raises:
        SystemExit: From ``argparse``, on a usage error or ``--help``.

    Example:
        status = main(["verify", "app.log", "--key-env", "AUDIT_KEY"])
    """
    arguments = _parser().parse_args(argv)
    try:
        result = verify_files(
            arguments.files,
            key=_load_key(arguments.key_env, arguments.key_file),
            initial=None if arguments.partial else GENESIS,
            checkpoint=arguments.checkpoint,
            strict=arguments.strict,
        )
    except (OSError, ValueError) as error:
        print(f"error: {error}", file=sys.stderr)
        return EXIT_ERROR

    for entry in result.recovered:
        print(
            f"warning: recovered unsigned text at {entry.file}:{entry.line} "
            f"(entry {entry.index + 1})",
            file=sys.stderr,
        )
    if result.ok:
        print(f"OK: {result.reason}")
        return EXIT_OK
    where = ""
    if result.first_bad is not None:
        bad = result.first_bad
        where = f" at {bad.file}:{bad.line} (entry {bad.index + 1})"
    print(f"BROKEN: {result.reason}{where}", file=sys.stderr)
    return EXIT_BROKEN


if __name__ == "__main__":
    raise SystemExit(main())
