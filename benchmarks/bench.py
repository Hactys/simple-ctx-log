"""
Micro-benchmarks of simple_ctx_log, standard library only.

    python benchmarks/bench.py [--quick] [--only SUBSTRING]

Each figure is the median of several repeats, in microseconds per call. The numbers depend on
the machine and the Python version: compare runs made on the same one.
"""

from __future__ import annotations

import argparse
import datetime
import inspect
import logging
import os
import platform
import statistics
import sys
import tempfile
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))

from simple_ctx_log._format import JsonFormatter, TextFormatter  # noqa: E402
from simple_ctx_log._introspect import CaptureOptions, capture_frames  # noqa: E402
from simple_ctx_log._model import LogRecord  # noqa: E402

DEPTHS = (2, 10, 50)
ATTRIBUTES = (0, 10)


class Settings:
    repeats = 7
    batch_ns = 20_000_000
    only = ""


def measure(operation: Callable[[], object]) -> float:
    """Median microseconds per call; runs in the caller's stack."""
    clock = time.perf_counter_ns
    number = 1
    while True:
        start = clock()
        for _ in range(number):
            operation()
        elapsed = clock() - start
        if elapsed >= Settings.batch_ns // 4:
            break
        number *= 4
    number = max(1, number * Settings.batch_ns // max(elapsed, 1))
    samples = []
    for _ in range(Settings.repeats):
        start = clock()
        for _ in range(number):
            operation()
        samples.append((clock() - start) / number)
    return statistics.median(samples) / 1000


class Worker:
    """Builds a stack of exactly ``depth`` method frames, then measures from the last one."""

    def __init__(self, attributes: int) -> None:
        for index in range(attributes):
            setattr(self, f"field_{index}", index)

    def run(self, depth: int, payload: Any, operation: Callable[[], object]) -> float:
        if depth > 1:
            return self.run(depth - 1, payload, operation)
        return measure(operation)


def capture_operation(options: CaptureOptions) -> Callable[[], object]:
    # _getframe(1) is the frame that calls the operation: inside measure(), so skip one more.
    return lambda: capture_frames(sys._getframe(2), options)


def row(label: str, cells: list[str]) -> None:
    print(f"{label:<38}" + "".join(f"{cell:>12}" for cell in cells), flush=True)


def wanted(label: str) -> bool:
    return Settings.only in label


def in_stack(depth: int, attributes: int, operation: Callable[[], object], payload: Any = "payload") -> str:
    return f"{Worker(attributes).run(depth, payload, operation):.2f}"


def table(label: str, make: Callable[[int], Callable[[], object] | None]) -> None:
    """One line per attribute count, one column per stack depth."""
    for attributes in ATTRIBUTES:
        name = f"{label}, {attributes} attrs"
        if not wanted(name):
            continue
        cells = []
        for depth in DEPTHS:
            try:
                operation = make(depth)
                cells.append("n/a" if operation is None else in_stack(depth, attributes, operation))
            except Exception as error:
                cells.append(type(error).__name__[:11])
        row(name, cells)


def sample_record(depth: int, attributes: int) -> LogRecord:
    captured: list[Any] = []

    def grab() -> None:
        if not captured:
            # grab <- measure <- Worker.run
            captured.append(capture_frames(sys._getframe(2), CaptureOptions(max_depth=depth)))

    saved = Settings.batch_ns, Settings.repeats
    Settings.batch_ns, Settings.repeats = 4, 1
    try:
        Worker(attributes).run(depth, "payload", grab)
    finally:
        Settings.batch_ns, Settings.repeats = saved
    return LogRecord(
        timestamp=datetime.datetime.now(datetime.timezone.utc),
        level="INFO",
        name="bench",
        message="user logged in",
        thread="MainThread",
        module=__name__,
        file=__file__,
        line=1,
        function="run",
        entries=captured[0],
    )


def bench_capture() -> None:
    table("capture", lambda depth: capture_operation(CaptureOptions(max_depth=depth)))
    huge = list(range(1_000_000))
    label = "capture, list of 1e6 ints"
    if wanted(label):
        row(label, [in_stack(d, 0, capture_operation(CaptureOptions(max_depth=d)), huge) for d in DEPTHS])


def bench_format() -> None:
    for name, formatter in (("format text", TextFormatter()), ("format json", JsonFormatter())):
        for attributes in ATTRIBUTES:
            label = f"{name}, {attributes} attrs"
            if not wanted(label):
                continue
            cells = []
            for depth in DEPTHS:
                record = sample_record(depth, attributes)
                cells.append(f"{measure(lambda: formatter.format(record)):.2f}")
            row(label, cells)


def make_logger(**options: Any) -> Any:
    """A Logger, or None when this version of it does not take these options."""
    try:
        from simple_ctx_log import Logger

        accepted = inspect.signature(Logger).parameters
        if any(name not in accepted for name in options):
            return None
        return Logger("bench", **options)
    except Exception:
        return None


def bench_logger(directory: str) -> None:
    cases: tuple[tuple[str, str, dict[str, Any]], ...] = (
        ("Logger filtered out", "debug", {"level": "WARNING"}),
        ("Logger no destination", "info", {}),
        ("Logger to file", "info", {"log_file": "plain"}),
        ("Logger to signed file", "info", {"log_file": "signed", "signing_key": b"benchmark-key"}),
    )
    for label, method, options in cases:

        def make(depth: int) -> Callable[[], object] | None:
            settings = dict(options, stdout=False, max_depth=depth)
            if "log_file" in settings:
                settings["log_file"] = os.path.join(directory, f"{settings['log_file']}-{time.monotonic_ns()}.log")
            logger = make_logger(**settings)
            if logger is None:
                return None
            call = getattr(logger, method)
            return lambda: call("user logged in")

        table(label, make)


def bench_stdlib(directory: str) -> None:
    logger = logging.getLogger("bench.stdlib")
    logger.propagate = False
    logger.setLevel(logging.INFO)
    handler = logging.FileHandler(os.path.join(directory, "stdlib.log"), encoding="utf-8")
    handler.setFormatter(logging.Formatter("%(asctime)s %(levelname)s %(name)s %(funcName)s:%(lineno)d %(message)s"))
    logger.addHandler(handler)
    try:
        table("stdlib logging filtered out", lambda depth: lambda: logger.debug("user %s logged in", "bob"))
        table("stdlib logging to file", lambda depth: lambda: logger.info("user %s logged in", "bob"))
    finally:
        logger.removeHandler(handler)
        handler.close()


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--quick", action="store_true", help="shorter, noisier run")
    parser.add_argument("--only", default="", help="only the rows whose label contains this")
    args = parser.parse_args()
    if args.quick:
        Settings.repeats, Settings.batch_ns = 3, 4_000_000
    Settings.only = args.only

    print(f"Python {platform.python_version()} on {platform.system()} {platform.machine()}")
    print("median microseconds per call\n")
    row("case / stack depth", [str(depth) for depth in DEPTHS])
    bench_capture()
    bench_format()
    with tempfile.TemporaryDirectory() as directory:
        bench_logger(directory)
        bench_stdlib(directory)


if __name__ == "__main__":
    main()
