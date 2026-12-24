"""Run the Python examples of README.md, so that the documentation cannot drift."""

from __future__ import annotations

import inspect
import os
import re
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path

import pytest

from simple_ctx_log import DEFAULT_REDACT, Logger

ROOT = Path(__file__).resolve().parent.parent
README = (ROOT / "README.md").read_text(encoding="utf-8")

# An HTML comment just above a fence tells what to do with the block.
_FENCE = re.compile(
    r"^(?:<!-- (?P<mark>[^\n]*?) -->\n)?```(?P<lang>\w*)\n(?P<body>.*?)^```$",
    re.MULTILINE | re.DOTALL,
)


@dataclass
class Example:
    script: str
    code: str
    files: dict[str, str]
    output: str | None = None


def _examples() -> list[Example]:
    examples: list[Example] = []
    files: dict[str, str] = {}
    for match in _FENCE.finditer(README):
        mark, lang, body = match["mark"] or "", match["lang"], match["body"]
        if mark == "output":
            examples[-1].output = body
        elif lang != "python" or mark == "readme: skip":
            continue
        elif mark.startswith("file: "):
            files[mark.removeprefix("file: ")] = body
        else:
            assert not mark or mark.startswith("run: "), f"unknown mark: {mark}"
            script = mark.removeprefix("run: ") if mark else "example.py"
            examples.append(Example(script, body, files))
            files = {}
    assert not files, "file blocks without a script to run them"
    return examples


def _normalise(output: str, directory: Path) -> str:
    """Remove what changes from one run or machine to another."""
    output = output.replace(str(directory).replace("\\", "\\\\"), "/app")
    output = output.replace(str(directory), "/app")
    output = re.sub(r"/app[^\s:\"')]*", lambda m: m[0].replace("\\\\", "/").replace("\\", "/"), output)
    return re.sub(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d+", "<time>", output)


EXAMPLES = _examples()


@pytest.mark.parametrize(
    "example", EXAMPLES, ids=[f"{index}-{item.script}" for index, item in enumerate(EXAMPLES)]
)
def test_example(example: Example, tmp_path: Path) -> None:
    directory = tmp_path.resolve()
    for name, code in {**example.files, example.script: example.code}.items():
        path = directory / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(code, encoding="utf-8")

    env = {**os.environ, "PYTHONIOENCODING": "utf-8", "PYTHONDONTWRITEBYTECODE": "1"}
    env["PYTHONPATH"] = str(ROOT / "src")
    result = subprocess.run(
        [sys.executable, str(directory / example.script)],
        cwd=directory,
        env=env,
        capture_output=True,
        encoding="utf-8",
        timeout=60,
    )

    assert result.returncode == 0, result.stderr
    assert result.stderr == ""
    if example.output is not None:
        assert _normalise(result.stdout, directory) == _normalise(example.output, directory)


def test_readme_has_examples_with_output() -> None:
    assert sum(example.output is not None for example in EXAMPLES) >= 4


def test_options_table_matches_signature() -> None:
    section = README.split("\n## Options\n")[1].split("`boundary` values:")[0]
    rows = re.findall(r"^\| `(\w+)` \| `([^`]*)` \|", section, re.MULTILINE)
    parameters = inspect.signature(Logger).parameters

    assert [name for name, _ in rows] == list(parameters)
    for name, text in rows:
        documented = eval(text, {"DEFAULT_REDACT": DEFAULT_REDACT})
        default = parameters[name].default
        assert (type(documented), documented) == (type(default), default), name
