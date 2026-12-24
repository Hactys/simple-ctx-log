"""The generated documentation in docs/ is complete, consistent and up to date."""

from __future__ import annotations

import ast
import importlib.util
import json
import sys
from html.parser import HTMLParser
from pathlib import Path
from posixpath import dirname, join, normpath
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parent.parent
SOURCE = ROOT / "src" / "simple_ctx_log"
DOCS = ROOT / "docs"


def _load() -> Any:
    spec = importlib.util.spec_from_file_location("build_docs", ROOT / "tools" / "build_docs.py")
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module  # dataclasses looks the module up while it is being defined
    spec.loader.exec_module(module)
    return module


build_docs = _load()


@pytest.fixture(scope="module")
def built() -> tuple[Any, dict[str, str]]:
    result: tuple[Any, dict[str, str]] = build_docs.build()
    return result


class _Page(HTMLParser):
    """Ids, link targets and code spans left unlinked in prose."""

    def __init__(self, text: str) -> None:
        super().__init__()
        self.ids: list[str] = []
        self.links: list[str] = []
        self.unlinked_code: list[str] = []
        self._open: list[str] = []
        self._code: list[str] | None = None
        self.feed(text)

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        values = dict(attrs)
        if values.get("id") is not None:
            self.ids.append(str(values["id"]))
        for name in ("href", "src"):
            if values.get(name) is not None:
                self.links.append(str(values[name]))
        if tag == "code" and "pre" not in self._open:
            self._code = []
        elif tag == "a":
            self._code = None
        self._open.append(tag)

    def handle_endtag(self, tag: str) -> None:
        if tag == "code" and self._code is not None:
            if "a" not in self._open:
                self.unlinked_code.append("".join(self._code))
            self._code = None
        while self._open and self._open.pop() != tag:
            pass

    def handle_data(self, data: str) -> None:
        if self._code is not None:
            self._code.append(data)


def _definitions() -> list[tuple[str, str, ast.AST]]:
    """(module page, qualified name, node) of every class and function, found without the generator."""
    found: list[tuple[str, str, ast.AST]] = []

    def walk(page: str, node: ast.AST, prefix: str) -> None:
        for child in ast.iter_child_nodes(node):
            if isinstance(child, (ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)):
                found.append((page, prefix + child.name, child))
                walk(page, child, f"{prefix}{child.name}.")
            else:
                walk(page, child, prefix)

    for path in sorted(SOURCE.glob("*.py")):
        stem = "simple_ctx_log" if path.stem == "__init__" else path.stem
        tree = ast.parse(path.read_text(encoding="utf-8"))
        found.append((f"{stem}.html", "", tree))
        walk(f"{stem}.html", tree, "")
    return found


def test_every_definition_has_a_docstring_and_an_anchor(built: tuple[Any, dict[str, str]]) -> None:
    _, files = built
    ids = {name: set(_Page(content).ids) for name, content in files.items() if name.endswith(".html")}
    for page, qualified, node in _definitions():
        assert isinstance(node, (ast.Module, ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef))
        assert ast.get_docstring(node), f"no docstring: {page} {qualified}"
        assert page in files
        assert not qualified or qualified in ids[page], f"no anchor: {page}#{qualified}"


def test_every_symbol_is_described(built: tuple[Any, dict[str, str]]) -> None:
    project, files = built
    missing = [s.ident for s in project.symbols.values() if not s.doc.summary]
    assert not missing
    for symbol in project.symbols.values():
        if symbol.qual:
            assert f'id="{symbol.qual}"' in files[f"{symbol.module.key}.html"], symbol.ident


def test_public_symbols_are_fully_documented(built: tuple[Any, dict[str, str]]) -> None:
    project, _ = built
    problems = []
    for symbol in project.symbols.values():
        if symbol.internal or symbol.kind not in ("class", "function", "method", "property"):
            continue
        dunder = symbol.name.startswith("__") and symbol.name.endswith("__")
        if not symbol.doc.example and not (dunder and symbol.parent.kind == "class"):
            problems.append(f"{symbol.ident}: no example")
        if symbol.kind == "class":
            continue
        documented = set(symbol.doc.args)
        expected = {p.name for p in build_docs.documented_parameters(symbol)} if symbol.kind != "property" else set()
        if documented != expected:
            problems.append(f"{symbol.ident}: Args {sorted(documented)} != {sorted(expected)}")
        returns = symbol.nodes[0].returns
        nothing = returns is None or (isinstance(returns, ast.Constant) and returns.value is None)
        if not nothing and symbol.name != "__init__" and not (symbol.doc.returns or symbol.doc.yields):
            problems.append(f"{symbol.ident}: no Returns")
    assert not problems, "\n".join(problems)


def test_documented_names_exist(built: tuple[Any, dict[str, str]]) -> None:
    project, _ = built
    for symbol in project.symbols.values():
        if symbol.kind in ("function", "method"):
            names = {n for p in build_docs.documented_parameters(symbol) for n in (p.name, p.label)}
            assert set(symbol.doc.args) <= names, symbol.ident
        if symbol.kind in ("module", "class"):
            assert set(symbol.doc.attributes) <= set(symbol.members) | set(symbol.module.imports) | {"fcntl"}, symbol.ident


def test_every_internal_link_resolves(built: tuple[Any, dict[str, str]]) -> None:
    _, files = built
    pages = {name: _Page(content) for name, content in files.items() if name.endswith(".html")}
    broken = []
    for name, page in pages.items():
        assert len(page.ids) == len(set(page.ids)), f"duplicate ids in {name}"
        for link in page.links:
            assert "://" not in link, f"external resource or link in {name}: {link}"
            path, _, fragment = link.partition("#")
            target = normpath(join(dirname(name), path)) if path else name
            if target not in files or (fragment and fragment not in pages[target].ids):
                broken.append(f"{name} -> {link}")
    assert not broken, "\n".join(broken[:30])


def test_search_index_resolves(built: tuple[Any, dict[str, str]]) -> None:
    project, files = built
    script = files["search-index.js"]
    rows = json.loads(script[script.index("[") : script.rindex("]") + 1])
    assert len(rows) == len(project.symbols)
    for row in rows:
        path, _, fragment = row[5].partition("#")
        assert not fragment or f'id="{fragment}"' in files[path], row


def test_names_of_classes_and_functions_are_links(built: tuple[Any, dict[str, str]]) -> None:
    project, files = built
    names = {
        s.name
        for s in project.symbols.values()
        if s.kind in ("class", "function") and s.parent is not None and s.parent.kind == "module"
    }
    for name, content in files.items():
        if name.endswith(".html"):
            unlinked = names & set(_Page(content).unlinked_code)
            assert not unlinked, f"{name}: {unlinked}"


def test_uses_and_used_by_mirror_each_other(built: tuple[Any, dict[str, str]]) -> None:
    project, _ = built
    for symbol in project.symbols.values():
        for target in symbol.uses:
            assert symbol.ident in project.symbols[target].used_by


def test_calls_are_resolved(built: tuple[Any, dict[str, str]]) -> None:
    project, _ = built
    uses = project.symbols["logger:Logger._write"].uses
    assert {"_sink:_Sink.write", "_format:TextFormatter.format"} <= set(uses)
    assert "handler:build_exception_info" in project.symbols["logger:Logger._full_record"].uses
    assert "_sink:FileSink._encode" in project.symbols["_sink:FileSink._write_locked"].uses
    assert "logger:Logger._log" in project.symbols["logger:Logger.info"].uses


def _on_disk() -> dict[str, str]:
    return {
        path.relative_to(DOCS).as_posix(): path.read_bytes().replace(b"\r\n", b"\n").decode("utf-8")
        for path in DOCS.rglob("*")
        if path.is_file()
    }


def test_committed_site_is_up_to_date(built: tuple[Any, dict[str, str]]) -> None:
    _, files = built
    disk = _on_disk()
    stale = sorted(set(files) ^ set(disk)) + sorted(n for n in set(files) & set(disk) if files[n] != disk[n])
    assert not stale, f"run python tools/build_docs.py ({stale[:5]})"


def test_line_endings_do_not_change_the_output(built: tuple[Any, dict[str, str]], tmp_path: Path) -> None:
    _, files = built
    for path in SOURCE.glob("*.py"):
        text = path.read_text(encoding="utf-8")
        (tmp_path / path.name).write_bytes(text.replace("\n", "\r\n").encode("utf-8"))
    assert build_docs.build(tmp_path)[1] == files


def test_site_holds_no_local_path(built: tuple[Any, dict[str, str]]) -> None:
    _, files = built
    for name, content in files.items():
        assert str(ROOT) not in content and str(Path.home()) + "/" not in content, name
