"""
Build the static API documentation of simple_ctx_log into ``docs/``.

Run ``python tools/build_docs.py`` from anywhere; ``--output DIR`` builds elsewhere.
Only the standard library is used, and the package is never imported: everything comes
from its syntax trees, so the output is the same on every supported Python.

The text of the pages comes from the docstrings. Their convention is Google style:
a summary paragraph, then the optional sections ``Args:``, ``Returns:``, ``Yields:``,
``Raises:``, ``Attributes:`` and ``Example:``. Module constants and class attributes
are described in the ``Attributes:`` section of their module or class. Backticks mark
code; a backticked name of the package becomes a link.
"""

from __future__ import annotations

import argparse
import ast
import functools
import html
import json
import re
import textwrap
from collections.abc import Iterable, Iterator, Sequence
from dataclasses import dataclass, field
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SOURCE = ROOT / "src" / "simple_ctx_log"
OUTPUT = ROOT / "docs"
PACKAGE = "simple_ctx_log"

# Reading order of the module pages; a module missing here is appended at the end.
ORDER = (
    PACKAGE,
    "logger",
    "handler",
    "verify",
    "signer",
    "__main__",
    "_model",
    "_options",
    "_context",
    "_introspect",
    "_redact",
    "_format",
    "_sink",
)

KIND_LABELS = {
    "module": "module",
    "class": "class",
    "function": "function",
    "method": "method",
    "property": "property",
    "constant": "constant",
    "alias": "type alias",
    "attribute": "attribute",
    "field": "field",
}

SECTIONS = ("Args", "Returns", "Yields", "Raises", "Attributes", "Example")

FunctionNode = ast.FunctionDef | ast.AsyncFunctionDef


# ---------------------------------------------------------------------------
# Model
# ---------------------------------------------------------------------------


@dataclass(eq=False)
class Docstring:
    """A docstring split into its description and its sections."""

    body: list[str] = field(default_factory=list)
    args: dict[str, str] = field(default_factory=dict)
    attributes: dict[str, str] = field(default_factory=dict)
    raises: dict[str, str] = field(default_factory=dict)
    returns: str = ""
    yields: str = ""
    example: list[str] = field(default_factory=list)

    @property
    def summary(self) -> str:
        words: list[str] = []
        for line in self.body:
            if not line.strip():
                break
            words.append(line.strip())
        return " ".join(words)


@dataclass(eq=False)
class Symbol:
    """One documented thing: a module or anything defined in it."""

    module: Module
    qual: str  # "" for the module itself
    kind: str
    parent: Symbol | None
    line: int = 1
    nodes: list[ast.AST] = field(default_factory=list)
    lines: list[int] = field(default_factory=list)
    doc: Docstring = field(default_factory=Docstring)
    members: dict[str, Symbol] = field(default_factory=dict)
    exported: bool = False  # listed in the ``__all__`` of the package
    uses: dict[str, bool] = field(default_factory=dict)  # id -> one of several possible targets
    used_by: set[str] = field(default_factory=set)

    @property
    def name(self) -> str:
        return self.qual.rpartition(".")[2] if self.qual else self.module.key

    @property
    def ident(self) -> str:
        return f"{self.module.key}:{self.qual}" if self.qual else self.module.key

    @property
    def internal(self) -> bool:
        if not self.qual:
            return _is_private(self.module.key)
        if _is_private(self.name):
            return True
        if self.parent is not None and self.parent.kind in ("function", "method"):
            return True  # nested in a function: nothing outside can reach it
        if self.exported:
            return False
        return self.parent is not None and self.parent.internal

    @property
    def url(self) -> str:
        page = f"{self.module.key}.html"
        return f"{page}#{self.qual}" if self.qual else page

    @property
    def title(self) -> str:
        return self.qual or self.module.dotted


@dataclass(eq=False)
class Module:
    """One source file of the package."""

    key: str
    path: Path
    text: str
    tree: ast.Module
    symbol: Symbol = field(init=False)
    imports: dict[str, tuple[str, str]] = field(default_factory=dict)  # name -> module, name
    exports: list[str] = field(default_factory=list)

    @property
    def dotted(self) -> str:
        return PACKAGE if self.key == PACKAGE else f"{PACKAGE}.{self.key}"

    @property
    def filename(self) -> str:
        return self.path.name


@dataclass(frozen=True)
class Type:
    """What is statically certain about a value: its classes, or what it contains."""

    classes: frozenset[str] = frozenset()
    element: Type | None = None
    items: tuple[Type | None, ...] = ()
    key: Type | None = None


def _is_private(name: str) -> bool:
    return name.startswith("_") and not (name.startswith("__") and name.endswith("__"))


def _union(first: Type | None, second: Type | None) -> Type | None:
    if first is None:
        return second
    if second is None or first == second:
        return first
    if first.classes and second.classes:
        return Type(first.classes | second.classes)
    return None


def _is_none(node: ast.AST | None) -> bool:
    return isinstance(node, ast.Constant) and node.value is None


# ---------------------------------------------------------------------------
# Docstrings
# ---------------------------------------------------------------------------


def clean_docstring(raw: str) -> str:
    """Remove the indentation of a docstring the same way on every Python version."""
    first, _, rest = raw.expandtabs().partition("\n")
    return (first.strip() + "\n" + textwrap.dedent(rest)).strip("\n")


def parse_docstring(raw: str) -> Docstring:
    """Split a cleaned docstring into its description and sections."""
    result = Docstring()
    section = ""
    chunks: dict[str, list[str]] = {name: [] for name in SECTIONS}
    for line in raw.split("\n"):
        head = line[:-1]
        if line.endswith(":") and head in SECTIONS:
            section = head
            continue
        if section and line.strip() and not line.startswith(" "):
            section = ""
        (chunks[section] if section else result.body).append(line)
    while result.body and not result.body[-1].strip():
        result.body.pop()
    for name, target in (("Args", result.args), ("Attributes", result.attributes), ("Raises", result.raises)):
        current = ""
        for line in textwrap.dedent("\n".join(chunks[name])).split("\n"):
            if not line.strip():
                continue
            if not line.startswith(" ") and ":" in line:
                current, _, text = line.partition(":")
                target[current.strip()] = text.strip()
            elif current:
                target[current] = f"{target[current]} {line.strip()}".strip()
    result.returns = " ".join(part.strip() for part in chunks["Returns"] if part.strip())
    result.yields = " ".join(part.strip() for part in chunks["Yields"] if part.strip())
    example = textwrap.dedent("\n".join(chunks["Example"])).strip("\n")
    result.example = example.split("\n") if example else []
    return result


def _node_docstring(node: ast.AST) -> str:
    body = getattr(node, "body", None)
    if not isinstance(body, list) or not body:
        return ""
    first = body[0]
    if isinstance(first, ast.Expr) and isinstance(first.value, ast.Constant):
        value = first.value.value
        if isinstance(value, str):
            return clean_docstring(value)
    return ""


# ---------------------------------------------------------------------------
# Collecting symbols
# ---------------------------------------------------------------------------


def _statements(body: Iterable[ast.stmt]) -> Iterator[ast.stmt]:
    """Statements of a module or class body, looking inside ``if`` and ``try``."""
    for node in body:
        if isinstance(node, ast.If):
            yield from _statements(node.body)
            yield from _statements(node.orelse)
        elif isinstance(node, ast.Try):
            yield from _statements(node.body)
            for handler in node.handlers:
                yield from _statements(handler.body)
            yield from _statements(node.orelse)
            yield from _statements(node.finalbody)
        else:
            yield node


def _targets(node: ast.AST) -> Iterator[ast.expr]:
    if isinstance(node, ast.Assign):
        stack = list(node.targets)
    elif isinstance(node, (ast.AnnAssign, ast.AugAssign)):
        stack = [node.target]
    else:
        return
    while stack:
        target = stack.pop(0)
        if isinstance(target, (ast.Tuple, ast.List)):
            stack = list(target.elts) + stack
        else:
            yield target


def _decorators(node: ast.AST) -> set[str]:
    names = set()
    for item in getattr(node, "decorator_list", ()):
        inner = item.func if isinstance(item, ast.Call) else item
        if isinstance(inner, ast.Attribute):
            names.add(inner.attr)
        elif isinstance(inner, ast.Name):
            names.add(inner.id)
    return names


class Project:
    """The parsed package: its symbols and how they use each other."""

    def __init__(self, source: Path = SOURCE) -> None:
        self.modules: dict[str, Module] = {}
        self.symbols: dict[str, Symbol] = {}
        self.unresolved: dict[str, set[str]] = {}
        for path in sorted(source.glob("*.py")):
            key = PACKAGE if path.stem == "__init__" else path.stem
            text = path.read_text(encoding="utf-8")
            self.modules[key] = Module(key, path, text, ast.parse(text))
        order = {key: number for number, key in enumerate(ORDER)}
        self.modules = dict(sorted(self.modules.items(), key=lambda i: (order.get(i[0], len(order)), i[0])))
        for module in self.modules.values():
            self._collect_module(module)
        package = self.modules.get(PACKAGE)
        for name in package.exports if package else ():
            found = self.module_name(self.modules[PACKAGE], name)
            if found is not None:
                found.exported = True
        self._attribute_types: dict[str, Type | None] = {}
        self._infer_attributes()
        self._analyse()

    # --- collecting ----------------------------------------------------------------------

    def _add(self, module: Module, parent: Symbol, name: str, kind: str, node: ast.AST, line: int) -> Symbol:
        existing = parent.members.get(name)
        if existing is None:
            qual = f"{parent.qual}.{name}" if parent.qual else name
            existing = Symbol(module, qual, kind, parent, line)
            parent.members[name] = existing
            self.symbols[existing.ident] = existing
        if node not in existing.nodes:
            existing.nodes.append(node)
            existing.lines.append(line)
        return existing

    def _collect_module(self, module: Module) -> None:
        root = Symbol(module, "", "module", None)
        root.nodes.append(module.tree)
        root.lines.append(1)
        root.doc = parse_docstring(_node_docstring(module.tree))
        module.symbol = root
        self.symbols[root.ident] = root
        for node in ast.walk(module.tree):
            if isinstance(node, ast.ImportFrom) and node.level == 1:
                origin = node.module or PACKAGE
                for alias in node.names:
                    module.imports[alias.asname or alias.name] = (origin, alias.name)
        self._collect_body(module, root, module.tree.body)
        for name in module.exports:
            if name not in root.members and name not in module.imports:
                self._add(module, root, name, "constant", module.tree, 1)
        for symbol in list(self._walk(root)):
            if symbol.kind != "module":
                self._attach_doc(symbol)

    def _collect_body(self, module: Module, parent: Symbol, body: Iterable[ast.stmt]) -> None:
        for node in _statements(body):
            if isinstance(node, ast.ClassDef):
                symbol = self._add(module, parent, node.name, "class", node, node.lineno)
                self._collect_body(module, symbol, node.body)
                self._collect_instance_attributes(module, symbol, node)
            elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                kind = "method" if parent.kind == "class" else "function"
                if _decorators(node) & {"property", "setter", "cached_property"}:
                    kind = "property"
                symbol = self._add(module, parent, node.name, kind, node, node.lineno)
                self._collect_nested(module, symbol, node)
            elif isinstance(node, (ast.Assign, ast.AnnAssign)):
                for target in _targets(node):
                    if not isinstance(target, ast.Name):
                        continue
                    name = target.id
                    if name == "__all__" and isinstance(node, ast.Assign):
                        if isinstance(node.value, (ast.List, ast.Tuple)):
                            module.exports = [
                                item.value
                                for item in node.value.elts
                                if isinstance(item, ast.Constant) and isinstance(item.value, str)
                            ]
                        continue
                    if name == "__slots__" or name in module.imports:
                        continue
                    if parent.kind == "class":
                        is_field = isinstance(node, ast.AnnAssign) and name != "MASK"
                        kind = "field" if is_field else "constant"
                    elif re.match(r"_?[A-Z][a-z]", name) and isinstance(node.value, (ast.Subscript, ast.BinOp)):
                        kind = "alias"
                    else:
                        kind = "constant"
                    self._add(module, parent, name, kind, node, node.lineno)

    def _collect_nested(self, module: Module, parent: Symbol, function: FunctionNode) -> None:
        stack: list[ast.AST] = list(function.body)
        while stack:
            node = stack.pop(0)
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                symbol = self._add(module, parent, node.name, "function", node, node.lineno)
                self._collect_nested(module, symbol, node)
            elif isinstance(node, ast.ClassDef):
                symbol = self._add(module, parent, node.name, "class", node, node.lineno)
                self._collect_body(module, symbol, node.body)
            else:
                stack = list(ast.iter_child_nodes(node)) + stack

    def _collect_instance_attributes(self, module: Module, owner: Symbol, node: ast.ClassDef) -> None:
        methods = [n for n in _statements(node.body) if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))]
        methods.sort(key=lambda n: (n.name != "__init__", n.lineno))
        for method in methods:
            found = sorted(
                (n for n in ast.walk(method) if isinstance(n, (ast.Assign, ast.AnnAssign))),
                key=lambda n: (n.lineno, n.col_offset),
            )
            for statement in found:
                for target in _targets(statement):
                    if not (
                        isinstance(target, ast.Attribute)
                        and isinstance(target.value, ast.Name)
                        and target.value.id == "self"
                    ):
                        continue
                    existing = owner.members.get(target.attr)
                    if existing is None:
                        self._add(module, owner, target.attr, "attribute", statement, statement.lineno)

    def _attach_doc(self, symbol: Symbol) -> None:
        raw = ""
        if symbol.kind in ("class", "function", "method", "property"):
            for node in symbol.nodes:
                raw = _node_docstring(node)
                if raw:
                    break
            symbol.doc = parse_docstring(raw)
        else:
            parent = symbol.parent
            assert parent is not None
            text = parent.doc.attributes.get(symbol.name, "")
            symbol.doc = Docstring(body=[text] if text else [])

    def _walk(self, symbol: Symbol) -> Iterator[Symbol]:
        yield symbol
        for member in symbol.members.values():
            yield from self._walk(member)

    # --- resolving names -----------------------------------------------------------------

    def module_name(self, module: Module, name: str, seen: int = 0) -> Symbol | None:
        """What ``name`` means at the top level of ``module``, following package imports."""
        symbol = module.symbol.members.get(name)
        if symbol is not None:
            return symbol
        origin = module.imports.get(name)
        if origin is None or seen > 8:
            return None
        key, imported = origin
        if key == PACKAGE and imported in self.modules:
            return self.modules[imported].symbol
        other = self.modules.get(key)
        return None if other is None else self.module_name(other, imported, seen + 1)

    def bases(self, cls: Symbol) -> list[Symbol]:
        result = []
        node = cls.nodes[0]
        assert isinstance(node, ast.ClassDef)
        for base in node.bases:
            if isinstance(base, ast.Name):
                found = self.module_name(cls.module, base.id)
                if found is not None and found.kind == "class":
                    result.append(found)
        return result

    def member(self, cls: Symbol, name: str) -> Symbol | None:
        if name in cls.members:
            return cls.members[name]
        for base in self.bases(cls):
            found = self.member(base, name)
            if found is not None:
                return found
        return None

    def overrides(self, symbol: Symbol) -> list[Symbol]:
        parent = symbol.parent
        if parent is None or parent.kind != "class" or symbol.kind not in ("method", "property"):
            return []
        found = [self.member(base, symbol.name) for base in self.bases(parent)]
        return [item for item in found if item is not None]

    def overridden_by(self, symbol: Symbol) -> list[Symbol]:
        return [other for other in self.symbols.values() if symbol in self.overrides(other)]

    # --- types ---------------------------------------------------------------------------

    def annotation_type(self, module: Module, node: ast.expr | None, depth: int = 0) -> Type | None:
        if node is None or depth > 8:
            return None
        if isinstance(node, ast.Constant) and isinstance(node.value, str):
            try:
                node = ast.parse(node.value, mode="eval").body
            except SyntaxError:
                return None
        if isinstance(node, ast.Name):
            symbol = self.module_name(module, node.id)
            if symbol is None:
                return None
            if symbol.kind == "class":
                return Type(frozenset({symbol.ident}))
            if symbol.kind == "alias":
                value = getattr(symbol.nodes[0], "value", None)
                return self.annotation_type(symbol.module, value, depth + 1)
            return None
        if isinstance(node, ast.BinOp) and isinstance(node.op, ast.BitOr):
            sides = [side for side in (node.left, node.right) if not _is_none(side)]
            types = [self.annotation_type(module, side, depth + 1) for side in sides]
            if any(item is None for item in types):
                return None
            result: Type | None = None
            for item in types:
                result = _union(result, item)
            return result
        if isinstance(node, ast.Subscript):
            base = node.value.attr if isinstance(node.value, ast.Attribute) else getattr(node.value, "id", "")
            inner = node.slice
            parts = list(inner.elts) if isinstance(inner, ast.Tuple) else [inner]
            types = [self.annotation_type(module, part, depth + 1) for part in parts]
            if base == "tuple":
                if len(parts) == 2 and isinstance(parts[1], ast.Constant) and parts[1].value is Ellipsis:
                    return Type(element=types[0])
                return Type(items=tuple(types))
            if base in ("list", "deque", "set", "frozenset", "Iterable", "Iterator", "Sequence"):
                return Type(element=types[0])
            if base in ("dict", "Mapping") and len(types) == 2:
                return Type(key=types[0], element=types[1])
            if base == "Optional":
                return types[0]
        return None

    def returns(self, symbol: Symbol) -> Type | None:
        node = symbol.nodes[0]
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            return self.annotation_type(symbol.module, node.returns)
        return None

    def attribute_type(self, symbol: Symbol) -> Type | None:
        if symbol.kind == "property":
            return self.returns(symbol)
        node = symbol.nodes[0]
        if symbol.kind == "field" and isinstance(node, ast.AnnAssign):
            return self.annotation_type(symbol.module, node.annotation)
        return self._attribute_types.get(symbol.ident)

    def _infer_attributes(self) -> None:
        classes = [s for s in self.symbols.values() if s.kind == "class"]
        for _ in range(3):
            for cls in classes:
                declared: dict[str, Type | None] = {}
                found: dict[str, list[Type | None]] = {}
                for method in cls.members.values():
                    if method.kind not in ("method", "property"):
                        continue
                    for node in method.nodes:
                        if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                            continue
                        scope = Scope(self, method, node)
                        for statement in ast.walk(node):
                            if not isinstance(statement, (ast.Assign, ast.AnnAssign)):
                                continue
                            for target in _targets(statement):
                                if not (
                                    isinstance(target, ast.Attribute)
                                    and isinstance(target.value, ast.Name)
                                    and target.value.id == "self"
                                ):
                                    continue
                                if isinstance(statement, ast.AnnAssign):
                                    declared[target.attr] = self.annotation_type(cls.module, statement.annotation)
                                elif (
                                    len(statement.targets) == 1
                                    and statement.targets[0] is target
                                    and not _is_none(statement.value)
                                ):
                                    found.setdefault(target.attr, []).append(scope.infer(statement.value))
                for name, member in cls.members.items():
                    if member.kind != "attribute":
                        continue
                    result = declared.get(name)
                    if name not in declared:
                        values = found.get(name, [])
                        if values and all(value is not None for value in values):
                            for value in values:
                                result = _union(result, value)
                    self._attribute_types[member.ident] = result

    # --- uses ----------------------------------------------------------------------------

    def _link(self, user: Symbol, target: Symbol, uncertain: bool = False) -> None:
        if target is user:
            return
        previous = user.uses.get(target.ident)
        user.uses[target.ident] = uncertain if previous is None else previous and uncertain
        target.used_by.add(user.ident)

    def _analyse(self) -> None:
        for symbol in list(self.symbols.values()):
            if symbol.kind == "module":
                self._analyse_module(symbol)
            elif symbol.kind == "class":
                node = symbol.nodes[0]
                assert isinstance(node, ast.ClassDef)
                scope = Scope(self, symbol, None)
                for expression in [*node.bases, *node.decorator_list]:
                    scope.visit(expression)
            elif symbol.kind in ("function", "method", "property"):
                for node in symbol.nodes:
                    if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                        Scope(self, symbol, node).walk()
            else:
                for node in symbol.nodes:
                    if isinstance(node, (ast.Assign, ast.AnnAssign)) and symbol.kind != "attribute":
                        scope = Scope(self, symbol, None)
                        if isinstance(node, ast.AnnAssign):
                            scope.visit(node.annotation)
                        if node.value is not None:
                            scope.visit(node.value)

    def _analyse_module(self, symbol: Symbol) -> None:
        """Code run at import time that is not the definition of a symbol."""
        scope = Scope(self, symbol, None)
        for node in symbol.module.tree.body:
            if isinstance(node, ast.If) and isinstance(node.test, ast.Compare):
                if getattr(node.test.left, "id", "") == "__name__":
                    for statement in node.body:
                        scope.visit(statement)


class Scope:
    """Name and type resolution inside one function (or one class or module body)."""

    def __init__(self, project: Project, symbol: Symbol, node: FunctionNode | None) -> None:
        self.project = project
        self.symbol = symbol
        self.module = symbol.module
        self.node = node
        self.locals: set[str] = set()
        self.types: dict[str, Type | None] = {}
        self.owner: Symbol | None = None
        self.enclosing: Scope | None = None
        if node is None:
            return
        parent = symbol.parent
        if parent is not None and parent.kind == "class":
            self.owner = parent
        elif parent is not None and parent.kind in ("function", "method"):
            outer = parent.nodes[0]
            assert isinstance(outer, (ast.FunctionDef, ast.AsyncFunctionDef))
            self.enclosing = Scope(project, parent, outer)
            self.owner = self.enclosing.owner
        self._bind(node)

    def _own_nodes(self) -> Iterator[ast.AST]:
        """The nodes of the function body, nested definitions excluded."""
        assert self.node is not None
        stack: list[ast.AST] = list(self.node.body)
        while stack:
            node = stack.pop(0)
            yield node
            if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                stack = list(ast.iter_child_nodes(node)) + stack

    def _bind(self, node: FunctionNode) -> None:
        arguments = node.args
        every = [*arguments.posonlyargs, *arguments.args, *arguments.kwonlyargs]
        every += [a for a in (arguments.vararg, arguments.kwarg) if a is not None]
        declared: set[str] = set()
        for argument in every:
            self.locals.add(argument.arg)
            declared.add(argument.arg)
            if argument not in (arguments.vararg, arguments.kwarg):
                self.types[argument.arg] = self.project.annotation_type(self.module, argument.annotation)
        positional = [*arguments.posonlyargs, *arguments.args]
        if self.owner is not None and self.symbol.parent is self.owner and positional:
            if "staticmethod" not in _decorators(node) and positional[0].arg in ("self", "cls"):
                self.types[positional[0].arg] = Type(frozenset({self.owner.ident}))
        nodes = list(self._own_nodes())
        for item in nodes:
            if isinstance(item, ast.Name) and isinstance(item.ctx, ast.Store):
                self.locals.add(item.id)
            elif isinstance(item, ast.ExceptHandler) and item.name:
                self.locals.add(item.name)
            elif isinstance(item, ast.AnnAssign) and isinstance(item.target, ast.Name):
                declared.add(item.target.id)
                self.types[item.target.id] = self.project.annotation_type(self.module, item.annotation)
        for _ in range(3):
            found: dict[str, list[Type | None]] = {}
            for item in nodes:
                self._bindings(item, found)
            for name, values in found.items():
                if name in declared:
                    continue
                result: Type | None = None
                if all(value is not None for value in values):
                    for value in values:
                        result = _union(result, value)
                self.types[name] = result

    def _assign(self, target: ast.expr, value: Type | None, found: dict[str, list[Type | None]]) -> None:
        if isinstance(target, ast.Name):
            found.setdefault(target.id, []).append(value)
        elif isinstance(target, (ast.Tuple, ast.List)):
            for index, part in enumerate(target.elts):
                item = None
                if value is not None:
                    item = value.items[index] if index < len(value.items) else value.element
                self._assign(part, item, found)

    def _bindings(self, node: ast.AST, found: dict[str, list[Type | None]]) -> None:
        if isinstance(node, ast.Assign):
            if not _is_none(node.value):
                for target in node.targets:
                    self._assign(target, self.infer(node.value), found)
        elif isinstance(node, ast.NamedExpr):
            self._assign(node.target, self.infer(node.value), found)
        elif isinstance(node, (ast.For, ast.AsyncFor, ast.comprehension)):
            iterable = self.infer(node.iter)
            self._assign(node.target, None if iterable is None else iterable.element or iterable.key, found)
        elif isinstance(node, ast.ExceptHandler) and node.name and node.type is not None:
            found.setdefault(node.name, []).append(self.project.annotation_type(self.module, node.type))
        elif isinstance(node, (ast.With, ast.AsyncWith)):
            for item in node.items:
                if item.optional_vars is not None:
                    self._assign(item.optional_vars, None, found)

    def lookup(self, name: str) -> Symbol | None:
        """The symbol a loaded name refers to, or None for locals and foreign names."""
        scope: Scope | None = self
        while scope is not None:
            nested = scope.symbol.members.get(name) if scope.node is not None else None
            if nested is not None:
                return nested
            if name in scope.locals:
                return None
            scope = scope.enclosing
        return self.project.module_name(self.module, name)

    def members(self, base: ast.expr, name: str) -> list[Symbol]:
        """The possible targets of ``base.name``."""
        symbols = self.project.symbols
        if isinstance(base, ast.Name):
            target = self.lookup(base.id)
            if target is not None and target.kind == "class":
                found = self.project.member(target, name)
                return [] if found is None else [found]
            if target is not None and target.kind == "module":
                found = target.members.get(name)
                return [] if found is None else [found]
        if (
            isinstance(base, ast.Call)
            and isinstance(base.func, ast.Name)
            and base.func.id == "super"
            and self.owner is not None
        ):
            inherited = [self.project.member(b, name) for b in self.project.bases(self.owner)]
            return [item for item in inherited if item is not None][:1]
        inferred = self.infer(base)
        result: list[Symbol] = []
        if inferred is not None:
            for ident in sorted(inferred.classes):
                found = self.project.member(symbols[ident], name)
                if found is not None and found not in result:
                    result.append(found)
        return result

    def infer(self, node: ast.expr | None) -> Type | None:
        if node is None:
            return None
        if isinstance(node, ast.Name):
            scope: Scope | None = self
            while scope is not None:
                if node.id in scope.types or node.id in scope.locals:
                    return scope.types.get(node.id)
                scope = scope.enclosing
            return None
        if isinstance(node, ast.Attribute):
            types: list[Type | None] = [
                self.project.attribute_type(item)
                for item in self.members(node.value, node.attr)
                if item.kind in ("property", "attribute", "field")
            ]
            result: Type | None = None
            for item in types:
                result = _union(result, item)
            return result
        if isinstance(node, ast.Call):
            return self._call_type(node)
        if isinstance(node, ast.IfExp):
            if _is_none(node.body):
                return self.infer(node.orelse)
            if _is_none(node.orelse):
                return self.infer(node.body)
            first, second = self.infer(node.body), self.infer(node.orelse)
            return None if first is None or second is None else _union(first, second)
        if isinstance(node, ast.NamedExpr):
            return self.infer(node.value)
        if isinstance(node, ast.Tuple):
            return Type(items=tuple(self.infer(item) for item in node.elts))
        if isinstance(node, ast.Subscript):
            base = self.infer(node.value)
            if base is None:
                return None
            index = node.slice
            if base.items and isinstance(index, ast.Constant) and isinstance(index.value, int):
                return base.items[index.value] if -len(base.items) <= index.value < len(base.items) else None
            return None if isinstance(index, ast.Slice) else base.element
        return None

    def _call_type(self, node: ast.Call) -> Type | None:
        function = node.func
        if isinstance(function, ast.Name):
            target = self.lookup(function.id)
            if target is None:
                if function.id == "enumerate" and node.args:
                    inner = self.infer(node.args[0])
                    return None if inner is None else Type(element=Type(items=(None, inner.element)))
                if function.id in ("list", "reversed", "sorted", "tuple") and node.args:
                    return self.infer(node.args[0])
                return None
            if target.kind == "class":
                return Type(frozenset({target.ident}))
            if target.kind == "function":
                return self.project.returns(target)
            return None
        if isinstance(function, ast.Attribute):
            targets = self.members(function.value, function.attr)
            if targets:
                result: Type | None = None
                for target in targets:
                    if target.kind == "class":
                        result = _union(result, Type(frozenset({target.ident})))
                    elif target.kind in ("method", "function"):
                        result = _union(result, self.project.returns(target))
                return result
            base = self.infer(function.value)
            if base is None:
                return None
            if function.attr in ("pop", "popleft", "get", "setdefault"):
                return base.element
            if function.attr == "items" and base.key is not None:
                return Type(element=Type(items=(base.key, base.element)))
            if function.attr == "values" and base.key is not None:
                return Type(element=base.element)
        return None

    def walk(self) -> None:
        """Record what the function uses, its signature included."""
        node = self.node
        assert node is not None
        arguments = node.args
        every = [*arguments.posonlyargs, *arguments.args, *arguments.kwonlyargs, arguments.vararg, arguments.kwarg]
        outside = Scope(self.project, self.symbol, None)
        for argument in every:
            if argument is not None and argument.annotation is not None:
                outside.visit(argument.annotation)
        for expression in [*arguments.defaults, *arguments.kw_defaults, node.returns, *node.decorator_list]:
            if expression is not None:
                outside.visit(expression)
        for statement in node.body:
            self.visit(statement)

    def visit(self, node: ast.AST) -> None:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            nested = self.symbol.members.get(node.name)
            if nested is not None:
                self.project._link(self.symbol, nested)
            return
        if isinstance(node, ast.Name):
            if not isinstance(node.ctx, ast.Store):
                target = self.lookup(node.id)
                if target is not None:
                    self.project._link(self.symbol, target)
            return
        if isinstance(node, ast.Attribute):
            targets = self.members(node.value, node.attr)
            for target in targets:
                self.project._link(self.symbol, target, len(targets) > 1)
            if not targets:
                self._note_unresolved(node)
            # "self.x" needs no link to "self"; "Class.x" also uses the class.
            self.visit(node.value)
            return
        for child in ast.iter_child_nodes(node):
            self.visit(child)

    def _is_foreign(self, name: str) -> bool:
        """Whether ``name`` is a parameter annotated with a type from outside the package."""
        annotation = _parameter_annotations(self.node).get(name) if self.node is not None else None
        if annotation is None:
            return False
        return self.project.annotation_type(self.module, annotation) is None

    def _note_unresolved(self, node: ast.Attribute) -> None:
        """Remember accesses that may target the package but cannot be resolved."""
        names = {s.name for s in self.project.symbols.values() if s.parent is not None and s.parent.kind == "class"}
        if node.attr not in names or node.attr.startswith("__"):
            return
        base = node.value
        inner: ast.expr = base
        while isinstance(inner, (ast.Attribute, ast.Subscript, ast.Call)):
            inner = inner.func if isinstance(inner, ast.Call) else inner.value
        if isinstance(inner, ast.Name):
            if inner.id == "super" or (inner.id not in self.locals and self.lookup(inner.id) is None):
                return  # a builtin, a foreign module such as logging, or a foreign base class
            if self._is_foreign(inner.id):
                return
        if self.infer(base) is not None:
            return
        text = _source_segment(self.module.text, node) or node.attr
        self.project.unresolved.setdefault(self.symbol.ident, set()).add(" ".join(text.split()))


# ---------------------------------------------------------------------------
# Text and links
# ---------------------------------------------------------------------------

_IDENTIFIER = re.compile(r"(?<![\w.])[A-Za-z_]\w*(?:\.[A-Za-z_]\w*)*")
_INLINE = re.compile(r":(?:class|func|meth|data|attr|mod):`~?([^`]+)`|``([^`]+)``|`([^`]+)`|\*\*([^*]+)\*\*")
_STRING = re.compile(r"(\"(?:\\.|[^\"\\])*\"|'(?:\\.|[^'\\])*')")


def escape(text: str) -> str:
    return html.escape(text, quote=True)


class Linker:
    """Turn names found in prose and signatures into links, from the point of view of a symbol."""

    def __init__(self, project: Project) -> None:
        self.project = project
        unique: dict[str, list[Symbol]] = {}
        for symbol in project.symbols.values():
            if symbol.qual:
                unique.setdefault(symbol.name, []).append(symbol)
        self.unique = {name: found[0] for name, found in unique.items() if len(found) == 1}
        self.top: dict[str, Symbol] = {}
        for name, symbols in unique.items():
            top = [s for s in symbols if s.parent is not None and s.parent.kind == "module"]
            if len(top) == 1:
                self.top[name] = top[0]

    def resolve(self, name: str, context: Symbol | None) -> Symbol | None:
        project = self.project
        first, _, rest = name.partition(".")
        if first == PACKAGE and rest:
            first, _, rest = rest.partition(".")
        symbol: Symbol | None = None
        if context is not None:
            node = context.nodes[0]
            parameters = _parameter_annotations(node)
            owner = context
            while owner.kind != "class" and owner.parent is not None and owner.parent.kind != "module":
                owner = owner.parent
            if owner.kind != "class" and owner.parent is not None and owner.parent.kind == "class":
                owner = owner.parent
            if owner.kind != "class" and context.parent is not None and context.parent.kind == "class":
                owner = context.parent
            if first == "self" and rest and owner.kind == "class":
                first, _, rest = rest.partition(".")
                symbol = project.member(owner, first)
                if symbol is None:
                    return None
            elif first in parameters:
                inferred = project.annotation_type(context.module, parameters[first])
                if not rest or inferred is None or len(inferred.classes) != 1:
                    return None
                symbol = project.symbols[next(iter(inferred.classes))]
            elif owner.kind == "class" and project.member(owner, first) is not None:
                symbol = project.member(owner, first)
            else:
                symbol = project.module_name(context.module, first)
        if symbol is None:
            # A bare "logger" or "verify" is a variable or a command, not the module.
            if first in project.modules and (rest or first.startswith("_")):
                symbol = project.modules[first].symbol
            elif first in self.top:
                symbol = self.top[first]
            elif "_" in first.strip("_") and first in self.unique:
                symbol = self.unique[first]
            else:
                return None
        while rest:
            part, _, rest = rest.partition(".")
            if symbol.kind == "class":
                found = project.member(symbol, part)
            else:
                found = symbol.members.get(part)
            if found is None:
                return None
            symbol = found
        return symbol

    def anchor(self, target: Symbol, label: str, root: str = "") -> str:
        css = ' class="internal-link"' if target.internal else ""
        return f'<a href="{root}{escape(target.url)}"{css}>{escape(label)}</a>'

    def expression(self, text: str, context: Symbol | None) -> str:
        """Code (an annotation, a default, a code span) with every package name linked."""
        output = []
        for index, part in enumerate(_STRING.split(text)):
            if index % 2:
                output.append(escape(part))
                continue
            position = 0
            for match in _IDENTIFIER.finditer(part):
                after = part[match.end() :]
                if after.startswith("=") and not after.startswith("=="):
                    continue  # a keyword argument, as in fmt="json"
                words = match[0].split(".")
                for size in range(len(words), 0, -1):
                    label = ".".join(words[:size])
                    target = self.resolve(label, context)
                    if target is not None:
                        output.append(escape(part[position : match.start()]))
                        output.append(self.anchor(target, label))
                        position = match.start() + len(label)
                        break
            output.append(escape(part[position:]))
        return "".join(output)

    def _plain(self, text: str, context: Symbol | None) -> str:
        """Prose outside backticks: only unmistakable names are linked."""
        output = []
        position = 0
        for match in _IDENTIFIER.finditer(text):
            word = match[0]
            distinctive = "_" in word.strip("_") or (
                word[:1].isupper() and sum(c.isupper() for c in word) >= 2 and not word.isupper()
            )
            if word not in ("Logger", "Redactor") and not distinctive:
                continue
            target = self.top.get(word)
            if target is None:
                continue
            output.append(escape(text[position : match.start()]))
            output.append(self.anchor(target, word))
            position = match.end()
        output.append(escape(text[position:]))
        return "".join(output)

    def inline(self, text: str, context: Symbol | None) -> str:
        output = []
        position = 0
        for match in _INLINE.finditer(text):
            output.append(self._plain(text[position : match.start()], context))
            position = match.end()
            if match[4] is not None:
                output.append(f"<strong>{self.inline(match[4], context)}</strong>")
                continue
            code = match[1] or match[2] or match[3]
            output.append(f"<code>{self.expression(code, context)}</code>")
        output.append(self._plain(text[position:], context))
        return "".join(output)

    def blocks(self, lines: Sequence[str], context: Symbol | None) -> str:
        """Paragraphs, bullet lists and indented code blocks."""
        output: list[str] = []
        paragraph: list[str] = []
        items: list[str] = []
        code: list[str] = []

        def flush() -> None:
            if paragraph:
                text = " ".join(paragraph)
                if text.endswith("::"):
                    text = text[:-1]
                output.append(f"<p>{self.inline(text, context)}</p>")
                paragraph.clear()
            if items:
                rendered = "".join(f"<li>{self.inline(item, context)}</li>" for item in items)
                output.append(f"<ul>{rendered}</ul>")
                items.clear()

        def flush_code() -> None:
            if code:
                text = textwrap.dedent("\n".join(code)).strip("\n")
                output.append(f"<pre><code>{escape(text)}</code></pre>")
                code.clear()

        for line in lines:
            stripped = line.strip()
            if line.startswith("    ") and not paragraph and not items:
                code.append(line)
            elif not stripped:
                if code:
                    code.append("")
                flush()
            else:
                flush_code()
                if line.startswith(("* ", "- ")):
                    if paragraph:
                        flush()
                    items.append(stripped[2:])
                elif items and line.startswith(" "):
                    items[-1] += f" {stripped}"
                else:
                    if items:
                        flush()
                    paragraph.append(stripped)
        flush()
        flush_code()
        return "".join(output)


def _parameter_annotations(node: ast.AST) -> dict[str, ast.expr | None]:
    if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
        return {}
    arguments = node.args
    every = [*arguments.posonlyargs, *arguments.args, *arguments.kwonlyargs, arguments.vararg, arguments.kwarg]
    return {a.arg: a.annotation for a in every if a is not None and a.arg not in ("self", "cls")}


# ---------------------------------------------------------------------------
# Signatures
# ---------------------------------------------------------------------------


@dataclass
class Parameter:
    label: str  # with its "*" or "**"
    name: str
    annotation: str
    default: str


@functools.lru_cache(maxsize=64)
def _encoded_lines(text: str) -> tuple[bytes, ...]:
    """The lines of a source text, encoded because syntax trees count columns in bytes."""
    return tuple(line.encode("utf-8") for line in text.split("\n"))


def _source_segment(text: str, node: ast.AST) -> str:
    """Like ``ast.get_source_segment``, which splits the whole text again at every call."""
    start, end = getattr(node, "lineno", None), getattr(node, "end_lineno", None)
    if start is None or end is None:
        return ""
    lines = list(_encoded_lines(text)[start - 1 : end])
    lines[-1] = lines[-1][: getattr(node, "end_col_offset")]
    lines[0] = lines[0][getattr(node, "col_offset") :]
    return b"\n".join(lines).decode("utf-8")


def _segment(module: Module, node: ast.AST | None) -> str:
    """The source text of an expression on one line (``ast.unparse`` varies between versions)."""
    if node is None:
        return ""
    text = _source_segment(module.text, node)
    text = re.sub(r"\s*\n\s*", " ", text)
    return text.replace("( ", "(").replace("[ ", "[").replace(", )", ")").replace(", ]", "]")


def parameters(module: Module, node: FunctionNode) -> list[Parameter]:
    """Every parameter in order, with "/" and "*" separators as parameters without a name."""
    arguments = node.args
    positional = [*arguments.posonlyargs, *arguments.args]
    defaults: list[ast.expr | None] = [None] * (len(positional) - len(arguments.defaults))
    defaults += list(arguments.defaults)

    def make(argument: ast.arg, default: ast.expr | None, star: str = "") -> Parameter:
        return Parameter(
            star + argument.arg, argument.arg, _segment(module, argument.annotation), _segment(module, default)
        )

    result = []
    for index, (argument, default) in enumerate(zip(positional, defaults)):
        result.append(make(argument, default))
        if index + 1 == len(arguments.posonlyargs):
            result.append(Parameter("/", "", "", ""))
    if arguments.vararg is not None:
        result.append(make(arguments.vararg, None, "*"))
    elif arguments.kwonlyargs:
        result.append(Parameter("*", "", "", ""))
    result += [make(a, d) for a, d in zip(arguments.kwonlyargs, arguments.kw_defaults)]
    if arguments.kwarg is not None:
        result.append(make(arguments.kwarg, None, "**"))
    return result


def documented_parameters(symbol: Symbol) -> list[Parameter]:
    """The parameters a caller passes: no ``self``, ``cls`` or separators."""
    node = symbol.nodes[0]
    if symbol.kind == "class":
        init = symbol.members.get("__init__")
        if init is None:
            return []
        symbol, node = init, init.nodes[0]
    if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
        return []
    found = [p for p in parameters(symbol.module, node) if p.name]
    if symbol.parent is not None and symbol.parent.kind == "class" and found and found[0].name in ("self", "cls"):
        found = found[1:]
    return found


def signature(symbol: Symbol, linker: Linker) -> str:
    module = symbol.module
    name = escape(symbol.name)
    node = symbol.nodes[0]
    if isinstance(node, ast.ClassDef):
        bases = ", ".join(linker.expression(_segment(module, b), symbol) for b in node.bases)
        decorators = "".join(f"@{linker.expression(_segment(module, d), symbol)}\n" for d in node.decorator_list)
        return f"{decorators}class <b>{name}</b>" + (f"({bases})" if bases else "")
    if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
        parts = []
        for item in parameters(module, node):
            text = escape(item.label)
            if item.annotation:
                text += f": {linker.expression(item.annotation, symbol)}"
            if item.default:
                equals = " = " if item.annotation else "="
                text += equals + linker.expression(item.default, symbol)
            parts.append(text)
        returns = _segment(module, node.returns)
        tail = f" -&gt; {linker.expression(returns, symbol)}" if returns else ""
        prefix = "async def " if isinstance(node, ast.AsyncFunctionDef) else "def "
        if symbol.kind == "property":
            prefix = "@property\n" + prefix
        elif "contextmanager" in _decorators(node):
            prefix = "@contextmanager\n" + prefix
        head = f"{prefix}<b>{name}</b>("
        single = re.sub(r"<[^>]+>", "", head + ", ".join(parts) + ")" + tail)
        if len(html.unescape(single.split("\n")[-1])) > 80:
            return head + "".join(f"\n    {part}," for part in parts) + "\n)" + tail
        return head + ", ".join(parts) + ")" + tail
    if symbol.kind == "attribute":
        annotation = ""
        if isinstance(node, ast.AnnAssign):
            annotation = _segment(module, node.annotation)
        else:
            inferred = linker.project.attribute_type(symbol)
            if inferred is not None and inferred.classes:
                names = sorted(linker.project.symbols[i].name for i in inferred.classes)
                annotation = " | ".join(names)
        tail = f": {linker.expression(annotation, symbol.parent)}" if annotation else ""
        return f"self.<b>{name}</b>{tail}"
    if isinstance(node, (ast.Assign, ast.AnnAssign)):
        annotation = _segment(module, node.annotation) if isinstance(node, ast.AnnAssign) else ""
        value = _segment(module, node.value)
        if isinstance(node, ast.Assign) and any(isinstance(t, ast.Tuple) for t in node.targets):
            value = f"... # one of several names bound to {value}"
        if len(value) > 160:
            value = value[:157] + "..."
        text = f"<b>{name}</b>"
        if annotation:
            text += f": {linker.expression(annotation, symbol.parent)}"
        if value:
            text += f" = {linker.expression(value, symbol.parent)}"
        return text
    return f"<b>{name}</b>"


# ---------------------------------------------------------------------------
# Hand written pages. Every symbol named here must exist, or the build fails.
# ---------------------------------------------------------------------------

TAGLINE = (
    "simple_ctx_log writes each log entry with the call stack and the logical context that led to it, "
    "masks values whose name looks secret, and can chain entries with hashes so that changes to a "
    "log file are detected. Standard library only."
)

QUICK_START = """from simple_ctx_log import Logger

logger = Logger()


def greet(name):
    logger.info(f"Hello {name}")


greet("world")"""

TASKS: tuple[tuple[str, str, tuple[str, ...]], ...] = (
    ("Log a message with its call stack", "Create a `Logger`, then call `info` or another level.",
     ("logger:Logger", "logger:Logger.info", "logger:Logger.log")),
    ("Log an exception with the arguments of each frame", "Call `exception` inside `except`.",
     ("logger:Logger.exception",)),
    ("Use the standard logging module", "Add a `ContextHandler`, or give your handler a `ContextFormatter`.",
     ("handler:ContextHandler", "handler:ContextFormatter")),
    ("Attach a request id to everything logged in a block", "Wrap the block in `context`.",
     ("logger:Logger.context", "logger:Logger.push_context")),
    ("Mask a secret", "Extend `DEFAULT_REDACT` and pass it as `redact=`.",
     ("_redact:DEFAULT_REDACT", "_redact:Redactor", "_redact:Redactor.is_sensitive")),
    ("Choose which frames and values are shown", "The capture options of `Logger`: boundary, depth, lengths.",
     ("logger:Logger.__init__", "_introspect:CaptureOptions")),
    ("Write JSON instead of a tree", "Pass `fmt=\"json\"` to `Logger` or `ContextHandler`.",
     ("_format:JsonFormatter", "_format:TextFormatter")),
    ("Write to a file and rotate it", "Pass `log_file`, `max_bytes` and `backup_count` to `Logger`.",
     ("logger:Logger.__init__", "logger:Logger.close", "_sink:FileSink")),
    ("Sign a log", "Pass `signing_key` (or `hash_chain=True`) to `Logger` or `ContextHandler`.",
     ("logger:Logger.__init__", "signer:LogSigner")),
    ("Verify a signed log", "From Python or with `python -m simple_ctx_log verify`.",
     ("verify:verify_files", "verify:VerifyResult", "__main__:main")),
    ("Check signed output I captured myself", "Split it into messages and recompute the chain.",
     ("signer:parse_signed_logs", "signer:recompute_hash_chain")),
)

PATHS: tuple[tuple[str, str, str, tuple[tuple[str, str], ...]], ...] = (
    (
        "logger-path",
        "From Logger.info() to the file",
        "One call on a `Logger`, in order. Filtering comes first, so a filtered call costs almost nothing.",
        (
            ("logger:Logger.info", "The entry point. `debug`, `warning`, `error`, `critical` and `log` are alike."),
            ("logger:Logger._log", "The guard around everything: nothing raises into the application."),
            ("logger:Logger.is_enabled", "Entries below the level stop here, before any introspection."),
            ("logger:Logger._bare_record", "A minimal `LogRecord` made without running user code, used if the rest "
             "fails or if a `__repr__` logs while being rendered."),
            ("logger:Logger._full_record", "Adds everything that may run user code: message, context, stack, exception."),
            ("_context:rendered_context", "The values of `context(...)`, rendered and redacted."),
            ("_introspect:find_caller", "Finds the first frame outside the package."),
            ("_introspect:capture_frames", "Walks up the stack, applies the boundary, renders arguments, attributes "
             "and parent objects."),
            ("handler:build_exception_info", "Only with an exception: its traceback and chain of causes."),
            ("logger:Logger._write", "Renders once and hands the text to each destination."),
            ("_format:TextFormatter.format", "The tree (or `JsonFormatter.format` with `fmt=\"json\"`)."),
            ("_sink:_Sink.write", "Common entry of `FileSink` and `StreamSink`."),
            ("_sink:_run", "Queues the write if this thread is already writing, so no thread waits while holding a lock."),
            ("_sink:_drain", "Performs the queued writes of this thread."),
            ("_sink:FileSink._write_now", "Takes the thread lock, then the file lock."),
            ("_sink:FileSink._write_locked", "Reopens or resumes the file if it changed, rotates, appends."),
            ("_sink:FileSink._encode", "Signs inside the lock, so the order in the file is the order of the chain."),
            ("signer:attach_hash", "Puts the hash on the entry in the text or JSON form."),
            ("_sink:FileSink._append", "`os.write`, with truncation of a partial write when the file is locked."),
            ("_sink:FileSink._advance", "Updates the checkpoint, through `write_checkpoint`."),
        ),
    ),
    (
        "handler-path",
        "Through the standard logging module",
        "A `logging` call on a logger that has a `ContextHandler`. The stack can only be read while that "
        "call is still running.",
        (
            ("handler:ContextHandler.emit", "Called by `logging` with its `logging.LogRecord`."),
            ("handler:ContextFormatter.format", "Looks up the stack for the frame of the logging call."),
            ("handler:_is_handled_by", "Makes sure that the running call is the one that made this record."),
            ("handler:ContextFormatter._build_record", "Turns the stdlib record into the package's `LogRecord`."),
            ("handler:_message", "The %-formatted message, kept readable if the arguments are wrong."),
            ("_introspect:capture_frames", "The same capture as for `Logger`."),
            ("handler:build_exception_info", "For `exc_info=` and `log.exception`."),
            ("handler:_extra_fields", "The `extra=` fields, shown in the context line."),
            ("_format:TextFormatter.format", "Same renderers as `Logger`."),
            ("_sink:_Sink.write", "Same sinks, signing and rotation as `Logger`."),
        ),
    ),
    (
        "verify-path",
        "What verify does",
        "Recompute the chain from the files and compare it with what they hold.",
        (
            ("__main__:main", "`python -m simple_ctx_log verify FILE...`"),
            ("__main__:_load_key", "The key comes from a variable or a file, never from the command line."),
            ("verify:verify_files", "Reads the files oldest first; the chain continues from one to the next."),
            ("signer:read_checkpoint", "If given: how many entries there were, and the last hash."),
            ("verify:_decoded_lines", "Strict UTF-8: altered bytes are a failure."),
            ("signer:iter_records", "Groups lines into (message, hash)."),
            ("signer:LogSigner.sign", "The same function that signed recomputes each hash."),
            ("verify:VerifyResult", "Intact, or the first bad entry with its file and line."),
        ),
    ),
)


# ---------------------------------------------------------------------------
# Pages
# ---------------------------------------------------------------------------


class Site:
    """Render the pages of a project into a mapping of relative path to content."""

    def __init__(self, project: Project) -> None:
        self.project = project
        self.linker = Linker(project)
        self.pages: list[tuple[str, str]] = [("index.html", "Home"), ("architecture.html", "Architecture")]
        self.pages += [(f"{m.key}.html", m.dotted) for m in project.modules.values()]
        self.pages.append(("symbols.html", "All symbols"))

    def symbol(self, ident: str) -> Symbol:
        found = self.project.symbols.get(ident)
        if found is None:
            raise SystemExit(f"tools/build_docs.py names a symbol that does not exist: {ident}")
        return found

    def build(self) -> dict[str, str]:
        files = {
            "style.css": STYLE,
            "site.js": SCRIPT,
            "search-index.js": self.search_index(),
            ".nojekyll": "",
            "index.html": self.home(),
            "architecture.html": self.architecture(),
            "symbols.html": self.index_page(),
        }
        for module in self.project.modules.values():
            files[f"{module.key}.html"] = self.module_page(module)
            files[f"source/{module.key}.html"] = self.source_page(module)
        return files

    # --- frame ---------------------------------------------------------------------------

    def page(
        self,
        filename: str,
        title: str,
        crumbs: Sequence[tuple[str, str]],
        content: str,
        outline: str = "",
        module: Module | None = None,
        root: str = "",
    ) -> str:
        trail = "".join(
            f'<li><a href="{root}{escape(url)}">{escape(label)}</a></li>' if url
            else f'<li aria-current="page">{escape(label)}</li>'
            for label, url in crumbs
        )
        groups = {False: [], True: []}  # type: ignore[var-annotated]
        for item in self.project.modules.values():
            current = ' aria-current="page"' if item is module else ""
            css = ' class="internal"' if item.symbol.internal else ""
            groups[item.symbol.internal].append(
                f'<li{css}><a href="{root}{item.key}.html"{current}>{escape(item.key)}</a></li>'
            )

        def top(url: str, label: str) -> str:
            current = ' aria-current="page"' if url == filename else ""
            return f'<li><a href="{root}{url}"{current}>{label}</a></li>'

        neighbours = ""
        names = [name for name, _ in self.pages]
        if filename in names:
            index = names.index(filename)
            links = []
            if index > 0:
                url, label = self.pages[index - 1]
                links.append(f'<a rel="prev" href="{root}{url}">&#8592; {escape(label)}</a>')
            if index + 1 < len(self.pages):
                url, label = self.pages[index + 1]
                links.append(f'<a class="next" rel="next" href="{root}{url}">{escape(label)} &#8594;</a>')
            neighbours = f'<nav class="pager" aria-label="Previous and next page">{"".join(links)}</nav>'
        here = f'<section aria-label="On this page"><h2>On this page</h2>{outline}</section>' if outline else ""
        return (
            "<!DOCTYPE html>\n"
            '<html lang="en">\n<head>\n<meta charset="utf-8">\n'
            '<meta name="viewport" content="width=device-width, initial-scale=1">\n'
            '<meta name="color-scheme" content="light dark">\n'
            f"<title>{escape(title)} | {PACKAGE} documentation</title>\n"
            f'<link rel="stylesheet" href="{root}style.css">\n'
            "</head>\n"
            f'<body data-root="{root}">\n'
            '<a class="skip" href="#content">Skip to content</a>\n'
            '<header class="top">\n'
            f'<a class="brand" href="{root}index.html">{PACKAGE}</a>\n'
            '<div class="search" role="search" hidden>'
            '<label class="visually-hidden" for="search">Search symbols</label>'
            '<input id="search" type="search" placeholder="Search symbols ( / )" autocomplete="off" '
            'role="combobox" aria-expanded="false" aria-controls="results" aria-autocomplete="list">'
            '<ul id="results" role="listbox" aria-label="Search results" hidden></ul></div>\n'
            '<label class="toggle"><input type="checkbox" id="hide-internal"> Hide internal</label>\n'
            '<a class="menu-link" href="#menu">Menu</a>\n'
            "</header>\n"
            '<div class="layout">\n'
            '<main id="content" tabindex="-1">\n'
            f'<nav aria-label="Breadcrumb"><ol class="crumbs">{trail}</ol></nav>\n'
            f"{content}\n{neighbours}\n"
            "</main>\n"
            '<nav id="menu" class="sidebar" aria-label="Site">\n'
            f"<ul>{top('index.html', 'Home')}{top('architecture.html', 'Architecture')}"
            f"{top('symbols.html', 'All symbols')}</ul>\n"
            f"<h2>Modules</h2><ul>{''.join(groups[False])}</ul>\n"
            f'<div class="internal"><h2>Internal modules</h2><ul>{"".join(groups[True])}</ul></div>\n'
            f"{here}\n</nav>\n"
            "</div>\n"
            f'<script src="{root}search-index.js"></script>\n'
            f'<script src="{root}site.js"></script>\n'
            "</body>\n</html>\n"
        )

    # --- module pages --------------------------------------------------------------------

    def _ordered(self, symbols: Iterable[Symbol]) -> list[Symbol]:
        ranks = {"constant": 1, "alias": 1, "field": 1, "attribute": 3, "class": 0, "function": 2, "method": 2,
                 "property": 2}
        return sorted(symbols, key=lambda s: (s.internal, ranks[s.kind], s.lines[0], s.name))

    def _relations(self, symbol: Symbol) -> str:
        project = self.project

        def links(idents: Iterable[tuple[str, bool]]) -> str:
            rows = []
            public = 0
            for ident, uncertain in idents:
                target = project.symbols[ident]
                label = target.qual if target.qual else target.module.dotted
                if target.module is not symbol.module and target.qual:
                    label = f"{target.module.key}.{label}"
                css = ' class="internal"' if target.internal else ""
                public += not target.internal
                note = ' <span class="note">(depending on type)</span>' if uncertain else ""
                rows.append(f"<li{css}>{self.linker.anchor(target, label)}{note}</li>")
            if not rows:
                return '<p class="none">nothing in the package</p>'
            hidden = "" if public else '<p class="none only-hidden">internal symbols only (hidden)</p>'
            return f'<ul class="refs">{"".join(rows)}</ul>{hidden}'

        def order(ident: str) -> tuple[bool, str]:
            return (project.symbols[ident].module is not symbol.module, ident)

        output = []
        for title, found in (("Overrides", project.overrides(symbol)), ("Overridden by", project.overridden_by(symbol))):
            if found:
                output.append(f"<div><h5>{title}</h5>{links((s.ident, False) for s in found)}</div>")
        if symbol.kind not in ("attribute", "field"):
            output.append(f"<div><h5>Uses</h5>{links((i, symbol.uses[i]) for i in sorted(symbol.uses, key=order))}</div>")
        used_by = set(symbol.used_by)
        title = "Used by"
        if symbol.name == "__init__" and symbol.parent is not None:
            used_by |= {
                i for i in symbol.parent.used_by
                if project.symbols[i].kind in ("function", "method", "property")
                and project.symbols[i].parent is not symbol.parent
            }
            title = "Used by (constructors of the class included)"
        output.append(f"<div><h5>{title}</h5>{links((i, False) for i in sorted(used_by, key=order))}</div>")
        return f'<div class="relations">{"".join(output)}</div>'

    def _source_links(self, symbol: Symbol) -> str:
        key = symbol.module.key
        return " ".join(
            f'<a class="source" href="source/{key}.html#L{line}">{escape(symbol.module.filename)}:{line}</a>'
            for line in symbol.lines
        )

    def _definition_list(self, title: str, rows: Sequence[tuple[str, str]]) -> str:
        if not rows:
            return ""
        body = "".join(f"<dt>{term}</dt><dd>{text}</dd>" for term, text in rows)
        return f"<h5>{title}</h5><dl>{body}</dl>"

    def _details(self, symbol: Symbol) -> str:
        linker = self.linker
        doc = symbol.doc
        context = symbol
        if symbol.kind in ("constant", "alias", "field", "attribute") and symbol.parent is not None:
            context = symbol.parent
        output = [linker.blocks(doc.body, context)]
        if symbol.kind != "class":
            rows = []
            for item in documented_parameters(symbol) if symbol.kind != "property" else []:
                term = f"<code>{escape(item.label)}</code>"
                if item.annotation:
                    term += f' <code class="type">{linker.expression(item.annotation, symbol)}</code>'
                if item.default:
                    term += f' <span class="note">default <code>{linker.expression(item.default, symbol)}</code></span>'
                text = doc.args.get(item.name, doc.args.get(item.label, ""))
                rows.append((term, linker.inline(text, symbol)))
            output.append(self._definition_list("Parameters", rows))
            node = symbol.nodes[0]
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and symbol.name != "__init__":
                returns = _segment(symbol.module, node.returns)
                text = doc.returns or doc.yields
                if text or returns not in ("", "None"):
                    typed = f'<code class="type">{linker.expression(returns, symbol)}</code> ' if returns else ""
                    title = "Yields" if doc.yields else "Returns"
                    output.append(f"<h5>{title}</h5><p>{typed}{linker.inline(text, symbol)}</p>")
        rows = [
            (f"<code>{linker.expression(name, symbol)}</code>", linker.inline(text, symbol))
            for name, text in doc.raises.items()
        ]
        output.append(self._definition_list("Raises", rows))
        if doc.example:
            code = "\n".join(doc.example)
            output.append(f"<h5>Example</h5><pre><code>{escape(code)}</code></pre>")
        return "".join(output)

    def _article(self, symbol: Symbol, level: int) -> str:
        css = f"symbol kind-{symbol.kind}" + (" internal" if symbol.internal else "")
        badge = '<span class="badge">internal</span>' if symbol.internal else ""
        heading = f"h{min(level, 4)}"
        members = self._ordered(symbol.members.values())
        inner = "".join(self._article(m, level + 1) for m in members)
        if inner:
            inner = f'<div class="members">{inner}</div>'
        return (
            f'<article class="{css}" id="{escape(symbol.qual)}">'
            f'<{heading}><span class="kind">{KIND_LABELS[symbol.kind]}</span> '
            f'<a href="#{escape(symbol.qual)}">{escape(symbol.qual)}</a> {badge}</{heading}>'
            f'<pre class="signature"><code>{signature(symbol, self.linker)}</code></pre>'
            f'<p class="where">Source: {self._source_links(symbol)}</p>'
            f"{self._details(symbol)}{self._relations(symbol)}{inner}</article>"
        )

    def _table(self, symbols: Sequence[Symbol]) -> str:
        rows = []
        for symbol in symbols:
            css = ' class="internal"' if symbol.internal else ""
            context = symbol if symbol.kind in ("class", "function") else symbol.parent
            rows.append(
                f"<tr{css}><th scope=\"row\">{self.linker.anchor(symbol, symbol.qual)}</th>"
                f'<td class="kind">{KIND_LABELS[symbol.kind]}</td>'
                f"<td>{self.linker.inline(symbol.doc.summary, context)}</td></tr>"
            )
        return f'<table class="summary"><tbody>{"".join(rows)}</tbody></table>'

    def _imports_of(self, module: Module) -> list[str]:
        """The package modules this module imports from."""
        found = set()
        for origin, name in module.imports.values():
            if origin == PACKAGE and name in self.project.modules:
                found.add(name)
            elif origin in self.project.modules:
                found.add(origin)
        return sorted(found - {module.key}, key=list(self.project.modules).index)

    def module_page(self, module: Module) -> str:
        root = module.symbol
        top = self._ordered(root.members.values())
        public = [s for s in top if not s.internal]
        internal = [s for s in top if s.internal]
        outline = []
        for symbol in top:
            css = ' class="internal"' if symbol.internal else ""
            nested = "".join(
                f'<li{" class=" + chr(34) + "internal" + chr(34) if m.internal else ""}>'
                f'<a href="#{escape(m.qual)}">{escape(m.name)}</a></li>'
                for m in self._ordered(symbol.members.values())
                if m.kind in ("method", "property", "function", "class")
            )
            nested = f"<ul>{nested}</ul>" if nested else ""
            outline.append(f'<li{css}><a href="#{escape(symbol.qual)}">{escape(symbol.name)}</a>{nested}</li>')

        imports = self._imports_of(module)
        importers = [m.key for m in self.project.modules.values() if module.key in self._imports_of(m)]

        def modules(keys: Sequence[str]) -> str:
            found = ", ".join(self.linker.anchor(self.project.modules[k].symbol, k) for k in keys)
            return found or "none"

        badge = ' <span class="badge">internal</span>' if root.internal else ""
        content = [
            f"<h1>{escape(module.dotted)}{badge}</h1>",
            self.linker.blocks(root.doc.body, root),
            f'<p class="where">Source: <a class="source" href="source/{module.key}.html">{escape(module.filename)}</a>'
            f"<br>Imports: {modules(imports)}<br>Imported by: {modules(importers)}</p>",
        ]
        if root.doc.example:
            content.append(f"<h5>Example</h5><pre><code>{escape(chr(10).join(root.doc.example))}</code></pre>")
        reexports = []
        for name in module.exports:
            if name not in root.members:
                target = self.project.module_name(module, name)
                if target is not None:
                    reexports.append(target)
        if reexports:
            content.append('<h2 id="-reexports">Exported by the package</h2>' + self._table(reexports))
        used = sorted(root.uses)
        if used:
            links = ", ".join(self.linker.anchor(self.project.symbols[i], self.project.symbols[i].title) for i in used)
            content.append(f"<p>Run as a script, it uses: {links}.</p>")
        if top:
            content.append('<h2 id="-contents">Contents</h2>' + self._table(top))
        if public:
            content.append('<h2 id="-public">Public API</h2>' + "".join(self._article(s, 3) for s in public))
        if internal:
            content.append(
                '<div class="internal"><h2 id="-internal">Internal</h2></div>'
                + "".join(self._article(s, 3) for s in internal)
            )
        return self.page(
            f"{module.key}.html",
            module.dotted,
            [("Home", "index.html"), (module.dotted, "")],
            "".join(content),
            f"<ul>{''.join(outline)}</ul>" if outline else "",
            module,
        )

    def source_page(self, module: Module) -> str:
        definitions: dict[int, list[Symbol]] = {}
        for symbol in self.project.symbols.values():
            if symbol.module is module and symbol.qual and symbol.kind != "attribute":
                for start in symbol.lines:
                    definitions.setdefault(start, []).append(symbol)
        rows = []
        lines = module.text.split("\n")
        if lines and not lines[-1]:
            lines.pop()
        for number, line in enumerate(lines, 1):
            links = "".join(
                f' <a class="doc" href="../{escape(s.url)}">&#8592; docs: {escape(s.qual)}</a>'
                for s in definitions.get(number, ())
            )
            rows.append(
                f'<span class="line" id="L{number}"><a class="number" href="#L{number}">{number}</a>'
                f"<code>{escape(line)}</code>{links}</span>"
            )
        content = (
            f"<h1>{escape(module.filename)}</h1>"
            f'<p>Source of <a href="../{module.key}.html">{escape(module.dotted)}</a>.</p>'
            f'<pre class="listing" tabindex="0">{"".join(rows)}</pre>'
        )
        return self.page(
            f"source/{module.key}.html",
            f"{module.filename} source",
            [("Home", "index.html"), (module.dotted, f"{module.key}.html"), ("source", "")],
            content,
            module=module,
            root="../",
        )

    # --- home ------------------------------------------------------------------------------

    def home(self) -> str:
        linker = self.linker
        tasks = []
        for title, text, idents in TASKS:
            links = ", ".join(linker.anchor(self.symbol(i), self.symbol(i).qual) for i in idents)
            tasks.append(f"<li><h3>{escape(title)}</h3><p>{linker.inline(text, None)}</p><p>{links}</p></li>")
        modules = []
        for module in self.project.modules.values():
            css = ' class="internal"' if module.symbol.internal else ""
            modules.append(
                f'<tr{css}><th scope="row">{linker.anchor(module.symbol, module.key)}</th>'
                f"<td>{linker.inline(module.symbol.doc.summary, module.symbol)}</td></tr>"
            )
        content = (
            f"<h1>{PACKAGE}</h1><p class=\"lead\">{escape(TAGLINE)}</p>"
            f"<pre><code>{escape(QUICK_START)}</code></pre>"
            '<p><a href="architecture.html">How a log call travels through the code</a> &#183; '
            '<a href="symbols.html">All symbols</a></p>'
            f'<h2 id="i-want-to">I want to&#8230;</h2><ul class="tasks">{"".join(tasks)}</ul>'
            f'<h2 id="modules">Modules</h2><table class="summary"><tbody>{"".join(modules)}</tbody></table>'
        )
        return self.page("index.html", "Home", [("Home", "")], content)

    # --- architecture ------------------------------------------------------------------------

    def _diagram(self) -> str:
        """Modules in layers: each one is drawn above everything it imports."""
        keys = list(self.project.modules)
        imports = {k: self._imports_of(self.project.modules[k]) for k in keys}
        depth: dict[str, int] = {}

        def level(key: str, seen: frozenset[str]) -> int:
            if key not in depth:
                depth[key] = 1 + max((level(i, seen | {key}) for i in imports[key] if i not in seen), default=-1)
            return depth[key]

        for key in keys:
            level(key, frozenset())
        layers: dict[int, list[str]] = {}
        for key in keys:
            layers.setdefault(depth[key], []).append(key)
        width, box, height, gap = 720, 132, 34, 76
        positions: dict[str, tuple[int, int]] = {}
        for row, number in enumerate(sorted(layers, reverse=True)):
            # The verification chain stays on the right, so its edges do not cross the logging ones.
            found = sorted(layers[number], key=lambda k: k in ("__main__", "verify", "signer"))
            step = width // len(found)
            for column, key in enumerate(found):
                # A small shift per row keeps vertical edges from running through other boxes.
                shift = (-36, 36)[row % 2] if len(found) == 1 else 0
                positions[key] = (step * column + step // 2 + shift, 12 + row * gap)
        total = 24 + (len(layers) - 1) * gap + height
        edges = []
        for key in keys:
            for target in imports[key]:
                (x1, y1), (x2, y2) = positions[key], positions[target]
                middle = (y1 + height + y2) // 2
                edges.append(
                    f'<path class="edge from-{key} to-{target}" '
                    f'd="M{x1},{y1 + height} C{x1},{middle} {x2},{middle} {x2},{y2}" marker-end="url(#arrow)"/>'
                )
        nodes = []
        for key in keys:
            x, y = positions[key]
            css = "node private" if self.project.modules[key].symbol.internal else "node"
            nodes.append(
                f'<a class="{css}" href="{key}.html" data-module="{key}">'
                f'<rect x="{x - box // 2}" y="{y}" width="{box}" height="{height}" rx="6"/>'
                f'<text x="{x}" y="{y + 22}">{escape(key)}</text></a>'
            )
        return (
            f'<div class="diagram" tabindex="0"><svg viewBox="0 0 {width} {total}" role="group" '
            'aria-label="Module dependencies. Each module points to the modules it imports.">'
            '<defs><marker id="arrow" viewBox="0 0 8 8" refX="7" refY="4" markerWidth="7" markerHeight="7" '
            'orient="auto"><path class="head" d="M0,0 L8,4 L0,8 z"/></marker></defs>'
            f"{''.join(edges)}{''.join(nodes)}</svg></div>"
        )

    def architecture(self) -> str:
        linker = self.linker
        content = [
            "<h1>Architecture</h1>",
            "<p>Every step below links to the function that does it. The arrows of the module diagram "
            "are read from the imports, so they cannot drift from the code.</p>",
        ]
        outline = []
        for anchor, title, introduction, steps in PATHS:
            items = []
            for ident, text in steps:
                symbol = self.symbol(ident)
                css = "step internal-step" if symbol.internal else "step"
                items.append(
                    f'<li class="{css}"><a class="node-link" href="{escape(symbol.url)}">'
                    f"<span>{escape(symbol.qual)}</span><small>{escape(symbol.module.key)}</small></a>"
                    f"<p>{linker.inline(text, symbol)}</p></li>"
                )
            content.append(
                f'<h2 id="{anchor}">{escape(title)}</h2><p>{linker.inline(introduction, None)}</p>'
                f'<ol class="flow">{"".join(items)}</ol>'
            )
            outline.append(f'<li><a href="#{anchor}">{escape(title)}</a></li>')
        rows = []
        for module in self.project.modules.values():
            found = ", ".join(
                linker.anchor(self.project.modules[k].symbol, k) for k in self._imports_of(module)
            )
            rows.append(f'<tr><th scope="row">{linker.anchor(module.symbol, module.key)}</th><td>{found or "nothing"}</td></tr>')
        content.append(
            '<h2 id="modules">Which module depends on which</h2>'
            "<p>An arrow goes from a module to one it imports. Dashed boxes are internal. Each box is a link.</p>"
            f"{self._diagram()}"
            '<table class="summary"><thead><tr><th scope="col">Module</th><th scope="col">Imports</th></tr></thead>'
            f"<tbody>{''.join(rows)}</tbody></table>"
        )
        outline.append('<li><a href="#modules">Module dependencies</a></li>')
        return self.page(
            "architecture.html",
            "Architecture",
            [("Home", "index.html"), ("Architecture", "")],
            "".join(content),
            f"<ul>{''.join(outline)}</ul>",
        )

    # --- index and search ----------------------------------------------------------------

    def _alphabetical(self) -> list[Symbol]:
        return sorted(
            self.project.symbols.values(), key=lambda s: (s.name.strip("_").lower(), s.name, s.ident)
        )

    def index_page(self) -> str:
        groups: dict[str, list[Symbol]] = {}
        for symbol in self._alphabetical():
            groups.setdefault((symbol.name.strip("_")[:1] or "_").upper(), []).append(symbol)
        letters = "".join(f'<li><a href="#-{letter}">{letter}</a></li>' for letter in sorted(groups))
        content = [
            "<h1>All symbols</h1>",
            "<p>Alphabetical, leading underscores ignored.</p>",
            f'<ul class="letters">{letters}</ul>',
        ]
        for letter in sorted(groups):
            items = []
            for symbol in groups[letter]:
                css = ' class="internal"' if symbol.internal else ""
                where = f" in {symbol.module.key}" if symbol.qual else ""
                items.append(
                    f"<li{css}>{self.linker.anchor(symbol, symbol.title)} "
                    f'<span class="note">{KIND_LABELS[symbol.kind]}{escape(where)}</span></li>'
                )
            content.append(f'<h2 id="-{letter}">{letter}</h2><ul class="index">{"".join(items)}</ul>')
        return self.page(
            "symbols.html", "All symbols", [("Home", "index.html"), ("All symbols", "")], "".join(content)
        )

    def search_index(self) -> str:
        rows = [
            [s.name, s.title, s.module.key, KIND_LABELS[s.kind], int(s.internal), s.url]
            for s in self._alphabetical()
        ]
        body = ",\n".join(json.dumps(row) for row in rows)
        return f"window.SYMBOLS = [\n{body}\n];\n"


STYLE = """:root {
  --bg: #ffffff; --panel: #f5f6f8; --text: #1b1f24; --muted: #555d68; --border: #d5d9df;
  --link: #0a55b8; --visited: #6239a8; --accent: #0a55b8; --mark: #fff3bf; --code: #f3f4f6;
}
@media (prefers-color-scheme: dark) {
  :root {
    --bg: #14171b; --panel: #1b1f25; --text: #e4e7eb; --muted: #a6aeb9; --border: #363d47;
    --link: #84b8ff; --visited: #c3a6ff; --accent: #84b8ff; --mark: #3d3512; --code: #1f242b;
  }
}
* { box-sizing: border-box; }
html { scroll-padding-top: 4rem; -webkit-text-size-adjust: 100%; }
body { margin: 0; background: var(--bg); color: var(--text); line-height: 1.6;
  font-family: system-ui, -apple-system, "Segoe UI", Roboto, sans-serif; overflow-wrap: break-word; }
a { color: var(--link); text-underline-offset: 0.15em; }
a:visited { color: var(--visited); }
:focus-visible { outline: 3px solid var(--accent); outline-offset: 2px; }
code, pre { font-family: ui-monospace, "Cascadia Code", Menlo, Consolas, monospace; font-size: 0.875em; }
pre { background: var(--code); border: 1px solid var(--border); border-radius: 6px; padding: 0.7rem 0.9rem;
  overflow-x: auto; line-height: 1.45; }
pre code { font-size: 1em; }
p code, li code, td code, dd code, dt code { background: var(--code); border-radius: 3px; padding: 0.05em 0.25em; }
h1 { font-size: 1.8rem; line-height: 1.25; margin: 0.6rem 0 0.8rem; }
h2 { font-size: 1.35rem; margin: 2.4rem 0 0.8rem; padding-bottom: 0.25rem; border-bottom: 2px solid var(--border); }
h3 { font-size: 1.15rem; margin: 0 0 0.5rem; }
h4 { font-size: 1.02rem; margin: 0 0 0.4rem; }
h5 { font-size: 0.78rem; margin: 1rem 0 0.25rem; text-transform: uppercase; letter-spacing: 0.06em;
  color: var(--muted); }
.visually-hidden { position: absolute; width: 1px; height: 1px; overflow: hidden; clip-path: inset(50%); }
.skip { position: absolute; left: -999px; }
.skip:focus { left: 0.5rem; top: 0.5rem; z-index: 20; background: var(--bg); padding: 0.4rem 0.8rem; }
.top { position: sticky; top: 0; z-index: 10; display: flex; align-items: center; gap: 1rem;
  padding: 0.5rem 1rem; background: var(--panel); border-bottom: 1px solid var(--border); min-height: 3.2rem; }
.brand { font-weight: 700; text-decoration: none; color: var(--text) !important; }
.search { position: relative; flex: 1; max-width: 30rem; margin-left: auto; }
.search input { width: 100%; font: inherit; padding: 0.3rem 0.6rem; color: var(--text); background: var(--bg);
  border: 1px solid var(--muted); border-radius: 6px; }
#results { position: absolute; left: 0; right: 0; top: 100%; margin: 0.25rem 0 0; padding: 0.25rem;
  list-style: none; background: var(--bg); border: 1px solid var(--muted); border-radius: 6px;
  max-height: 70vh; overflow: auto; }
#results a { display: block; padding: 0.3rem 0.5rem; text-decoration: none; border-radius: 4px; }
#results [aria-selected="true"] a { background: var(--mark); }
#results small { color: var(--muted); margin-left: 0.5rem; }
.toggle { font-size: 0.9rem; white-space: nowrap; margin-left: auto; }
.search:not([hidden]) + .toggle { margin-left: 0; }
.menu-link { display: none; }
.layout { display: flex; flex-direction: row-reverse; justify-content: flex-end; align-items: flex-start; }
main { flex: 1; min-width: 0; max-width: 56rem; padding: 1rem 2rem 4rem; }
main:focus { outline: none; }
.sidebar { width: 17rem; flex: none; position: sticky; top: 3.2rem; height: calc(100vh - 3.2rem);
  overflow-y: auto; padding: 0.8rem 1rem 3rem; border-right: 1px solid var(--border); font-size: 0.9rem; }
.sidebar h2 { font-size: 0.75rem; text-transform: uppercase; letter-spacing: 0.06em; color: var(--muted);
  border: 0; margin: 1.2rem 0 0.3rem; }
.sidebar ul { list-style: none; margin: 0; padding: 0; }
.sidebar ul ul { padding-left: 0.9rem; border-left: 1px solid var(--border); }
.sidebar a { display: block; padding: 0.1rem 0.4rem; text-decoration: none; border-radius: 4px;
  color: var(--text); }
.sidebar a:hover { text-decoration: underline; }
.sidebar a[aria-current] { background: var(--mark); font-weight: 600; }
.crumbs { display: flex; flex-wrap: wrap; list-style: none; margin: 0; padding: 0; font-size: 0.85rem;
  color: var(--muted); }
.crumbs li + li::before { content: "/"; padding: 0 0.5rem; }
.pager { display: flex; justify-content: space-between; gap: 1rem; margin-top: 3rem; padding-top: 1rem;
  border-top: 1px solid var(--border); }
.pager .next { margin-left: auto; text-align: right; }
.lead { font-size: 1.1rem; }
.symbol { margin: 1.2rem 0 2rem; padding-top: 0.9rem; border-top: 1px solid var(--border); }
.symbol:target > h3, .symbol:target > h4, .line:target { background: var(--mark); }
.symbol h3 a, .symbol h4 a { color: var(--text); text-decoration: none; }
.kind { font-size: 0.75rem; font-weight: 400; color: var(--muted); }
.kind-class > h3 { font-size: 1.35rem; }
.members { margin: 1.2rem 0 0; padding-left: 1.1rem; border-left: 3px solid var(--border); }
.badge { display: inline-block; vertical-align: middle; font-size: 0.7rem; font-weight: 600; color: var(--muted);
  border: 1px dashed var(--muted); border-radius: 4px; padding: 0 0.35rem; }
.signature { border-left: 3px solid var(--accent); }
.where, .note, .none { color: var(--muted); font-size: 0.85rem; }
.none { margin: 0; }
dl { margin: 0; }
dt { margin-top: 0.35rem; }
dd { margin: 0 0 0 1.2rem; }
.relations { display: flex; flex-wrap: wrap; gap: 0 2.5rem; margin-top: 0.4rem; }
.relations > div { min-width: 14rem; }
.refs { list-style: none; margin: 0; padding: 0; font-size: 0.9rem; }
table.summary { width: 100%; border-collapse: collapse; font-size: 0.92rem; }
.summary th, .summary td { text-align: left; vertical-align: top; padding: 0.35rem 0.6rem 0.35rem 0;
  border-bottom: 1px solid var(--border); }
.summary th { font-weight: 600; }
td.kind { white-space: nowrap; font-size: 0.8rem; }
.tasks { list-style: none; padding: 0; display: grid; gap: 0.8rem;
  grid-template-columns: repeat(auto-fill, minmax(17rem, 1fr)); }
.tasks li { border: 1px solid var(--border); border-radius: 8px; padding: 0.8rem 1rem; }
.tasks h3 { font-size: 1rem; }
.tasks p { margin: 0.3rem 0; font-size: 0.92rem; }
.flow { list-style: none; padding: 0; counter-reset: step; }
.flow li { position: relative; padding-bottom: 1.3rem; }
.flow li:not(:last-child)::after { content: "\\2193"; position: absolute; left: 1rem; bottom: -0.1rem;
  color: var(--muted); }
.flow p { margin: 0.2rem 0 0; font-size: 0.92rem; }
.node-link { display: inline-flex; flex-wrap: wrap; gap: 0 0.8rem; align-items: baseline;
  border: 1px solid var(--accent); border-radius: 6px; padding: 0.3rem 0.8rem; text-decoration: none;
  font-family: ui-monospace, Menlo, Consolas, monospace; font-size: 0.9rem; }
.internal-step .node-link { border-style: dashed; }
.node-link small { color: var(--muted); }
.diagram { overflow-x: auto; margin: 1rem 0; border: 1px solid var(--border); border-radius: 8px; }
.diagram svg { display: block; width: 100%; min-width: 40rem; height: auto; }
.node rect { fill: var(--panel); stroke: var(--accent); stroke-width: 1.5; }
.node.private rect { stroke-dasharray: 4 3; stroke: var(--muted); }
.node text { fill: var(--text); font: 13px ui-monospace, Menlo, Consolas, monospace; text-anchor: middle; }
.node:hover rect, .node:focus rect { fill: var(--mark); stroke-width: 3; }
.edge { fill: none; stroke: var(--muted); stroke-width: 1; opacity: 0.55; }
.edge.active { stroke: var(--accent); stroke-width: 2.5; opacity: 1; }
.head { fill: var(--muted); }
.letters { display: flex; flex-wrap: wrap; gap: 0.6rem; list-style: none; padding: 0; }
.index { list-style: none; padding: 0; }
.listing { padding: 0.5rem 0; }
.line { display: block; white-space: pre; min-height: 1.45em; }
.number { display: inline-block; width: 3.6rem; padding-right: 0.9rem; text-align: right;
  color: var(--muted) !important; text-decoration: none; user-select: none; }
.doc { margin-left: 1.5rem; font-family: system-ui, sans-serif; font-size: 0.85em; }
body:has(#hide-internal:checked) .internal:not(:target):not(:has(:target)) { display: none; }
.only-hidden { display: none; }
body:has(#hide-internal:checked) .only-hidden { display: block; }
@media (max-width: 52rem) {
  html { scroll-padding-top: 6.5rem; }
  .top { flex-wrap: wrap; gap: 0.4rem 1rem; }
  .search { order: 5; flex-basis: 100%; max-width: none; }
  .search:not([hidden]) + .toggle { margin-left: auto; }
  .menu-link { display: inline; }
  .layout { display: block; }
  main { padding: 0.8rem 1rem 2rem; }
  .sidebar { position: static; width: auto; height: auto; border: 0; border-top: 2px solid var(--border); }
  .sidebar a { padding: 0.3rem 0.4rem; }
  .members { padding-left: 0.6rem; }
  .summary td.kind { display: none; }
}
@media print { .top, .sidebar, .pager { display: none; } }
"""

SCRIPT = """(function () {
  "use strict";
  var root = document.body.getAttribute("data-root") || "";
  var input = document.getElementById("search");
  var list = document.getElementById("results");
  var hide = document.getElementById("hide-internal");
  var selected = 0;

  try { hide.checked = localStorage.getItem("hide-internal") === "1"; } catch (e) {}
  hide.addEventListener("change", function () {
    try { localStorage.setItem("hide-internal", hide.checked ? "1" : "0"); } catch (e) {}
  });

  function score(row, query) {
    var name = row[0].toLowerCase(), full = row[1].toLowerCase(), wide = row[2].toLowerCase() + "." + full;
    var bare = name.replace(/^_+/, "");
    var rank = name === query || full === query || bare === query ? 0
      : name.indexOf(query) === 0 || bare.indexOf(query) === 0 ? 1
      : full.indexOf(query) === 0 ? 2
      : wide.indexOf(query) >= 0 ? 3 : -1;
    return rank < 0 ? -1 : rank * 2 + row[4];
  }

  function select(index) {
    var items = list.children;
    if (!items.length) { return; }
    selected = (index + items.length) % items.length;
    for (var i = 0; i < items.length; i++) {
      items[i].setAttribute("aria-selected", i === selected ? "true" : "false");
    }
    input.setAttribute("aria-activedescendant", items[selected].id);
    items[selected].scrollIntoView({ block: "nearest" });
  }

  function close() {
    list.hidden = true;
    input.setAttribute("aria-expanded", "false");
    input.removeAttribute("aria-activedescendant");
  }

  function search() {
    var query = input.value.trim().toLowerCase();
    list.textContent = "";
    if (!query) { close(); return; }
    var found = [];
    (window.SYMBOLS || []).forEach(function (row, index) {
      if (hide.checked && row[4]) { return; }
      var value = score(row, query);
      if (value >= 0) { found.push([value, index, row]); }
    });
    found.sort(function (a, b) { return a[0] - b[0] || a[1] - b[1]; });
    found.slice(0, 40).forEach(function (item, position) {
      var row = item[2];
      var entry = document.createElement("li");
      var link = document.createElement("a");
      var note = document.createElement("small");
      entry.id = "result-" + position;
      entry.setAttribute("role", "option");
      link.href = root + row[5];
      link.tabIndex = -1;
      link.textContent = row[1];
      note.textContent = row[3] + " in " + row[2];
      link.appendChild(note);
      link.addEventListener("click", function () { close(); });
      entry.appendChild(link);
      list.appendChild(entry);
    });
    if (!found.length) {
      var empty = document.createElement("li");
      empty.id = "result-none";
      empty.textContent = "No symbol matches.";
      list.appendChild(empty);
    }
    list.hidden = false;
    input.setAttribute("aria-expanded", "true");
    select(0);
  }

  input.parentNode.hidden = false;
  input.addEventListener("input", search);
  input.addEventListener("focus", search);
  input.addEventListener("keydown", function (event) {
    if (event.key === "ArrowDown") { event.preventDefault(); select(selected + 1); }
    else if (event.key === "ArrowUp") { event.preventDefault(); select(selected - 1); }
    else if (event.key === "Enter") {
      var item = list.children[selected];
      var link = item && item.querySelector("a");
      if (!list.hidden && link) { event.preventDefault(); close(); location.href = link.href; }
    } else if (event.key === "Escape") {
      if (list.hidden) { input.blur(); } else { input.value = ""; close(); }
    }
  });
  document.addEventListener("click", function (event) {
    if (!input.parentNode.contains(event.target)) { close(); }
  });
  document.addEventListener("keydown", function (event) {
    var tag = document.activeElement && document.activeElement.tagName;
    if (event.key === "/" && !event.ctrlKey && !event.metaKey && tag !== "INPUT" && tag !== "TEXTAREA") {
      event.preventDefault();
      input.focus();
      input.select();
    }
  });

  // Highlight in the sidebar the symbol being read.
  var links = {};
  Array.prototype.forEach.call(document.querySelectorAll('.sidebar section a[href^="#"]'), function (link) {
    links[link.getAttribute("href").slice(1)] = link;
  });
  var marks = Array.prototype.filter.call(document.querySelectorAll("main [id]"), function (node) {
    return Object.prototype.hasOwnProperty.call(links, node.id);
  });
  var current = null, waiting = false;
  function spy() {
    waiting = false;
    var found = null;
    for (var i = 0; i < marks.length; i++) {
      if (marks[i].offsetParent === null) { continue; }
      if (marks[i].getBoundingClientRect().top > 130) { break; }
      found = marks[i];
    }
    var link = found ? links[found.id] : null;
    if (link === current) { return; }
    if (current) { current.removeAttribute("aria-current"); }
    current = link;
    if (link) {
      link.setAttribute("aria-current", "location");
      var menu = document.getElementById("menu");
      if (getComputedStyle(menu).position === "sticky") {
        var top = link.offsetTop - menu.offsetTop;
        if (top < menu.scrollTop || top > menu.scrollTop + menu.clientHeight - 40) {
          menu.scrollTop = top - menu.clientHeight / 3;
        }
      }
    }
  }
  if (marks.length) {
    window.addEventListener("scroll", function () {
      if (!waiting) { waiting = true; window.requestAnimationFrame(spy); }
    }, { passive: true });
    spy();
  }

  // Highlight the edges of the module under the pointer or focus.
  Array.prototype.forEach.call(document.querySelectorAll(".node"), function (node) {
    var name = node.getAttribute("data-module");
    function toggle(on) {
      Array.prototype.forEach.call(document.querySelectorAll(".edge.from-" + name + ", .edge.to-" + name),
        function (edge) { edge.classList.toggle("active", on); });
    }
    node.addEventListener("mouseenter", function () { toggle(true); });
    node.addEventListener("mouseleave", function () { toggle(false); });
    node.addEventListener("focus", function () { toggle(true); });
    node.addEventListener("blur", function () { toggle(false); });
  });
}());
"""


# ---------------------------------------------------------------------------
# Writing
# ---------------------------------------------------------------------------


def build(source: Path = SOURCE) -> tuple[Project, dict[str, str]]:
    """Return the analysed project and every file of the site."""
    project = Project(source)
    return project, Site(project).build()


def write(files: dict[str, str], output: Path) -> None:
    """Write the site, removing pages of an earlier build that no longer exist."""
    for old in [*output.glob("*.html"), *output.glob("source/*.html")]:
        if old.relative_to(output).as_posix() not in files:
            old.unlink()
    for name, content in files.items():
        path = output / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(content.encode("utf-8"))


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Build the API documentation.")
    parser.add_argument("--output", type=Path, default=OUTPUT, help="output directory (default: docs/)")
    parser.add_argument("--report", action="store_true", help="list undocumented symbols and unresolved references")
    arguments = parser.parse_args(argv)
    project, files = build()
    write(files, arguments.output)
    symbols = list(project.symbols.values())
    edges = sum(len(s.uses) for s in symbols)
    links = sum(content.count("<a ") for content in files.values())
    unresolved = sum(len(v) for v in project.unresolved.values())
    undocumented = [s.ident for s in symbols if not s.doc.summary]
    print(f"{len(files)} files, {len(symbols)} symbols, {edges} uses, {links} links, "
          f"{unresolved} unresolved references, {len(undocumented)} undocumented symbols")
    if arguments.report:
        for name in undocumented:
            print(f"undocumented {name}")
        for name, references in sorted(project.unresolved.items()):
            print(f"unresolved in {name}: {', '.join(sorted(references))}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
