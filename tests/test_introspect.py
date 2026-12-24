from __future__ import annotations

import argparse
import array
import asyncio
import collections
import dataclasses
import enum
import functools
import gc
import importlib
import json
import logging
import os
import sys
import threading
import time
import types
import weakref
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest

from simple_ctx_log._introspect import (
    CaptureOptions,
    capture_frames,
    capture_traceback,
    find_caller,
    safe_repr,
)
from simple_ctx_log._model import Entry
from simple_ctx_log._redact import Redactor

PYPY = sys.implementation.name == "pypy"

OPTIONS = CaptureOptions()


def capture(**kwargs: Any) -> tuple[Entry, ...]:
    """Stands for a logging method: the entries end at the caller of this function."""
    return capture_frames(sys._getframe(1), CaptureOptions(**kwargs))


def functions(entries: tuple[Entry, ...]) -> list[str]:
    return [e.function for e in entries if e.function is not None]


def rep(value: Any, **kwargs: Any) -> str:
    return safe_repr(value, CaptureOptions(**kwargs))


# --- safe_repr ----------------------------------------------------------------


class Plain:
    pass


class Broken:
    def __repr__(self) -> str:
        raise RuntimeError("boom")


class Hostile:
    def __getattr__(self, name: str) -> Any:
        raise RuntimeError(name)

    def __getattribute__(self, name: str) -> Any:
        raise RuntimeError(name)

    def __len__(self) -> int:
        raise RuntimeError("len")

    def __bool__(self) -> bool:
        raise RuntimeError("bool")

    def __eq__(self, other: object) -> bool:
        raise RuntimeError("eq")

    def __hash__(self) -> int:
        return 1

    @property
    def __class__(self) -> type:  # type: ignore[override]
        raise RuntimeError("class")

    def __repr__(self) -> str:
        raise RuntimeError("repr")


class Color(enum.Enum):
    RED = 1


class Name(str, enum.Enum):
    BOB = "bob"


Point = collections.namedtuple("Point", "x password")


@dataclasses.dataclass
class Credentials:
    user: str
    password: str
    hidden: str = dataclasses.field(default="h", repr=False)


@dataclasses.dataclass(slots=True)
class Slotted:
    token: str
    note: str | None = None


def test_scalars() -> None:
    assert rep(None) == "None"
    assert rep(True) == "True"
    assert rep(3) == "3"
    assert rep(1.5) == "1.5"
    assert rep("a") == "'a'"
    assert rep(b"a") == "b'a'"
    assert rep(Color.RED) == "<Color.RED: 1>"
    assert rep(Name.BOB) == "<Name.BOB: 'bob'>"


def test_containers() -> None:
    assert rep([1, (2,), {3}, frozenset()]) == "[1, (2,), {3}, frozenset({})]"
    assert rep(set()) == "set()"
    assert rep({"a": [1]}) == "{'a': [1]}"
    assert rep(collections.deque([1])) == "deque([1])"
    assert rep(collections.OrderedDict(a=1)) == "OrderedDict({'a': 1})"
    assert rep(range(3)) == "range(0, 3)"


def test_huge_list_is_bounded_in_size_and_time() -> None:
    value = list(range(100_000))
    assert len(rep(value)) <= 200
    assert rep(value, max_items=3, max_value_length=100) == "[0, 1, 2, ... +99997 more]"

    huge = (value * 50, dict.fromkeys(range(10**6), "x" * 10_000), "x" * 10**8, [["y" * 100] * 1000] * 1000)
    started = time.perf_counter()
    for big in huge:
        assert len(rep(big)) <= 200
    assert time.perf_counter() - started < 1


def test_no_full_repr_of_huge_container() -> None:
    calls = []

    class Item:
        def __repr__(self) -> str:
            calls.append(1)
            return "item"

    rep([Item() for _ in range(10_000)])
    assert len(calls) <= 20


def test_huge_int() -> None:
    assert rep(10**100_000).startswith("<int of ")


def test_deep_and_cyclic_structures() -> None:
    cycle: list[Any] = [1]
    cycle.append(cycle)
    assert rep(cycle) == "[1, ...]"
    mapping: dict[str, Any] = {}
    mapping["me"] = mapping
    assert rep(mapping) == "{'me': ...}"
    deep: list[Any] = []
    for _ in range(10_000):
        deep = [deep]
    assert len(rep(deep)) <= 200


def test_shared_but_not_cyclic_values_are_shown_twice() -> None:
    shared = [1]
    assert rep([shared, shared]) == "[[1], [1]]"


def test_nested_sensitive_keys() -> None:
    value = {"user": "bob", "auth": [{"password": "hunter2", b"token": "t0k", "apiKey": "k3y"}]}
    text = rep(value)
    assert "bob" in text
    for secret in ("hunter2", "t0k", "k3y"):
        assert secret not in text
    assert "'password': ***" in text


def test_redaction_disabled() -> None:
    assert rep({"password": "x"}, redactor=None) == "{'password': 'x'}"


@pytest.mark.parametrize(
    "value",
    [
        Point(1, "hunter2"),
        Credentials("bob", "hunter2"),
        Slotted("hunter2"),
        types.SimpleNamespace(password="hunter2"),
        argparse.Namespace(password="hunter2"),
        collections.UserDict(password="hunter2"),
        collections.defaultdict(str, password="hunter2"),
        collections.ChainMap({"password": "hunter2"}),
        types.MappingProxyType({"password": "hunter2"}),
        {"password": "hunter2"}.values(),
        {"password": "hunter2"}.items(),
        functools.partial(print, password="hunter2"),
        ValueError({"password": "hunter2"}),
    ],
    ids=lambda v: type(v).__name__,
)
def test_no_password_through_wrappers(value: Any) -> None:
    text = rep(value)
    assert "hunter2" not in text
    assert "***" in text


def test_dataclass_and_namedtuple_layout() -> None:
    assert rep(Credentials("bob", "p")) == "Credentials(user='bob', password=***)"
    assert rep(Point(1, "p")) == "Point(x=1, password=***)"
    assert rep(Slotted("p")) == "Slotted(token=***, note=None)"


def test_environment_is_redacted(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(os, "environ", os.environ)
    monkeypatch.setenv("MY_API_KEY", "hunter2")
    assert "hunter2" not in rep(os.environ, max_items=10_000, max_value_length=1_000_000)


def test_default_repr_and_addresses() -> None:
    assert rep(Plain()) == "<Plain>"
    assert rep(object()) == "<object>"
    assert " at 0x" not in rep([Plain(), lambda: 0, len, [].append, threading.Lock(), (x for x in [])])
    assert "0x" not in rep(memoryview(b"a"))


def test_custom_repr_addresses_are_stripped_but_strings_are_not() -> None:
    class Custom:
        def __repr__(self) -> str:
            return f"<Custom object at 0x{id(self):x}>"

    assert rep(Custom()) == "<Custom>"
    assert rep("fault at 0xdeadbeef") == "'fault at 0xdeadbeef'"


def test_bound_method_does_not_expose_its_instance() -> None:
    class Service:
        def __repr__(self) -> str:
            return "hunter2"

        def run(self) -> None: ...

    assert "hunter2" not in rep(Service().run)


def test_never_a_raw_control_character() -> None:
    class Multiline:
        def __repr__(self) -> str:
            return "a\nb\r\x1b[31m\u2028"

    Weird = type("We\nird", (), {})
    for value in (Multiline(), Weird(), "a\nb\x00", {"k\n": "\x1b"}, [Weird]):
        text = rep(value)
        assert text.isprintable(), repr(text)


@pytest.mark.parametrize("factory", [Broken, Hostile])
def test_unreprable(factory: type) -> None:
    value = factory()
    assert rep(value) == "<unreprable>"
    assert rep([1, value]) == "[1, <unreprable>]"
    assert rep({"k": value}) == "{'k': <unreprable>}"


def test_base_exceptions_are_not_swallowed() -> None:
    class Stop:
        def __repr__(self) -> str:
            raise KeyboardInterrupt

    with pytest.raises(KeyboardInterrupt):
        rep([Stop()])


def test_subclasses_of_builtins() -> None:
    class D(dict):
        def items(self) -> Any:
            raise RuntimeError

    class S(str):
        def __getitem__(self, key: Any) -> Any:
            raise RuntimeError

    class L(list):
        def __iter__(self) -> Iterator[Any]:
            raise RuntimeError

        def __len__(self) -> int:
            raise RuntimeError

    assert rep(D(password="x", a=1)) == "D({'password': ***, 'a': 1})"
    assert rep(S("hello")) == "'hello'"
    assert rep(L([1])) == "L([1])"


def test_custom_container_repr_is_respected_without_leaking_or_unbounded_work() -> None:
    calls = []

    class Vault(dict):
        def __repr__(self) -> str:
            calls.append(1)
            return "<Vault>"

    class Secret(str):
        def __repr__(self) -> str:
            return "Secret(...)"

    assert rep(Vault(a=1)) == "<Vault>"
    assert rep(Secret("hunter2")) == "Secret(...)"
    calls.clear()
    assert rep(Vault((str(i), i) for i in range(100_000))) == "<Vault len=100000>"
    assert not calls
    assert rep(Secret("hunter2" * 1000)) == "<Secret len=7000>"
    assert "hunter2" not in rep(Vault(password="hunter2"))


def test_array_and_small_limits() -> None:
    assert len(rep(array.array("i", range(1_000_000)))) <= 200
    assert rep("abcdefgh", max_value_length=6) == "'ab..."
    assert rep("abcdefgh", max_value_length=2) == "'a"
    assert rep([1, 2], max_items=0) == "[... +2 more]"


# --- arguments, instances, attributes ------------------------------------------


def test_all_argument_kinds() -> None:
    def f(a: int, /, b: int, *args: int, c: int, password: str = "x", **kwargs: Any) -> tuple[Entry, ...]:
        return capture()

    entry = f(1, 2, 3, c=4, token="t", other=5)[-1]
    assert list(entry.args.items()) == [
        ("a", "1"),
        ("b", "2"),
        ("*args", "(3,)"),
        ("c", "4"),
        ("password", "***"),
        ("**kwargs", "{'token': ***, 'other': 5}"),
    ]


def test_empty_variadics_are_omitted_and_sensitive_ones_masked() -> None:
    def f(*args: Any, **kwargs: Any) -> tuple[Entry, ...]:
        return capture()

    def g(*passwords: str, **secrets: str) -> tuple[Entry, ...]:
        return capture()

    assert f()[-1].args is None
    assert g("a", k="b")[-1].args == {"*passwords": "***", "**secrets": "***"}


def test_rebound_and_deleted_arguments() -> None:
    def f(a: int, b: int) -> tuple[Entry, ...]:
        a = 10
        del b
        return capture()

    assert f(1, 2)[-1].args == {"a": "10"}


def test_cell_variables() -> None:
    def f(a: int, *rest: int) -> tuple[Entry, ...]:
        closure = lambda: (a, rest)  # noqa: E731
        del closure
        return capture()

    assert f(1, 2)[-1].args == {"a": "1", "*rest": "(2,)"}


def test_hostile_arguments_never_raise() -> None:
    def f(a: Any, b: Any) -> tuple[Entry, ...]:
        return capture()

    assert f(Broken(), Hostile())[-1].args == {"a": "<unreprable>", "b": "<unreprable>"}


def test_hostile_instance() -> None:
    class Bad(Hostile):
        def run(self) -> tuple[Entry, ...]:
            return capture()

    entry = Bad.run(Bad())[-1]
    assert (entry.cls, entry.function) == ("Bad", "run")


def test_broken_repr_in_attribute() -> None:
    class Car:
        def __init__(self) -> None:
            self.part = Broken()

        def run(self) -> tuple[Entry, ...]:
            return capture()

    assert Car().run()[-1].attrs == {"part": "<unreprable>"}


class Base:
    def inherited(me, x: int) -> tuple[Entry, ...]:
        return capture()


class Service(Base):
    def __init__(self) -> None:
        self.name = "svc"
        self.password = "hunter2"
        self._hidden = 1

    def method(this, x: int) -> tuple[Entry, ...]:
        return capture()

    @classmethod
    def build(klass, x: int) -> tuple[Entry, ...]:
        return capture()

    @staticmethod
    def helper(x: int) -> tuple[Entry, ...]:
        return capture()

    @property
    def state(self) -> tuple[Entry, ...]:
        return capture()

    def __private(self) -> tuple[Entry, ...]:
        return capture()

    def call_private(self) -> tuple[Entry, ...]:
        return self.__private()


def test_instance_whatever_it_is_called() -> None:
    for entry in (Service().method(1)[-1], Service().inherited(1)[-1]):
        assert entry.cls == "Service"
        assert entry.args == {"x": "1"}
        assert entry.attrs == {"name": "'svc'", "password": "***"}


def test_classmethod_staticmethod_property_private() -> None:
    entry = Service.build(1)[-1]
    assert (entry.cls, entry.args, entry.attrs) == ("Service", {"x": "1"}, None)
    assert Service().build(1)[-1].cls == "Service"
    entry = Service.helper(1)[-1]
    assert (entry.cls, entry.args) == (None, {"x": "1"})
    assert Service().state[-1].cls == "Service"
    assert Service().call_private()[-2].cls == "Service"


def test_decorated_methods() -> None:
    def wrapped(f: Any) -> Any:
        @functools.wraps(f)
        def inner(*args: Any) -> Any:
            return f(*args)

        return inner

    def bare(f: Any) -> Any:
        def inner(*args: Any) -> Any:
            return f(*args)

        return inner

    class C:
        @wrapped
        def a(obj) -> tuple[Entry, ...]:
            return capture()

        @bare
        def b(self) -> tuple[Entry, ...]:
            return capture()

    assert C().a()[-1].cls == "C"
    assert C().b()[-1].cls == "C"


def test_function_with_a_parameter_named_self_is_not_a_method() -> None:
    def f(self: str) -> tuple[Entry, ...]:
        return capture()

    entry = f("text")[-1]
    assert entry.cls is None
    assert entry.args == {"self": "'text'"}


def test_local_named_self_is_not_an_instance() -> None:
    def f() -> tuple[Entry, ...]:
        self = Service()  # noqa: F841
        return capture()

    entry = f()[-1]
    assert (entry.cls, entry.attrs) == (None, None)


def test_private_attrs_and_log_flags() -> None:
    class C:
        def __init__(self) -> None:
            self._x = 1

        def run(self, a: int, **options: Any) -> tuple[Entry, ...]:
            return capture(**options)

    assert C().run(1)[-1].attrs is None
    assert C().run(1, log_private_attrs=True)[-1].attrs == {"_x": "1"}
    entry = C().run(1, log_args=False, log_attrs=False)[-1]
    assert (entry.cls, entry.args, entry.attrs) == ("C", None, None)


def test_slots_across_the_mro_and_properties_not_triggered() -> None:
    triggered = []

    class A:
        __slots__ = ("a", "__secret_thing")

    class B(A):
        __slots__ = "b"

        def __init__(self) -> None:
            self.a = 1
            self._A__secret_thing = 2

        @property
        def lazy(self) -> int:
            triggered.append(1)
            return 1

        @property
        def parent(self) -> Any:
            triggered.append(1)

        def run(self) -> tuple[Entry, ...]:
            return capture(log_private_attrs=True)

    entry = B().run()[-1]
    assert entry.attrs == {"a": "1", "_A__secret_thing": "***"}
    assert not triggered


def test_attribute_count_is_bounded() -> None:
    class C:
        def __init__(self) -> None:
            for i in range(1000):
                setattr(self, f"a{i}", i)

        def run(self) -> tuple[Entry, ...]:
            return capture(max_items=2)

    assert C().run()[-1].attrs == {"a0": "0", "a1": "1", "...": "+998 more"}


# --- parents ------------------------------------------------------------------


class Node:
    def __init__(self, **attrs: Any) -> None:
        self.__dict__.update(attrs)

    def run(self, **options: Any) -> tuple[Entry, ...]:
        return capture(**options)


class Root(Node):
    pass


class Engine(Node):
    pass


def parents(entries: tuple[Entry, ...]) -> list[str]:
    return [e.cls for e in entries if e.kind == "parent"]


def test_attributes_are_not_parents() -> None:
    assert parents(Node(engine=Engine()).run()) == []


def test_parent_names_values_that_are_not_objects() -> None:
    for value in ("root", 1, [Root()], None, Root, len, os):
        assert parents(Node(parent=value).run()) == []
    # An unusable "parent" falls through to the next name.
    assert parents(Node(parent=Path("/a/b").name, owner=Root()).run()) == ["Root"]


def test_parent_chain_is_outermost_first() -> None:
    node = Node(parent=Engine(_owner=Root(label="top")))
    entries = node.run()
    assert [e.kind for e in entries[:2]] == ["parent", "parent"]
    assert parents(entries) == ["Root", "Engine"]
    assert entries[0].function is None
    assert entries[0].module == __name__
    assert entries[0].attrs == {"label": "'top'"}
    assert entries[-1].function == "run"


def test_weakref_and_slotted_parents() -> None:
    class Child:
        __slots__ = ("_parent",)

        def run(self) -> tuple[Entry, ...]:
            return capture()

    root = Root()
    child = Child()
    child._parent = weakref.ref(root)
    assert parents(child.run()) == ["Root"]
    del root
    gc.collect()
    assert parents(child.run()) == []


def test_weak_proxy_is_not_followed() -> None:
    root = Root()
    assert parents(Node(parent=weakref.proxy(root)).run(boundary=None)) == []


def test_parent_cycles_and_long_chains() -> None:
    a = Node()
    b = Engine(parent=a)
    a.parent = b
    assert parents(a.run()) == ["Engine"]
    a.parent = a
    assert parents(a.run()) == []
    chain = Node()
    for _ in range(1000):
        chain = Node(parent=chain)
    assert len(parents(chain.run())) == 100


def test_custom_parent_attrs_and_hostile_parent() -> None:
    node = Node(boss=Root(), parent=Engine())
    assert parents(node.run(parent_attrs=("boss",))) == ["Root"]
    assert parents(node.run(parent_attrs=())) == []
    assert parents(Node(parent=Hostile()).run()) == ["Hostile"]


def test_max_depth_counts_nearest_entries_first() -> None:
    node = Node(parent=Engine(parent=Root()))

    for depth in (1, 2, 3):
        cut = node.run(max_depth=depth)
        assert len(cut) == depth
        assert cut[-1].function == "run"
    assert node.run(max_depth=0) == ()
    assert len(node.run(max_depth=-1)) == len(node.run(max_depth=None)) > 3

    # Every call is nearer than any parent, and the nearest parent comes before the farther one.
    calls = sum(e.kind == "call" for e in node.run())
    entries = node.run(max_depth=calls + 1)
    assert parents(entries) == ["Engine"]
    assert sum(e.kind == "call" for e in entries) == calls


# --- the stack ----------------------------------------------------------------


@pytest.fixture
def modules(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[Any]:
    created: set[str] = set()

    def make(files: dict[str, str], site: bool = False) -> None:
        root = tmp_path / "site-packages" if site else tmp_path
        for relative, source in files.items():
            path = root / relative
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(source, encoding="utf-8")
            for folder in path.relative_to(root).parents:
                if folder.parts:
                    (root / folder / "__init__.py").touch()
            created.add(path.relative_to(root).parts[0].removesuffix(".py"))
        monkeypatch.syspath_prepend(str(root))
        importlib.invalidate_caches()

    yield make
    for name in list(sys.modules):
        if name.partition(".")[0] in created:
            del sys.modules[name]


def build_stack(modules: Any) -> Any:
    """ctxapp.main -> ctxlib.middle (site-packages) -> ctxother.svc -> ctxapp.util"""
    modules(
        {
            "ctxapp/main.py": "import ctxlib.mid\ndef main(cb):\n    return ctxlib.mid.middle(cb)\n",
            "ctxapp/util.py": "def leaf(cb):\n    return cb()\ndef log(cb):\n    return leaf(cb)\n",
        }
    )
    modules({"ctxlib/mid.py": "import ctxother.svc\ndef middle(cb):\n    return ctxother.svc.serve(cb)\n"}, site=True)
    modules({"ctxother/svc.py": "import ctxapp.util\ndef serve(cb):\n    return ctxapp.util.log(cb)\n"})
    return importlib.import_module("ctxapp.main")


@pytest.mark.parametrize(
    ("boundary", "expected", "absent"),
    [
        ("app", ["main", "serve", "log", "leaf"], ["middle"]),
        ("package", ["main", "log", "leaf"], ["middle", "serve"]),
        ("module", ["log", "leaf"], ["middle", "serve", "main"]),
        (None, ["main", "middle", "serve", "log", "leaf"], []),
    ],
)
def test_boundaries_across_modules_and_packages(
    modules: Any, boundary: str | None, expected: list[str], absent: list[str]
) -> None:
    app = build_stack(modules)

    def callback() -> tuple[Entry, ...]:
        return capture_frames(sys._getframe(1), CaptureOptions(boundary=boundary))

    entries = app.main(callback)
    # Without a boundary the test runner's own frames are there too: start at the application.
    start = next(i for i, e in enumerate(entries) if Path(e.file).parent.name == "ctxapp")
    names = functions(entries[start:])
    assert [n for n in names if n in expected] == expected
    assert not set(absent) & set(names)
    assert names[-1] == "leaf"


def test_callers_own_package_is_kept_even_in_site_packages(modules: Any) -> None:
    modules(
        {
            "ctxdep/a.py": "from ctxdep import b\ndef start(cb):\n    return b.go(cb)\n",
            "ctxdep/b.py": "def go(cb):\n    return cb()\n",
        },
        site=True,
    )
    modules({"ctxuse.py": "from ctxdep import a\ndef use(cb):\n    return a.start(cb)\n"})
    modules(
        {"ctxdep2/c.py": "from simple_ctx_log._introspect import *\nimport sys\n"
                         "def inner():\n    return capture_frames(sys._getframe(), CaptureOptions())\n"
                         "def outer():\n    return inner()\n"},
        site=True,
    )
    names = functions(importlib.import_module("ctxdep2.c").outer())
    assert names[-2:] == ["outer", "inner"]
    assert "test_callers_own_package_is_kept_even_in_site_packages" in names


@pytest.mark.parametrize("via", ["functools", "asyncio", "threading"])
def test_stdlib_frames_in_the_middle(via: str) -> None:
    captured: list[tuple[Entry, ...]] = []

    def callback(*_: Any) -> None:
        captured.append(capture_frames(sys._getframe(), OPTIONS))

    def start() -> None:
        if via == "functools":
            functools.reduce(callback, [1, 2])
        elif via == "asyncio":

            async def main() -> None:
                asyncio.get_running_loop().call_soon(callback)
                await asyncio.sleep(0)

            asyncio.run(main())
        else:
            thread = threading.Thread(target=callback)
            thread.start()
            thread.join()

    start()
    names = functions(captured[0])
    assert names[-1] == "callback"
    assert all(e.file == __file__ for e in captured[0])
    # The walk goes on past the stdlib frames, up to the code that started it all.
    assert ("start" in names) == (via != "threading")
    assert ("test_stdlib_frames_in_the_middle" in names) == (via != "threading")


def test_entry_location_and_module() -> None:
    line = sys._getframe().f_lineno + 1
    entry = capture()[-1]
    assert (entry.kind, entry.module, entry.file, entry.line) == ("call", __name__, __file__, line)
    assert entry.function == "test_entry_location_and_module"


def test_generators_and_coroutines() -> None:
    def generator(n: int) -> Iterator[tuple[Entry, ...]]:
        yield capture()

    async def coroutine(n: int) -> tuple[Entry, ...]:
        return capture()

    entry = next(generator(1))[-1]
    assert (entry.function, entry.args) == ("generator", {"n": "1"})
    entry = asyncio.run(coroutine(2))[-1]
    assert (entry.function, entry.args) == ("coroutine", {"n": "2"})


def test_no_frame() -> None:
    assert capture_frames(None, OPTIONS) == ()


def test_frames_are_not_retained() -> None:
    def run() -> weakref.ref[Root]:
        local = Root()

        def f(x: Root) -> None:
            capture()
            try:
                raise ValueError
            except ValueError as error:
                capture()
                capture_traceback(error.__traceback__, OPTIONS)

        f(local)
        return weakref.ref(local)

    gc.disable()
    try:
        reference = run()
        if PYPY:  # no reference counts: nothing is freed before a collection
            gc.collect()
        assert reference() is None
    finally:
        gc.enable()


# --- tracebacks ---------------------------------------------------------------


def test_traceback_is_outermost_first_with_raise_lines() -> None:
    def fail(password: str) -> None:
        raise ValueError("x")

    def middle() -> None:
        fail("hunter2")

    try:
        middle()
    except ValueError as error:
        tb = error.__traceback__

    entries = capture_traceback(tb, OPTIONS)
    assert functions(entries) == ["test_traceback_is_outermost_first_with_raise_lines", "middle", "fail"]
    assert entries[-1].line == fail.__code__.co_firstlineno + 1
    assert entries[-1].args == {"password": "***"}
    assert functions(capture_traceback(tb, CaptureOptions(max_depth=1))) == ["fail"]
    assert capture_traceback(None, OPTIONS) == ()


@pytest.mark.parametrize("boundary", ["app", "package", "module"])
def test_traceback_boundaries(boundary: str) -> None:
    try:
        json.loads("{")
    except ValueError as error:
        entries = capture_traceback(error.__traceback__, CaptureOptions(boundary=boundary))
    assert functions(entries) == ["test_traceback_boundaries"]


# --- find_caller --------------------------------------------------------------


def test_find_caller() -> None:
    assert find_caller() is sys._getframe()
    assert find_caller(10_000) is None


def test_find_caller_skips_stdlib_logging() -> None:
    found: list[str] = []

    class Handler(logging.Handler):
        def emit(self, record: logging.LogRecord) -> None:
            frame = find_caller()
            found.append(frame.f_code.co_name)
            frame = frame.f_back
            found.append(frame.f_code.co_name)

    logger = logging.getLogger("ctx-find-caller")
    logger.addHandler(Handler())
    logger.propagate = False
    try:
        logger.warning("x")
    finally:
        logger.handlers.clear()
    # The handler is user code, so it is the first frame outside the package and logging.
    assert found[0] == "emit"


def test_own_and_redactor_options() -> None:
    def f(ssn: str) -> tuple[Entry, ...]:
        return capture(redactor=Redactor(["ssn"]))

    assert f("123")[-1].args == {"ssn": "***"}


# --- equivalences the fast paths must keep ------------------------------------


@pytest.mark.parametrize("value", [None, True, 0, -123, 2.5, 1j, "a\nb\x1b\u2028\u202e", "x" * 50, b"y" * 50])
@pytest.mark.parametrize("limit", [-1, 0, 2, 3, 4, 10, 200])
def test_scalar_is_its_repr_cut_to_the_limit(value: Any, limit: int) -> None:
    size = max(limit, 0)
    full = repr(value)
    if len(full) > size:
        full = full[: size - 3] + "..." if size > 3 else full[:size]
    assert rep(value, max_value_length=limit) == full


def test_int_past_the_digit_limit_is_unreprable() -> None:
    previous = sys.get_int_max_str_digits()
    sys.set_int_max_str_digits(640)
    try:
        value = 10**1000
        assert rep(value, max_value_length=2000) == "<unreprable>"
        assert rep([value], max_value_length=2000) == "[<unreprable>]"
    finally:
        sys.set_int_max_str_digits(previous)


def test_only_ints_are_elided_when_nested_too_deeply() -> None:
    value: Any = [1, "a", None]
    for _ in range(6):
        value = [value]
    assert rep(value) == "[" * 7 + "..., 'a', None" + "]" * 7


# --- a secret passed on under another name ------------------------------------

SECRET = "hunter2-forwarded"


def forwarding(function: Any) -> Any:
    @functools.wraps(function)
    def wrapper(*args: Any, **kwargs: Any) -> Any:
        return function(*args, **kwargs)

    return wrapper


def assert_hidden(entries: tuple[Entry, ...]) -> None:
    assert SECRET not in repr(entries)


@pytest.mark.parametrize("boundary", ["app", None])
def test_secret_forwarded_by_a_wrapper_is_masked(boundary: str | None) -> None:
    @forwarding
    @forwarding
    def login(user: str, password: str) -> tuple[Entry, ...]:
        return capture(boundary=boundary)

    entries = login("bob-the-user", SECRET)
    assert_hidden(entries)
    outer = next(e for e in entries if e.function == "wrapper")
    assert outer.args == {"*args": "('bob-the-user', ***)"}


@pytest.mark.parametrize("after", [False, True])
def test_wrapper_logging_around_the_call_masks_by_the_wrapped_signature(after: bool) -> None:
    logged: list[tuple[Entry, ...]] = []

    def audited(function: Any) -> Any:
        @functools.wraps(function)
        def wrapper(*args: Any) -> None:
            if not after:
                logged.append(capture())
            function(*args)
            if after:
                logged.append(capture())

        return wrapper

    @audited
    def login(user: str, password: str) -> None:
        pass

    login("bob-the-user", SECRET)
    assert logged[0][-1].args == {"*args": "('bob-the-user', ***)"}
    assert_hidden(logged[0])


def test_method_wrappers_and_class_based_decorators_are_masked() -> None:
    class Traced:
        def __init__(self, function: Any) -> None:
            self.function = function

        def __call__(self, *args: Any) -> tuple[Entry, ...]:
            return capture()

    def method_decorator(function: Any) -> Any:
        def wrapper(self: Any, *args: Any) -> tuple[Entry, ...]:
            return capture()

        def keeps_the_reference() -> Any:
            return function

        def forwards(self: Any, *args: Any) -> tuple[Entry, ...]:
            function
            return capture()

        return forwards

    class Service:
        @method_decorator
        def login(self, user: str, password: str) -> None:
            pass

    def plain(user: str, *tokens: str) -> None:
        pass

    assert_hidden(Service().login("bob-the-user", SECRET))
    assert_hidden(Traced(plain)("bob-the-user", SECRET))


def test_secret_is_masked_in_containers_attributes_and_other_frames() -> None:
    class Client:
        def __init__(self) -> None:
            self.password = SECRET
            self.copy = [self.password]

        def connect(self, value: str) -> tuple[Entry, ...]:
            return relay([value], {"k": value})

    def relay(items: list[str], mapping: dict[str, str]) -> tuple[Entry, ...]:
        return capture()

    assert_hidden(Client().connect(SECRET))

    def outer(secret: str) -> tuple[Entry, ...]:
        def near(items: list[str]) -> tuple[Entry, ...]:
            return capture(max_depth=1)  # the frame that names the secret is not shown

        return near([secret])

    assert_hidden(outer(SECRET))


def test_secret_is_masked_in_a_traceback() -> None:
    @forwarding
    def login(user: str, password: str) -> None:
        raise ValueError

    try:
        login("bob-the-user", SECRET)
    except ValueError as error:
        entries = capture_traceback(error.__traceback__, OPTIONS)
    assert_hidden(entries)


def test_values_python_shares_do_not_spread_the_mask() -> None:
    def login(password: Any, other: Any) -> tuple[Entry, ...]:
        return capture()

    for value in (None, True, 7, "x", "", (), []):
        args = login(value, value)[-1].args
        assert args == {"password": "***", "other": repr(value)}


def test_without_a_redactor_nothing_is_masked() -> None:
    def login(password: str, other: str) -> tuple[Entry, ...]:
        return capture(redactor=None)

    assert login(SECRET, SECRET)[-1].args == {"password": repr(SECRET), "other": repr(SECRET)}


def test_comprehension_frames_do_not_show_their_hidden_argument() -> None:
    entries = list(capture() for _ in [1])[0]
    assert entries[-1].function == "<genexpr>"
    assert not entries[-1].args


# --- the f_locals snapshot of Python < 3.13 -----------------------------------


class Big:
    pass


@pytest.mark.skipif(PYPY, reason="PyPy keeps the f_locals snapshot until the function returns")
def test_capture_does_not_keep_deleted_locals_alive() -> None:
    def work() -> None:
        # Not parameters: before 3.11 the caller itself keeps a reference to an argument.
        big, password = Big(), Big()
        refs = [weakref.ref(big), weakref.ref(password)]
        capture()
        del big, password
        gc.collect()
        assert [ref() for ref in refs] == [None, None]

    work()


def test_capture_leaves_the_callers_own_locals_alone() -> None:
    def work(value: int) -> None:
        snapshot = locals()
        expected = dict(snapshot)
        capture()
        assert snapshot.get("value") == expected["value"] == 3
        assert locals()["value"] == 3

    work(3)


def test_capture_keeps_closures_and_cells() -> None:
    def work(captured: str) -> None:
        cell = "cell"

        def inner() -> str:
            capture()
            return captured + cell

        assert inner() == captured + cell
        capture()
        assert (captured, cell, inner()) == ("free", "cell", "freecell")

    work("free")


def test_capture_under_a_tracer_unbinds_nothing() -> None:
    seen: list[str] = []

    def tracer(frame: types.FrameType, event: str, arg: Any) -> Any:
        if frame.f_code.co_name == "work":
            if event == "line" and "value" in frame.f_locals:
                capture_frames(frame, OPTIONS)  # logging from the debugger itself
                seen.append(event)
            return tracer
        return None

    def work() -> str:
        value = "kept"
        cell = "cell"
        capture()
        return value + (lambda: cell)()

    previous = sys.gettrace()
    sys.settrace(tracer)
    try:
        result = work()
    finally:
        sys.settrace(previous)
    assert seen and result == "keptcell"
