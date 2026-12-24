"""
Turn live frames and objects into bounded, redacted strings.

Everything here runs inside the application's own threads, on objects we know nothing about:
nothing may raise, trigger a property, or keep a frame alive.

The entry points are `capture_frames`, `capture_traceback`, `safe_repr` and `find_caller`.

Attributes:
    _UNREPRABLE: Shown for a value whose rendering failed.
    _MASKED: Stands for a value already known to be secret.
    _UNKNOWN: Shown for a name that cannot be read.
    _MAX_NESTING: Containers nested deeper than this are elided.
    _MAX_PARENTS: A linked list whose link is called "parent" must not turn one call into megabytes.
    _MAX_WRAPPERS: Bound on the ``__wrapped__`` chain followed through decorators.
    _CONTROL: Characters that must not appear raw in a rendered value.
    _ADDRESS: Memory addresses, removed because they are noise that changes between runs.
    _Secrets: Objects seen under a sensitive name, by id. Holding them keeps the ids unique.
    _NO_SECRETS: The empty set of secrets.
    _get_mro: Reads the MRO of a class without running a metaclass override.
    _get_namespace: Reads the namespace of a class the same way.
    _get_name: Reads the name of a class the same way.
    _get_module: Reads the module of a class the same way.
    _CONTAINERS: Built-in types rendered item by item, subclasses included.
    _LITERALS: Types whose literal syntax already says what they are, so no class name is added.
    _BRACKETS: Delimiters of the sequence types.
    _BUILTIN_REPRS: Owners of a ``__repr__`` that may be replaced by the bounded rendering.
    _USER_WRAPPERS: The ``collections`` classes that wrap their content in ``data``.
    _KEYS: Type of ``dict.keys()``.
    _VALUES: Type of ``dict.values()``.
    _DICT_VIEWS: The three dictionary view types.
    _OWN: Classification of a frame of this package.
    _LOGGING: Classification of a frame of the stdlib ``logging`` package.
    _EXTERNAL: Classification of a frame of the stdlib or of an installed package.
    _APP: Classification of a frame of the application.
    _OWN_DIR: Directory of this package.
    _LOGGING_DIR: Directory of the stdlib ``logging`` package.
    _STDLIB_DIRS: Directories of the standard library.
    _cached_sensitive_names: Memoised `_sensitive_names`, used for a plain `Redactor` only, whose answers never change.
    _UNHELD: Reference count of an ``f_locals`` snapshot nobody else holds, measured on this interpreter; None without reference counts.
    _Bound: What a method is bound to: parameter name, instance and class.
    _NOT_BOUND: The value of `_Bound` for a plain function.
"""

from __future__ import annotations

import array
import collections
import dataclasses
import enum
import functools
import inspect
import itertools
import logging
import os
import re
import sys
import sysconfig
import types
import weakref
from collections.abc import Iterable, Iterator, Mapping
from dataclasses import dataclass
from types import CodeType, FrameType, TracebackType
from typing import Any, cast

from ._model import Entry
from ._redact import Redactor

_UNREPRABLE = "<unreprable>"
_MASKED = object()
_UNKNOWN = "<unknown>"
_MAX_NESTING = 6
# A linked list whose link is called "parent" must not turn one call into megabytes.
_MAX_PARENTS = 100
_MAX_WRAPPERS = 10

_CONTROL = re.compile("[\x00-\x1f\x7f-\x9f\u2028\u2029]")
_ADDRESS = re.compile(r"(?: object)? at 0x[0-9A-Fa-f]+|(?: object)? 0x[0-9A-Fa-f]{8,}(?=[>\s,)])")


# id -> object, for the values seen under a sensitive name. Holding them keeps the ids unique.
_Secrets = Mapping[int, object]
_NO_SECRETS: _Secrets = types.MappingProxyType({})


@dataclass(frozen=True, slots=True)
class CaptureOptions:
    """
    What to capture and how much of it. Immutable and shared by every call of one logger.

    Attributes:
        log_args: Show function arguments.
        log_attrs: Show instance attributes.
        log_private_attrs: Include attributes starting with an underscore.
        max_depth: Maximum stack entries; None or negative for no limit.
        boundary: Which frames are shown: "app", "package", "module" or None.
        max_value_length: Maximum length of one rendered value.
        max_items: Maximum items shown for a container or attributes for an object.
        parent_attrs: Attributes followed to find parent objects.
        redactor: Decides what to mask; None disables masking.
    """

    log_args: bool = True
    log_attrs: bool = True
    log_private_attrs: bool = False
    max_depth: int | None = None  # None or negative: unlimited
    boundary: str | None = "app"  # "app", "package", "module" or None
    max_value_length: int = 200
    max_items: int = 20
    parent_attrs: tuple[str, ...] = ("parent", "_parent", "owner", "_owner")
    redactor: Redactor | None = Redactor()


# ---------------------------------------------------------------------------
# Reading objects without running their code
# ---------------------------------------------------------------------------

_get_mro = type.__dict__["__mro__"].__get__
_get_namespace = type.__dict__["__dict__"].__get__
_get_name = type.__dict__["__name__"].__get__
_get_module = type.__dict__["__module__"].__get__


def _clean(text: str) -> str:
    """Escape anything that could forge a new line or drive a terminal."""
    # Nothing _CONTROL matches is printable; most text stops here.
    if str.isprintable(text):
        return text
    return _CONTROL.sub(lambda m: m.group().encode("unicode_escape").decode("ascii"), text)


def _type_name(cls: type) -> str:
    """Name of a class, cleaned, read without running its code."""
    return _clean(str.__str__(_get_name(cls)))


def _type_module(cls: type) -> str:
    """Module of a class, or a placeholder when it is missing or not a string."""
    try:
        module = _get_module(cls)
    except Exception:
        return _UNKNOWN
    return module if type(module) is str else _UNKNOWN


def _class_lookup(cls: type, name: str) -> tuple[type | None, Any]:
    """Find an attribute along the MRO without triggering descriptors; returns its owner and raw value."""
    for klass in _get_mro(cls):
        namespace = _get_namespace(klass)
        if name in namespace:
            return klass, namespace[name]
    return None, None


def _instance_dict(obj: object) -> dict[Any, Any] | None:
    """The ``__dict__`` of an object, bypassing ``__getattribute__`` overrides; None without one."""
    try:
        namespace = object.__getattribute__(obj, "__dict__")
    except Exception:
        return None
    return namespace if issubclass(type(namespace), dict) else None


def _slot_items(obj: object) -> Iterator[tuple[str, Any]]:
    """Names and values of the assigned ``__slots__`` of an object, base classes first."""
    cls = type(obj)
    for klass in reversed(_get_mro(cls)):
        namespace = _get_namespace(klass)
        if "__slots__" not in namespace:
            continue
        for name, descriptor in namespace.items():
            if type(descriptor) is types.MemberDescriptorType:
                try:
                    value = descriptor.__get__(obj, cls)
                except AttributeError:
                    continue  # declared but never assigned
                yield name, value


def _stored_items(obj: object) -> list[tuple[str, Any]]:
    """Instance attributes held in ``__dict__`` or slots. Properties are never evaluated."""
    items = dict(_slot_items(obj))
    namespace = _instance_dict(obj)
    if namespace is not None:
        for name, value in list(dict.items(namespace)):
            if type(name) is str:
                items[name] = value
    return list(items.items())


def _stored_value(obj: object, name: str) -> Any:
    """One stored attribute by name, None if absent; used to follow parents without running properties."""
    namespace = _instance_dict(obj)
    if namespace is not None and name in namespace:
        return dict.__getitem__(namespace, name)
    cls = type(obj)
    owner, descriptor = _class_lookup(cls, name)
    if owner is not None and type(descriptor) is types.MemberDescriptorType:
        try:
            return descriptor.__get__(obj, cls)
        except AttributeError:
            return None
    return None


# ---------------------------------------------------------------------------
# Bounded representation
# ---------------------------------------------------------------------------


def _scalar_repr(value: Any, limit: int) -> str | None:
    """
    The repr of an exact built-in scalar, possibly longer than ``limit``; None for anything else.

    Only types are compared, so no user code runs.
    """
    cls = type(value)
    if cls is str or cls is bytes:
        return repr(value[: limit + 1])
    # A bigger int goes the long way: converting it is quadratic.
    if cls is int and int.bit_length(value) <= 4 * limit:
        return int.__repr__(value)
    if value is None or cls is bool or cls is float or cls is complex:
        return repr(value)
    return None


def _truncate(text: str, limit: int) -> str:
    """Cut a text to ``limit`` characters, showing "..." when there is room for it."""
    if len(text) <= limit:
        return text
    return text[: limit - 3] + "..." if limit > 3 else text[:limit]


class _Full(BaseException):
    """Stops the rendering as soon as the size budget is spent. BaseException: passes our own handlers."""


class _Renderer:
    """
    Builds the representation of one value piece by piece, stopping when the length budget is spent.

    The work done is therefore proportional to what is shown, not to the size of the value.

    Attributes:
        limit: Maximum length of the result.
        max_items: Maximum items per container.
        redactor: Decides which keys and fields are masked, or None.
        secrets: Objects to mask wherever they appear.
        parts: Pieces written so far.
        size: Their total length.
        path: Ids of the containers being rendered, to detect cycles.
    """

    __slots__ = ("limit", "max_items", "redactor", "secrets", "parts", "size", "path")

    def __init__(self, options: CaptureOptions, secrets: _Secrets) -> None:
        """Start an empty rendering with the bounds of the options."""
        limit, max_items = options.max_value_length, options.max_items
        self.limit = limit if limit > 0 else 0
        self.max_items = max_items if max_items > 0 else 0
        self.redactor = options.redactor
        self.secrets = secrets
        self.parts: list[str] = []
        self.size = 0
        self.path: set[int] = set()

    def add(self, text: str) -> None:
        """Append a piece, and raise `_Full` once the budget is exceeded."""
        self.parts.append(text)
        self.size += len(text)
        if self.size > self.limit:
            raise _Full

    def render(self, value: Any, depth: int = 0) -> None:
        """Render one value at a nesting depth; a value that fails shows as unreprable, the rest continues."""
        try:
            if id(value) in self.secrets:
                self.add(Redactor.MASK)
                return
            text = _scalar_repr(value, self.limit)
            # Unlike other scalars, an int nested too deeply is elided like a container.
            if text is not None and (depth <= _MAX_NESTING or type(value) is not int):
                self.add(text)
                return
            self._dispatch(value, depth)
        except Exception:
            self.add(_UNREPRABLE)

    def _sensitive(self, key: Any) -> bool:
        """Whether a dictionary key (``str`` or ``bytes``) names a secret."""
        if self.redactor is None:
            return False
        cls = type(key)
        if issubclass(cls, str):
            return self.redactor.is_sensitive(str.__str__(key))
        if issubclass(cls, bytes):
            return self.redactor.is_sensitive(bytes.decode(key[:256], "latin-1"))
        return False

    def _pair(self, name: Any, value: Any, depth: int) -> None:
        """Render the value of a named item, or the mask if its name is sensitive."""
        if self._sensitive(name):
            self.add(Redactor.MASK)
        else:
            self.render(value, depth)

    def _sequence(self, items: Iterable[Any], total: int, depth: int) -> None:
        """Render the first items of an iterable, separated by commas, then how many are hidden."""
        for index, item in enumerate(itertools.islice(items, self.max_items)):
            if index:
                self.add(", ")
            self.render(item, depth + 1)
        self._more(total)

    def _mapping(self, items: Iterable[tuple[Any, Any]], total: int, depth: int) -> None:
        """Render the first pairs of a mapping in braces, masking by key."""
        self.add("{")
        for index, (key, item) in enumerate(itertools.islice(items, self.max_items)):
            if index:
                self.add(", ")
            self.render(key, depth + 1)
            self.add(": ")
            self._pair(key, item, depth + 1)
        self._more(total)
        self.add("}")

    def _fields(self, name: str, items: list[tuple[str, Any]], depth: int) -> None:
        """Render ``Name(field=value, ...)``, the form shared by dataclasses, named tuples and namespaces."""
        self.add(name + "(")
        for index, (key, item) in enumerate(items[: self.max_items]):
            if index:
                self.add(", ")
            self.add(_clean(key) + "=")
            self._pair(key, item, depth + 1)
        self._more(len(items))
        self.add(")")

    def _more(self, total: int) -> None:
        """Say how many items were left out."""
        hidden = total - min(total, self.max_items)
        if hidden:
            separator = ", " if self.max_items else ""
            self.add(f"{separator}... +{hidden} more")

    def _dispatch(self, value: Any, depth: int) -> None:
        """Guard compound values against cycles and excessive nesting before rendering them."""
        cls = type(value)
        if issubclass(cls, enum.Enum):
            self._enum(value, cls, depth)
            return
        ident = id(value)
        if ident in self.path:
            self.add("...")
            return
        if depth > _MAX_NESTING:
            self.add("...")
            return
        self.path.add(ident)
        try:
            self._compound(value, cls, depth)
        finally:
            self.path.discard(ident)

    def _enum(self, value: Any, cls: type, depth: int) -> None:
        """Render an enum member from its stored name and value, without calling its methods."""
        namespace = _instance_dict(value) or {}
        name = namespace.get("_name_")
        self.add(f"<{_type_name(cls)}")
        if type(name) is str:
            self.add("." + _clean(name))
        self.add(": ")
        self.render(namespace.get("_value_"), depth + 1)
        self.add(">")

    def _compound(self, value: Any, cls: type, depth: int) -> None:
        """
        Choose how to render by type, calling a user ``__repr__`` only when nothing safer describes the value.
        """
        owner, function = _class_lookup(cls, "__repr__")

        if issubclass(cls, int):
            if owner is not int:
                self._opaque(value, cls, owner)
            elif int.bit_length(value) > 4 * self.limit:
                # Converting a huge int is quadratic, and refused outright by recent Pythons.
                self.add(f"<int of {int.bit_length(value)} bits>")
            else:
                self.add(int.__repr__(value))
            return

        for base in _CONTAINERS:
            if issubclass(cls, base):
                self._container(value, cls, base, owner, function, depth)
                return

        if cls in _DICT_VIEWS:
            self._view(value, cls, depth)
        elif cls is types.MappingProxyType:
            self.add("mappingproxy(")
            self._mapping(value.items(), len(value), depth)
            self.add(")")
        elif cls is type(os.environ):
            data = (_instance_dict(value) or {})["_data"]
            decode = value.decodekey
            self.add("environ(")
            self._mapping(((decode(k), value.decodevalue(v)) for k, v in data.items()), len(data), depth)
            self.add(")")
        elif owner in _USER_WRAPPERS:
            self.add(_type_name(cls) + "(")
            self.render((_instance_dict(value) or {})["data"], depth + 1)
            self.add(")")
        elif owner is collections.ChainMap:
            maps = (_instance_dict(value) or {})["maps"]
            self.add(_type_name(cls) + "(")
            self._sequence(maps, len(maps), depth)
            self.add(")")
        elif _is_generated_dataclass_repr(cls, function):
            self._dataclass(value, cls, depth)
        elif owner is types.SimpleNamespace or (owner is not None and _is_argparse_namespace(owner)):
            self._fields(_type_name(cls), _stored_items(value), depth)
        elif issubclass(cls, BaseException) and owner is BaseException:
            args = BaseException.__dict__["args"].__get__(value)
            self.add(_type_name(cls) + "(")
            self._sequence(args, len(args), depth)
            self.add(")")
        elif issubclass(cls, type) and owner is type:
            self.add(f"<class '{_clean(_type_module(value))}.{_type_name(value)}'>")
        elif cls is types.FunctionType or cls is types.BuiltinFunctionType or cls is types.MethodType:
            # The default repr of a bound method embeds the repr of its whole instance.
            kind = "bound method" if cls is types.MethodType else "function"
            self.add(f"<{kind} {_clean(str(value.__qualname__))}>")
        elif issubclass(cls, functools.partial) and owner is functools.partial:
            self._partial(value, depth)
        elif issubclass(cls, types.ModuleType) and owner is types.ModuleType:
            self.add(f"<module {_clean(str((_instance_dict(value) or {}).get('__name__')))}>")
        elif owner is array.array and len(value) > self.max_items:
            self.add(f"array({value.typecode!r}, [")
            self._sequence(value[: self.max_items], len(value), depth)
            self.add("])")
        else:
            self._opaque(value, cls, owner)

    def _container(
        self, value: Any, cls: type, base: Any, owner: type | None, function: Any, depth: int
    ) -> None:
        """
        Render a built-in container or a subclass; a custom ``__repr__`` is respected and only called when cheap.
        """
        size = base.__len__(value)

        if base is tuple and _is_namedtuple_repr(cls, function):
            _, names = _class_lookup(cls, "_fields")
            self._fields(_type_name(cls), list(zip(names, tuple.__iter__(value))), depth)
            return

        if owner is not None and owner not in _BUILTIN_REPRS:
            # The class chose its own repr, possibly to hide something: never expose the content
            # behind its back. It is only called when its cost is known to be small.
            if self._is_flat(value, base, size):
                self._opaque(value, cls, owner)
                return
            if not (base is dict and any(self._sensitive(k) for k in itertools.islice(dict.keys(value), 100))):
                self.add(f"<{_type_name(cls)} len={size}>")
                return

        name = None if cls in _LITERALS else _type_name(cls)
        if base in (str, bytes, bytearray):
            data = base.__getitem__(value, slice(0, self.limit + 1))
            self.add(repr(data))
        elif base is dict:
            if name is not None:
                self.add(name + "(")
            self._mapping(dict.items(value), size, depth)
            if name is not None:
                self.add(")")
        else:
            opening, closing = _BRACKETS[base]
            if base is set and size == 0 and name is None:
                self.add("set()")
                return
            if name is not None:
                opening, closing = f"{name}({opening}", f"{closing})"
            self.add(opening)
            self._sequence(base.__iter__(value), size, depth)
            if cls is tuple and size == 1:
                self.add(",")
            self.add(closing)

    def _is_flat(self, value: Any, base: Any, size: int) -> bool:
        """Whether calling the ``__repr__`` of a container is bounded and cannot reveal a secret."""
        if base in (str, bytes, bytearray):
            return size <= self.limit
        if size > self.max_items:
            return False
        if base is dict:
            if any(self._sensitive(key) for key in dict.keys(value)):
                return False
            items: Iterable[Any] = itertools.chain(dict.keys(value), dict.values(value))
        else:
            items = base.__iter__(value)
        for item in items:
            if id(item) in self.secrets:
                return False
            cls = type(item)
            if cls is str or cls is bytes:
                if len(item) > self.limit:
                    return False
            elif not (item is None or cls is int or cls is bool or cls is float):
                return False
        return True

    def _view(self, value: Any, cls: type, depth: int) -> None:
        """Render a dictionary view, keeping the key of each value to mask by name."""
        mapping = value.mapping
        size = len(mapping)
        self.add(cls.__name__ + "([")
        for index, (key, item) in enumerate(itertools.islice(mapping.items(), self.max_items)):
            if index:
                self.add(", ")
            if cls is _KEYS:
                self.render(key, depth + 1)
            elif cls is _VALUES:
                self._pair(key, item, depth + 1)
            else:
                self.add("(")
                self.render(key, depth + 1)
                self.add(", ")
                self._pair(key, item, depth + 1)
                self.add(")")
        self._more(size)
        self.add("])")

    def _dataclass(self, value: Any, cls: type, depth: int) -> None:
        """Render a dataclass from its stored fields, instead of its generated ``__repr__``."""
        _, fields = _class_lookup(cls, "__dataclass_fields__")
        stored = dict(_stored_items(value))
        items = []
        for name, field in fields.items():
            # _field_type separates real fields from ClassVar and InitVar pseudo-fields.
            if not field.repr or field._field_type is not getattr(dataclasses, "_FIELD"):
                continue
            if name in stored:
                items.append((name, stored[name]))
            else:
                items.append((name, _class_lookup(cls, name)[1]))
        self._fields(_type_name(cls), items, depth)

    def _partial(self, value: Any, depth: int) -> None:
        """Render a ``functools.partial`` with bounded arguments, masking keywords by name."""
        self.add("partial(")
        self.render(value.func, depth + 1)
        for item in value.args[: self.max_items]:
            self.add(", ")
            self.render(item, depth + 1)
        for key, item in itertools.islice(value.keywords.items(), self.max_items):
            self.add(f", {_clean(key)}=")
            self._pair(key, item, depth + 1)
        self.add(")")

    def _opaque(self, value: Any, cls: type, owner: type | None) -> None:
        """
        Use the object's own ``__repr__``, or just its class name when it has the default one; addresses are removed.
        """
        if owner is object:
            self.add(f"<{_type_name(cls)}>")
            return
        text = str.__str__(repr(value))
        head = text[: 2 * self.limit + 64]
        self.add(_clean(_ADDRESS.sub("", head)))


_CONTAINERS: tuple[Any, ...] = (dict, list, tuple, set, frozenset, collections.deque, str, bytes, bytearray)
_LITERALS = (dict, list, tuple, set, str, bytes)
_BRACKETS: dict[type[Any], tuple[str, str]] = {
    list: ("[", "]"),
    tuple: ("(", ")"),
    set: ("{", "}"),
    frozenset: ("{", "}"),
    collections.deque: ("[", "]"),
}
_BUILTIN_REPRS = frozenset(_CONTAINERS) | {
    collections.OrderedDict,
    collections.defaultdict,
    collections.Counter,
    object,
}
_USER_WRAPPERS = (collections.UserDict, collections.UserList, collections.UserString)
_KEYS: type[Any] = type({}.keys())
_VALUES: type[Any] = type({}.values())
_DICT_VIEWS: tuple[type[Any], ...] = (_KEYS, _VALUES, type({}.items()))


def _function_code(function: Any) -> CodeType | None:
    """Code of a plain Python function, None for anything else."""
    if type(function) is not types.FunctionType:
        return None
    code = function.__code__
    # PyPy: built-in methods are functions too, with a code object that has no file.
    return code if type(code) is CodeType else None


def _is_generated_dataclass_repr(cls: type, function: Any) -> bool:
    """Whether ``__repr__`` is the one ``dataclasses`` generated, which can safely be replaced."""
    if _class_lookup(cls, "__dataclass_fields__")[0] is None:
        return False
    # The generated method sits behind reprlib.recursive_repr.
    namespace = _instance_dict(function)
    code = _function_code((namespace or {}).get("__wrapped__", function))
    return code is not None and code.co_filename in ("<string>", dataclasses.__file__)


def _is_namedtuple_repr(cls: type, function: Any) -> bool:
    """Whether ``__repr__`` is the one of ``namedtuple``, not one the class wrote."""
    code = _function_code(function)
    return (
        code is not None
        and code.co_filename == collections.__file__
        and _class_lookup(cls, "_fields")[0] is not None
    )


def _is_argparse_namespace(owner: type) -> bool:
    """Recognise ``argparse.Namespace`` without importing ``argparse``."""
    argparse = sys.modules.get("argparse")
    return argparse is not None and owner is getattr(argparse, "_AttributeHolder", None)


def safe_repr(value: Any, options: CaptureOptions) -> str:
    """
    A single-line representation of at most ``max_value_length`` characters. Never raises.

    The work done is proportional to that length, not to the size of the value, except for
    classes that define their own ``__repr__``.

    Args:
        value: Anything.
        options: Bounds and redaction rules.

    Returns:
        The representation, with sensitive dictionary keys and fields masked.

    Example:
        safe_repr({"user": "ada", "password": "x"}, CaptureOptions())
    """
    return _safe_repr(value, options, _NO_SECRETS)


def render_message(value: object, options: CaptureOptions) -> str:
    """
    The text of a message that is not a string.

    A built-in container, or an object whose class has no ``__str__`` of its own, goes through
    `safe_repr`, with generous bounds, so that its sensitive keys and fields are masked; anything
    else through ``str``, with `safe_repr` if that fails.

    Args:
        value: The message.
        options: Redaction rules.

    Returns:
        The message text.

    Example:
        render_message({"token": "abc"}, CaptureOptions())
    """
    try:
        cls = type(value)
        # Without a __str__ of its own, str() gives the repr, which would show every field.
        if options.redactor is not None and (
            issubclass(cls, (dict, list, tuple, set, frozenset)) or cls.__str__ is object.__str__
        ):
            return safe_repr(
                value, dataclasses.replace(options, max_value_length=10_000, max_items=1_000)
            )
        return str.__str__(str(value))
    except Exception:
        return safe_repr(value, options)


def _safe_repr(value: Any, options: CaptureOptions, secrets: _Secrets) -> str:
    """`safe_repr` that also masks, by identity, the objects in ``secrets``."""
    try:
        if id(value) in secrets:
            value = _MASKED
        limit = options.max_value_length
        if limit < 0:
            limit = 0
        try:
            text = Redactor.MASK if value is _MASKED else _scalar_repr(value, limit)
        except ValueError:  # more digits than sys.get_int_max_str_digits() allows
            text = None
        if text is None:
            renderer = _Renderer(options, secrets)
            try:
                renderer.render(value)
            except _Full:
                pass
            text = "".join(renderer.parts)
        return _truncate(text, limit)
    except Exception:
        return _UNREPRABLE


def _render_named(name: str, value: Any, options: CaptureOptions, secrets: _Secrets) -> str:
    """Render a named value: the mask if the name is sensitive, else its bounded representation."""
    redactor = options.redactor
    if redactor is not None and redactor.is_sensitive(name):
        return redactor.MASK
    return _safe_repr(value, options, secrets)


# ---------------------------------------------------------------------------
# Which frames belong to whom
# ---------------------------------------------------------------------------

_OWN, _LOGGING, _EXTERNAL, _APP = range(4)


def _normalise(path: str) -> str:
    """Canonical form of a path, so that directories can be compared by prefix."""
    return os.path.normcase(os.path.realpath(path))


_OWN_DIR = _normalise(os.path.dirname(__file__)) + os.sep
_LOGGING_DIR = _normalise(os.path.dirname(logging.__file__)) + os.sep
_STDLIB_DIRS = tuple(
    {
        _normalise(path) + os.sep
        for path in (sysconfig.get_path("stdlib"), sysconfig.get_path("platstdlib"), os.path.dirname(os.__file__))
        if path
    }
)


@functools.lru_cache(maxsize=4096)
def _classify(filename: str) -> int:
    """Whose code a file is: this package, ``logging``, external or the application. Cached by filename."""
    if filename.startswith("<"):
        return _EXTERNAL if filename.startswith("<frozen ") else _APP
    path = _normalise(filename)
    if path.startswith(_OWN_DIR):
        return _OWN
    if path.startswith(_LOGGING_DIR):
        return _LOGGING
    parts = path.split(os.sep)
    if "site-packages" in parts or "dist-packages" in parts or path.startswith(_STDLIB_DIRS):
        return _EXTERNAL
    return _APP


def _module_of(frame: FrameType) -> str:
    """Module name of a frame, or a placeholder."""
    name = frame.f_globals.get("__name__")
    return name if type(name) is str else _UNKNOWN


def _package_of(frame: FrameType) -> str:
    """Top-level package of a frame, also for code run with ``python -m``."""
    name = _module_of(frame)
    if name == "__main__":  # "python -m package.module"
        spec = frame.f_globals.get("__spec__")
        name = getattr(spec, "name", name)
    return name.partition(".")[0]


class _Boundary:
    """
    Keep, skip or stop, relative to the frame the capture starts from.

    Attributes:
        mode: "app", "package", "module" or None.
        module: Module of the starting frame.
        package: Top-level package of the starting frame.
        own_package_exempt: Whether that package is always kept, which is not the case for the stdlib.
    """

    __slots__ = ("mode", "module", "package", "own_package_exempt")

    def __init__(self, reference: FrameType, mode: str | None) -> None:
        """Take the reference module and package from the starting frame."""
        self.mode = mode
        self.module = _module_of(reference)
        self.package = _package_of(reference)
        # A stdlib callback that logs must not drag in every frame of its stdlib package.
        self.own_package_exempt = self.package not in sys.stdlib_module_names

    def keeps(self, frame: FrameType) -> bool | None:
        """
        True: keep. False: skip. None: stop walking.

        Args:
            frame: A frame further up the stack.

        Returns:
            The decision.
        """
        kind = _classify(frame.f_code.co_filename)
        if kind == _OWN:
            return False
        if self.mode is None:
            return True
        if self.mode == "module":
            return True if _module_of(frame) == self.module else None
        if self.mode == "package":
            return _package_of(frame) == self.package
        return kind == _APP or (self.own_package_exempt and _package_of(frame) == self.package)

    def keeps_class(self, cls: type) -> bool | None:
        """The same decision for a parent object, from where its class is defined."""
        module = _type_module(cls)
        if self.mode is None:
            return True
        if self.mode == "module":
            return True if module == self.module else None
        package = module.partition(".")[0]
        if package == self.package or (module == "__main__" and self.module == "__main__"):
            return True
        if self.mode == "package":
            return False
        namespace = getattr(sys.modules.get(module), "__dict__", None)
        filename = None if namespace is None else namespace.get("__file__")
        if type(filename) is str:
            return _classify(filename) == _APP
        return module not in sys.builtin_module_names


# ---------------------------------------------------------------------------
# Frames
# ---------------------------------------------------------------------------


def _holds_code(attribute: Any, code: CodeType) -> bool:
    """Whether a class attribute, properties included, runs this code."""
    cls = type(attribute)
    if cls is property:
        return any(_wraps_code(f, code) for f in (attribute.fget, attribute.fset, attribute.fdel))
    if cls is functools.cached_property:
        return _wraps_code(attribute.func, code)
    return _wraps_code(attribute, code)


def _wraps_code(function: Any, code: CodeType) -> bool:
    """Whether a function, or one it says it wraps, has this code."""
    for _ in range(_MAX_WRAPPERS):
        if function is None:
            return False
        if _function_code(function) is code:
            return True
        namespace = _instance_dict(function)
        function = None if namespace is None else namespace.get("__wrapped__")
    return False


def _defines(cls: type, code: CodeType, kinds: str) -> bool:
    """Whether ``code`` is a method of ``cls``: an "instance" one, or a "class" one."""
    name = code.co_name
    private = name.startswith("__") and not name.endswith("__")
    for klass in _get_mro(cls):
        key = f"_{_get_name(klass).lstrip('_')}{name}" if private else name
        attribute = _get_namespace(klass).get(key)
        if attribute is None:
            continue
        kind = type(attribute)
        if kind is classmethod:
            found = kinds == "class" and _wraps_code(attribute.__func__, code)
        elif kind is staticmethod:
            # __new__ is a static method that nevertheless receives the class.
            found = kinds == "class" and name == "__new__" and _wraps_code(attribute.__func__, code)
        else:
            found = kinds == "instance" and _holds_code(attribute, code)
        if found:
            return True
    return False


def _bound_argument(code: CodeType, local_vars: Any) -> tuple[str | None, Any, type | None]:
    """(parameter name, instance, class) for a method; instance is None for a class method."""
    if not code.co_argcount:
        return None, None, None
    first = code.co_varnames[0]
    if first not in local_vars:
        return None, None, None
    value = local_vars[first]
    cls = type(value)
    if issubclass(cls, type) and _defines(value, code, "class"):
        return first, None, value
    if _defines(cls, code, "instance"):
        return first, value, cls
    # A decorator without functools.wraps hides the code; "self" plus a method of that name will do.
    if first == "self":
        owner, attribute = _class_lookup(cls, code.co_name)
        if owner is not None and type(attribute) is types.FunctionType:
            return first, value, cls
    return None, None, None


@functools.lru_cache(maxsize=4096)
def _parameters(
    names: tuple[str, ...], positional: int, keyword_only: int, flags: int
) -> tuple[tuple[str, str], ...]:
    """(label, local variable name) of each parameter. Keyed on names and numbers only."""
    end = positional + keyword_only
    parameters = [(name, name) for name in names[:positional]]
    if flags & inspect.CO_VARARGS:
        parameters.append((f"*{names[end]}", names[end]))
        end += 1
    parameters.extend((name, name) for name in names[positional : positional + keyword_only])
    if flags & inspect.CO_VARKEYWORDS:
        parameters.append((f"**{names[end]}", names[end]))
    # ".0" is the iterator a comprehension receives: not something the author wrote.
    return tuple(item for item in parameters if not item[1].startswith("."))


def _arguments(
    code: CodeType, local_vars: Any, skip: str | None, options: CaptureOptions, secrets: _Secrets
) -> dict[str, str] | None:
    """Rendered arguments of a frame by label, leaving out the bound one and empty star parameters."""
    result = {}
    parameters = _parameters(code.co_varnames, code.co_argcount, code.co_kwonlyargcount, code.co_flags)
    for label, name in parameters:
        if name == skip or name not in local_vars:
            continue
        value = local_vars[name]
        if label[0] == "*" and (type(value) is tuple or type(value) is dict) and not value:
            continue
        result[label] = _render_named(name, value, options, secrets)
    return result or None


def _attributes(obj: object, options: CaptureOptions, secrets: _Secrets) -> dict[str, str] | None:
    """Rendered instance attributes, private ones only on request, at most ``max_items``."""
    try:
        items = _stored_items(obj)
        if not options.log_private_attrs:
            items = [item for item in items if not item[0].startswith("_")]
        shown = max(options.max_items, 0)
        result = {_clean(name): _render_named(name, value, options, secrets) for name, value in items[:shown]}
        if len(items) > shown:
            result["..."] = f"+{len(items) - shown} more"
        return result or None
    except Exception:
        return None


# ---------------------------------------------------------------------------
# Secrets passed on under another name
# ---------------------------------------------------------------------------


def _add_secret(secrets: dict[int, object], value: object) -> None:
    """Remember ``value``, unless it is one of those objects Python shares between unrelated uses."""
    cls = type(value)
    if value is None or cls is bool:
        return
    if cls is int and -5 <= cast(int, value) <= 256:
        return
    if (cls is str or cls is bytes) and len(cast(str, value)) < 2:
        return
    if (cls is tuple or cls is list or cls is dict or cls is set or cls is frozenset) and not value:
        return
    secrets[id(value)] = value


def _sensitive_names(redactor: Redactor, *groups: tuple[str, ...]) -> tuple[str, ...]:
    """The names that the redactor calls sensitive, from several tuples of variable names."""
    return tuple(name for names in groups for name in names if redactor.is_sensitive(name))


# The names of a function never change, and every record walks the same ones. Not used for a
# subclass of Redactor, whose answers may vary.
_cached_sensitive_names = functools.lru_cache(maxsize=4096)(_sensitive_names)


def _local_secrets(frame: FrameType, redactor: Redactor, secrets: dict[int, object]) -> None:
    """Collect the values this frame holds under a sensitive name, to mask them under any other name."""
    try:
        code = frame.f_code
        select = _cached_sensitive_names if type(redactor) is Redactor else _sensitive_names
        if code.co_flags & inspect.CO_OPTIMIZED:
            found = select(redactor, code.co_varnames, code.co_cellvars, code.co_freevars)
            keywords = None
            if code.co_flags & inspect.CO_VARKEYWORDS:
                index = code.co_argcount + code.co_kwonlyargcount
                keywords = code.co_varnames[index + bool(code.co_flags & inspect.CO_VARARGS)]
        else:  # a module or class body: the names it mentions
            found, keywords = select(redactor, code.co_names), None
        if not found and keywords is None:
            return
        local_vars = frame.f_locals
        try:
            for name in found:
                if name in local_vars:
                    value = local_vars[name]
                    _add_secret(secrets, value)
                    if type(value) is tuple:  # *tokens
                        for item in value:
                            _add_secret(secrets, item)
            if keywords is not None and keywords in local_vars:
                for key, value in list(dict.items(local_vars[keywords])):
                    if type(key) is str and redactor.is_sensitive(key):
                        _add_secret(secrets, value)
        finally:
            _release_snapshot(frame, local_vars)
    except Exception:
        pass


def _attribute_secrets(obj: object, redactor: Redactor, secrets: dict[int, object]) -> None:
    """Collect the values an object stores under a sensitive attribute name."""
    try:
        for name, value in _stored_items(obj):
            if redactor.is_sensitive(name):
                _add_secret(secrets, value)
    except Exception:
        pass


def _wrapped_codes(function: object) -> Iterator[tuple[CodeType, int]]:
    """(code, parameters already bound) of a function and of everything it says it wraps."""
    bound = 0
    if type(function) is types.MethodType:
        function, bound = function.__func__, 1
    for _ in range(_MAX_WRAPPERS):
        code = _function_code(function)
        if code is not None:
            yield code, bound
        namespace = _instance_dict(function)
        function = None if namespace is None else namespace.get("__wrapped__")
        if function is None:
            return


def _forwarded_secrets(
    code: CodeType, local_vars: Any, instance: object, redactor: Redactor, secrets: dict[int, object]
) -> None:
    """
    For a ``*args`` wrapper: the positions that the function it closes over (or stores on its
    instance) calls sensitive. Its frame may not exist yet, or any more.
    """
    try:
        if not code.co_flags & inspect.CO_VARARGS:
            return
        candidates = [local_vars[name] for name in code.co_freevars if name in local_vars]
        if instance is not None:
            candidates.extend(value for _, value in _stored_items(instance))
        forwarded: list[object] | None = None
        for candidate in candidates:
            for target, bound in _wrapped_codes(candidate):
                if forwarded is None:
                    star = code.co_varnames[code.co_argcount + code.co_kwonlyargcount]
                    positional = [local_vars.get(name) for name in code.co_varnames[: code.co_argcount]]
                    extra = local_vars.get(star)
                    rest = list(extra) if type(extra) is tuple else []
                    forwarded = positional + rest
                names = target.co_varnames[bound : target.co_argcount]
                sensitive = [index for index, name in enumerate(names) if redactor.is_sensitive(name)]
                if target.co_flags & inspect.CO_VARARGS:
                    star = target.co_varnames[target.co_argcount + target.co_kwonlyargcount]
                    if redactor.is_sensitive(star):
                        sensitive.extend(range(len(names), len(forwarded)))
                for index in sensitive:
                    # The wrapper may pass its own parameters on, or only its *args.
                    for values in (forwarded, rest):
                        if index < len(values):
                            _add_secret(secrets, values[index])
    except Exception:
        pass


# ---------------------------------------------------------------------------
# Entries
# ---------------------------------------------------------------------------


def _references(snapshot: dict[str, Any]) -> int:
    """Reference count of a snapshot, taken at the same call depth as in `_release_snapshot`."""
    return sys.getrefcount(snapshot)


def _unheld_references() -> int:
    """
    What ``sys.getrefcount`` gives `_release_snapshot` for a snapshot held only by its frame and
    by the caller's variable. `_references` stands for that function: same call depth.
    """
    snapshot = sys._getframe().f_locals
    return _references(snapshot)


# Measured rather than written down: the number of references differs between versions.
# PyPy has no reference counts: the snapshot is then left to its garbage collector.
_UNHELD = _unheld_references() if hasattr(sys, "getrefcount") else None


def _release_snapshot(frame: FrameType, snapshot: dict[str, Any]) -> None:
    """
    Before 3.13, reading ``f_locals`` leaves a snapshot dict on a function's frame, which keeps
    deleted variables alive, and makes a cycle with a stored traceback. The next read rebuilds
    it, so it can be emptied. The ``f_locals`` of a module or class body is its real namespace.
    """
    if sys.version_info >= (3, 13) or not frame.f_code.co_flags & inspect.CO_OPTIMIZED:
        return
    # After a trace function returns, the interpreter copies the snapshot back into the
    # variables: anything missing from it would be unbound.
    if sys.gettrace() is not None:
        return
    # One reference more than the frame and our caller's variable means that the application
    # holds the result of its own locals(): leave its content alone.
    if _UNHELD is not None and sys.getrefcount(snapshot) <= _UNHELD:
        snapshot.clear()
        return
    for name, value in list(snapshot.items()):
        if not issubclass(type(value), BaseException):
            continue
        tb = BaseException.__dict__["__traceback__"].__get__(value)
        while tb is not None:
            if tb.tb_frame is frame:
                del snapshot[name]
                break
            tb = tb.tb_next


_Bound = tuple[str | None, object, type | None]
_NOT_BOUND: _Bound = (None, None, None)


def _inspect_frame(
    frame: FrameType, redactor: Redactor | None, secrets: dict[int, object], inspected: set[int]
) -> _Bound:
    """First pass over a frame that will be shown: whose method it runs, and what it must hide."""
    code = frame.f_code
    bound = _NOT_BOUND
    try:
        if not (code.co_argcount or code.co_kwonlyargcount or code.co_flags & (inspect.CO_VARARGS | inspect.CO_VARKEYWORDS)):
            return bound
        local_vars = frame.f_locals
        try:
            bound = _bound_argument(code, local_vars)
            if redactor is not None:
                instance = bound[1]
                if instance is not None and id(instance) not in inspected:
                    inspected.add(id(instance))
                    _attribute_secrets(instance, redactor, secrets)
                _forwarded_secrets(code, local_vars, instance, redactor, secrets)
        finally:
            _release_snapshot(frame, local_vars)
    except Exception:
        pass
    return bound


def _call_entry(
    frame: FrameType,
    line: int | None,
    bound: _Bound,
    options: CaptureOptions,
    secrets: _Secrets,
    seen: dict[int, dict[str, str] | None],
) -> Entry:
    """Second pass: build the `Entry` of a frame, keeping at least its location if anything fails."""
    code = frame.f_code
    module = _clean(_module_of(frame))
    args = attrs = None
    skip, instance, cls = bound
    cls_name = None
    try:
        if cls is not None:
            cls_name = _type_name(cls)
        if options.log_args and (code.co_argcount or code.co_kwonlyargcount or code.co_flags & (inspect.CO_VARARGS | inspect.CO_VARKEYWORDS)):
            local_vars = frame.f_locals
            try:
                args = _arguments(code, local_vars, skip, options, secrets)
            finally:
                _release_snapshot(frame, local_vars)
        if options.log_attrs and instance is not None:
            key = id(instance)
            if key not in seen:
                seen[key] = _attributes(instance, options, secrets)
            attrs = seen[key]
    except Exception:
        pass  # keep the location even when the content cannot be read
    return Entry("call", module, _clean(code.co_name), cls_name, code.co_filename, line, args, attrs)


def _parent_of(obj: object, names: tuple[str, ...]) -> object | None:
    """The first object found under a parent attribute, weak references followed, built-ins ignored."""
    for name in names:
        value: object = _stored_value(obj, name)
        if issubclass(type(value), weakref.ref):
            value = cast("weakref.ref[object]", value)()
        if value is None:
            continue
        cls = type(value)
        # Strings, containers, functions or classes under a parent-like name are not parents.
        if issubclass(cls, type) or cls in weakref.ProxyTypes or _type_module(cls) == "builtins":
            continue
        return value
    return None


def _parents(
    instance: object, boundary: _Boundary, options: CaptureOptions, room: int
) -> list[object]:
    """The parent objects to show, nearest first."""
    shown: list[object] = []
    visited = {id(instance)}
    # Keeps weakly referenced objects alive, so their ids stay unique during the walk.
    alive = [instance]
    try:
        current = instance
        while len(shown) < room and len(visited) <= _MAX_PARENTS:
            current = _parent_of(current, options.parent_attrs)
            if current is None or id(current) in visited:
                break
            visited.add(id(current))
            alive.append(current)
            keep = boundary.keeps_class(type(current))
            if keep is None:
                break
            if keep:
                shown.append(current)
    except Exception:
        pass
    return shown


def _parent_entry(obj: object, options: CaptureOptions, secrets: _Secrets) -> Entry:
    """Build the `Entry` of a parent object."""
    cls = type(obj)
    attrs = _attributes(obj, options, secrets) if options.log_attrs else None
    return Entry("parent", _clean(_type_module(cls)), cls=_type_name(cls), attrs=attrs)


def _depth_limit(options: CaptureOptions) -> int:
    """Translate ``max_depth`` into a number usable in comparisons."""
    depth = options.max_depth
    return sys.maxsize if depth is None or depth < 0 else depth


def capture_frames(frame: FrameType | None, options: CaptureOptions) -> tuple[Entry, ...]:
    """
    The stack leading to ``frame``: parent objects, then calls, outermost first.

    ``max_depth`` keeps the entries nearest to the logging call.

    Args:
        frame: Frame of the logging call, usually from `find_caller`.
        options: What to capture.

    Returns:
        The entries; empty if nothing can be captured.

    Example:
        entries = capture_frames(sys._getframe(), CaptureOptions())
    """
    entries: list[Entry] = []
    shown: list[tuple[FrameType, int, _Bound]] = []
    item: FrameType | None = None
    try:
        while frame is not None and _classify(frame.f_code.co_filename) == _OWN:
            frame = frame.f_back
        if frame is None:
            return ()
        limit = _depth_limit(options)
        boundary = _Boundary(frame, options.boundary)
        redactor = options.redactor
        secrets: dict[int, object] = {}
        inspected: set[int] = set()
        first = walking = True
        # Everything that will be shown is inspected before anything is rendered: an outer
        # wrapper can hold, under another name, what an inner frame calls a secret.
        while frame is not None:
            if walking and len(shown) < limit:
                # The logging frame itself is always kept, whatever it belongs to.
                keep = True if first else boundary.keeps(frame)
                if keep:
                    shown.append((frame, frame.f_lineno, _inspect_frame(frame, redactor, secrets, inspected)))
                walking = keep is not None
                first = False
            elif redactor is None:
                break
            if redactor is not None:
                _local_secrets(frame, redactor, secrets)
            frame = frame.f_back
        parents: list[object] = []
        instance = shown[0][2][1] if shown else None
        if instance is not None:
            parents = _parents(instance, boundary, options, limit - len(shown))
            if redactor is not None:
                for parent in parents:
                    _attribute_secrets(parent, redactor, secrets)
        seen: dict[int, dict[str, str] | None] = {}
        for item, line, bound in shown:
            entries.append(_call_entry(item, line, bound, options, secrets, seen))
        entries.extend(_parent_entry(parent, options, secrets) for parent in parents)
    except Exception:
        pass
    finally:
        shown.clear()
        frame = item = None
    entries.reverse()
    return tuple(entries)


def capture_traceback(tb: TracebackType | None, options: CaptureOptions) -> tuple[Entry, ...]:
    """
    The frames of a traceback, outermost (the one that caught) first.

    The boundary is relative to that outermost frame; ``max_depth`` keeps the frames
    nearest to the raise.

    Args:
        tb: The traceback, or None.
        options: What to capture.

    Returns:
        The entries, with the lines where the exception passed.

    Example:
        try:
            1 / 0
        except ZeroDivisionError as error:
            entries = capture_traceback(error.__traceback__, CaptureOptions())
    """
    entries: list[Entry] = []
    shown: collections.deque[tuple[FrameType, int, _Bound]] = collections.deque()
    frame: FrameType | None = None
    item: FrameType | None = None
    outer: FrameType | None = None
    try:
        limit = _depth_limit(options)
        if limit < sys.maxsize:
            shown = collections.deque(maxlen=limit)
        boundary = None
        redactor = options.redactor
        secrets: dict[int, object] = {}
        inspected: set[int] = set()
        walking = True
        while tb is not None:
            frame = tb.tb_frame
            if walking:
                if boundary is None:
                    if _classify(frame.f_code.co_filename) != _OWN:
                        boundary = _Boundary(frame, options.boundary)
                        keep: bool | None = True
                        if redactor is not None:  # the callers of the frame that caught
                            outer = frame.f_back
                            while outer is not None:
                                _local_secrets(outer, redactor, secrets)
                                outer = outer.f_back
                            outer = None
                    else:
                        keep = False
                else:
                    keep = boundary.keeps(frame)
                if keep:
                    shown.append((frame, tb.tb_lineno, _inspect_frame(frame, redactor, secrets, inspected)))
                walking = keep is not None
            if redactor is not None:
                _local_secrets(frame, redactor, secrets)
            tb = tb.tb_next
        seen: dict[int, dict[str, str] | None] = {}
        for item, line, bound in shown:
            entries.append(_call_entry(item, line, bound, options, secrets, seen))
    except Exception:
        pass
    finally:
        shown.clear()
        tb = frame = item = outer = None
    return tuple(entries)


def find_caller(depth: int = 1) -> FrameType | None:
    """
    The first frame outside this package and outside the stdlib ``logging`` module.

    Args:
        depth: Frames to skip before looking.

    Returns:
        The frame, or None.

    Example:
        frame = find_caller()
    """
    try:
        frame: FrameType | None = sys._getframe(depth)
    except ValueError:
        return None
    while frame is not None and _classify(frame.f_code.co_filename) in (_OWN, _LOGGING):
        frame = frame.f_back
    return frame
