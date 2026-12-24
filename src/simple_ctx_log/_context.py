"""
The logical context set by `context`, shared by `Logger` and the stdlib integration.

Attributes:
    context_var: Stack of the active context mappings, outermost first. Being a `ContextVar`,
        it is separate for each thread and asyncio task. Its entries are never mutated in place.
"""

from __future__ import annotations

from collections.abc import Mapping
from contextvars import ContextVar
from typing import Any

from ._introspect import CaptureOptions, safe_repr

# Outermost first. Never mutate an entry in place: tasks and threads share them.
context_var: ContextVar[tuple[Mapping[str, Any], ...]] = ContextVar(
    "simple_ctx_log_context", default=()
)


def _render_key(key: object) -> str:
    """Turn a context key into a string without trusting it, since keys of pushed mappings may be anything."""
    # type() rather than isinstance(): __class__ can be a raising property.
    if issubclass(type(key), str):
        return str.__str__(key)
    return safe_repr(key, CaptureOptions())


def rendered_context(options: CaptureOptions) -> tuple[Mapping[str, str], ...]:
    """
    Return the current context with values rendered and redacted, outermost first.

    A mapping that cannot be read is left out rather than raising.

    Args:
        options: Bounds and redaction rules applied to each value.

    Returns:
        One mapping of name to rendered value per active context block.
    """
    result: list[Mapping[str, str]] = []
    for data in context_var.get():
        try:
            rendered: dict[str, str] = {}
            for key, value in list(data.items()):
                name = _render_key(key)
                redactor = options.redactor
                if redactor is not None and redactor.is_sensitive(name):
                    rendered[name] = redactor.MASK
                else:
                    rendered[name] = safe_repr(value, options)
        except Exception:
            continue
        result.append(rendered)
    return tuple(result)
