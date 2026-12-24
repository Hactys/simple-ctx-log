"""
Decide, from its name alone, whether a value is a secret.

Attributes:
    DEFAULT_REDACT: Names masked unless ``redact=`` says otherwise. Plurals match too.
    _WORD: Splits a name into words: acronyms, capitalised or lower-case words, digits.
    _MAX_NAME: Only this many characters of a name are examined, so a huge key costs little.
    _MAX_CACHED: Bound on the decisions remembered by one `Redactor`.
"""

from __future__ import annotations

import re
from collections.abc import Iterable

DEFAULT_REDACT: frozenset[str] = frozenset(
    {
        "password",
        "passwd",
        "pwd",
        "passphrase",
        "secret",
        "token",
        "api_key",
        "apikey",
        "access_key",
        "authorization",
        "cookie",
        "private_key",
        "credential",
        "signing_key",
    }
)

# Acronym followed by a word ("APIKey"), capitalised or lower word, acronym, digits.
_WORD = re.compile(r"[A-Z]+(?=[A-Z][a-z])|[A-Z]?[a-z]+|[A-Z]+|[0-9]+")
_MAX_NAME = 256
_MAX_CACHED = 4096


def _words(name: str) -> tuple[str, ...]:
    """The lower-cased words of a name, so that matching ignores case and naming style."""
    return tuple(word.lower() for word in _WORD.findall(name[:_MAX_NAME]))


def _same(word: str, target: str) -> bool:
    """Whether a word is the target or its plural."""
    return word == target or word == target + "s" or word == target + "es"


class Redactor:
    """
    Case-insensitive match of whole words, split on ``_``, ``-`` and camelCase.

    ``db_password``, ``apiKey`` and ``userTokens`` are sensitive; ``tokenizer`` and ``author`` are not.

    Attributes:
        MASK: What replaces a masked value.
        _patterns: The configured names as word sequences, plus their joined forms.
        _cache: Decisions already taken, by name.

    Example:
        redactor = Redactor(["iban"])
        assert redactor.is_sensitive("customerIban")
    """

    __slots__ = ("_patterns", "_cache")

    MASK = "***"

    def __init__(self, names: Iterable[str] = DEFAULT_REDACT) -> None:
        """
        Prepare the names to mask.

        Args:
            names: Sensitive names; a single string is taken as one name. ``private_key`` also catches ``privatekey``.

        Example:
            redactor = Redactor(DEFAULT_REDACT | {"iban"})
        """
        if isinstance(names, str):
            names = (names,)
        patterns: set[tuple[str, ...]] = set()
        for name in names:
            words = _words(name)
            if words:
                patterns.add(words)
                # "private_key" must also catch "privatekey".
                patterns.add(("".join(words),))
        self._patterns = tuple(patterns)
        self._cache: dict[str, bool] = {}

    def is_sensitive(self, name: str) -> bool:
        """
        Whether the value stored under ``name`` must be masked.

        Args:
            name: An argument, attribute or key name.

        Returns:
            True if one of the sensitive names appears in it as whole words.

        Example:
            assert Redactor().is_sensitive("db_password")
            assert not Redactor().is_sensitive("tokenizer")
        """
        cached = self._cache.get(name)
        if cached is None:
            cached = self._match(_words(name))
            if len(name) <= _MAX_NAME and len(self._cache) < _MAX_CACHED:
                self._cache[name] = cached
        return cached

    def _match(self, words: tuple[str, ...]) -> bool:
        """Look for each pattern as consecutive words, the last one possibly plural."""
        for pattern in self._patterns:
            size = len(pattern)
            for start in range(len(words) - size + 1):
                end = start + size - 1
                if words[start:end] == pattern[:-1] and _same(words[end], pattern[-1]):
                    return True
        return False
