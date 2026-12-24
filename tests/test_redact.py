from __future__ import annotations

import pytest

from simple_ctx_log._redact import DEFAULT_REDACT, Redactor


@pytest.mark.parametrize(
    "name",
    [
        "password", "PASSWORD", "db_password", "dbPassword", "DBPassword", "password2", "passwords",
        "passwd", "pwd", "secret", "client_secret", "token", "userToken", "user-token", "tokens",
        "api_key", "apiKey", "APIKey", "apikey", "X-Api-Key", "Authorization", "Set-Cookie", "cookies",
        "private_key", "privateKey", "privatekey", "credentials", "aws_credential", "signing_key",
        "_password", "__token", "_Account__secret",
    ],
)
def test_sensitive_names(name: str) -> None:
    assert Redactor().is_sensitive(name)


@pytest.mark.parametrize(
    "name",
    ["tokenizer", "author", "secretary", "key", "api", "monkey", "keyboard", "private", "passport", "", "user"],
)
def test_ordinary_names(name: str) -> None:
    assert not Redactor().is_sensitive(name)


def test_custom_names_replace_the_defaults() -> None:
    redactor = Redactor(["ssn", "creditCard"])
    assert redactor.is_sensitive("user_ssn")
    assert redactor.is_sensitive("credit_card")
    assert not redactor.is_sensitive("password")


def test_single_string_is_one_name() -> None:
    redactor = Redactor("pin")
    assert redactor.is_sensitive("pin")
    assert not redactor.is_sensitive("p")


def test_no_names_masks_nothing() -> None:
    assert not Redactor([]).is_sensitive("password")


def test_constants_and_repeated_lookup() -> None:
    redactor = Redactor()
    assert redactor.MASK == "***"
    assert isinstance(DEFAULT_REDACT, frozenset)
    assert redactor.is_sensitive("token") and redactor.is_sensitive("token")


def test_huge_name() -> None:
    assert not Redactor().is_sensitive("a" * 1_000_000)
