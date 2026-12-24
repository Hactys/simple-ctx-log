"""Logger, ContextHandler and ContextFormatter reject the same invalid options."""

import pytest

from simple_ctx_log import ContextFormatter, ContextHandler, Logger

CAPTURE = [
    {"fmt": "xml"},
    {"color": "yes"},
    {"boundary": "modul"},
    {"max_depth": "3"},
    {"max_depth": -2},
    {"max_value_length": -1},
    {"max_items": None},
    {"parent_attrs": "owner"},
    {"parent_attrs": [1]},
    {"redact": 3},
]

OUTPUT = [
    {"log_file": 3},
    {"checkpoint_file": 3, "log_file": "unused.log", "hash_chain": True},
    {"signing_key": "text"},
    {"signing_key": b""},
    {"on_error": 3},
    {"max_bytes": -1, "log_file": "unused.log"},
    {"max_bytes": 10},
    {"backup_count": 1},
    {"checkpoint_file": "c.json", "hash_chain": True},
    {"max_bytes": 10, "log_file": "unused.log"},
    {"checkpoint_file": "c.json", "log_file": "unused.log"},
]


def error_of(factory, options):
    with pytest.raises(ValueError) as error:
        factory(**options)
    return str(error.value)


@pytest.mark.parametrize("options", CAPTURE)
def test_capture_options(options):
    expected = error_of(Logger, options)

    assert error_of(ContextFormatter, options) == expected
    assert error_of(ContextHandler, options) == expected


@pytest.mark.parametrize("options", OUTPUT)
def test_output_options(options):
    assert error_of(ContextHandler, options) == error_of(Logger, options)
