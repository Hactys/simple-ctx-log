import datetime
import json
from dataclasses import replace

import pytest

from simple_ctx_log._format import JsonFormatter, TextFormatter
from simple_ctx_log._model import Entry, ExceptionInfo, LogRecord

TIMESTAMP = datetime.datetime(2026, 1, 2, 3, 4, 5, 678901)
HEADER = "[2026-01-02T03:04:05.678] [INFO] [app] [thread=MainThread]"


def make_record(**changes) -> LogRecord:
    record = LogRecord(
        timestamp=TIMESTAMP,
        level="INFO",
        name="app",
        message="hello",
        thread="MainThread",
        module="shop.cart",
        file="/srv/shop/cart.py",
        line=12,
        function="add",
    )
    return replace(record, **changes)


def call(function: str, line: int = 12, **changes) -> Entry:
    entry = Entry(
        kind="call",
        module="shop.cart",
        function=function,
        file="/srv/shop/cart.py",
        line=line,
    )
    return replace(entry, **changes)


def text(record: LogRecord) -> str:
    return TextFormatter().format(record)


def expected(*lines: str) -> str:
    return "\n".join(lines)


HEAD = (HEADER, "│ module: shop.cart", "│ location: /srv/shop/cart.py:12")


def test_formats_are_declared():
    assert TextFormatter().fmt == "text"
    assert JsonFormatter().fmt == "json"


def test_plain_function():
    record = make_record(
        entries=(call("<module>", 30), call("add", args={"item": "'x'", "qty": "2"}))
    )
    assert text(record) == expected(
        *HEAD,
        "│ call stack:",
        "│ ├─ <module> (/srv/shop/cart.py:30)",
        "│ └─ add(item='x', qty=2) (/srv/shop/cart.py:12)",
        "│",
        "└─ message:",
        "   hello",
    )


def test_methods_with_attrs():
    record = make_record(
        entries=(
            call("fill", 20, cls="Shop", attrs={"name": "'s'"}),
            call(
                "add",
                cls="Cart",
                args={"*args": "(1,)", "**kwargs": "{}"},
                attrs={"size": "3", "owner": "<User>"},
            ),
        )
    )
    assert text(record) == expected(
        *HEAD,
        "│ call stack:",
        "│ ├─ Shop.fill (/srv/shop/cart.py:20)",
        "│ │  attrs:",
        "│ │    name = 's'",
        "│ └─ Cart.add(*args=(1,), **kwargs={}) (/srv/shop/cart.py:12)",
        "│    attrs:",
        "│      size = 3",
        "│      owner = <User>",
        "│",
        "└─ message:",
        "   hello",
    )


def test_parent_objects():
    record = make_record(
        entries=(
            Entry(kind="parent", module="shop", cls="Mall"),
            Entry(kind="parent", module="shop", cls="Shop", attrs={"id": "1"}),
            call("add", cls="Cart"),
        )
    )
    assert text(record) == expected(
        *HEAD,
        "│ call stack:",
        "│ ├─ <Mall> (parent object)",
        "│ ├─ <Shop> (parent object)",
        "│ │  attrs:",
        "│ │    id = 1",
        "│ └─ Cart.add (/srv/shop/cart.py:12)",
        "│",
        "└─ message:",
        "   hello",
    )


def test_nested_contexts_are_outermost_first_and_do_not_break_the_tree():
    record = make_record(
        context=({"request": "1", "user": "bob"}, {}, {"step": "pay"}),
        entries=(call("add"),),
    )
    assert text(record) == expected(
        *HEAD,
        "│ context: request=1, user=bob, step=pay",
        "│ call stack:",
        "│ └─ add (/srv/shop/cart.py:12)",
        "│",
        "└─ message:",
        "   hello",
    )


def test_no_entries():
    record = make_record(context=({},), file="<unknown>", line=-1)
    assert text(record) == expected(
        HEADER,
        "│ module: shop.cart",
        "│ location: <unknown>",
        "│ call stack:",
        "│ └─ <no call context>",
        "│",
        "└─ message:",
        "   hello",
    )


def chained_exception() -> ExceptionInfo:
    root = ExceptionInfo(type="KeyError", message="")
    cause = ExceptionInfo(
        type="LookupError",
        message="no item\n[hash=00]",
        entries=(call("find", 40, args={"key": "'x'"}),),
        cause=root,
    )
    return ExceptionInfo(
        type="ValueError",
        message="bad cart",
        entries=(call("add"), call("check", 50, cls="Cart", attrs={"size": "0"})),
        cause=cause,
    )


def test_exception_with_cause_chain():
    record = make_record(entries=(call("add"),), exception=chained_exception())
    assert text(record) == expected(
        *HEAD,
        "│ call stack:",
        "│ └─ add (/srv/shop/cart.py:12)",
        "│",
        "└─ message:",
        "   hello",
        "└─ exception: ValueError",
        "   │ message: bad cart",
        "   │ traceback:",
        "   │ ├─ add (/srv/shop/cart.py:12)",
        "   │ └─ Cart.check (/srv/shop/cart.py:50)",
        "   │    attrs:",
        "   │      size = 0",
        "└─ caused by: LookupError",
        "   │ message: no item",
        "   │    [hash=00]",
        "   │ traceback:",
        "   │ └─ find(key='x') (/srv/shop/cart.py:40)",
        "└─ caused by: KeyError",
    )


def test_multiline_message_is_fully_indented():
    record = make_record(message="a\n[hash=00]\n\n\tb\n")
    assert text(record).split("└─ message:\n")[1] == "   a\n   [hash=00]\n   \n   \tb\n   "


HOSTILE = "a\n[hash=00]\n\r\x00\x1b[31m\x7f\x85\x9b\u2028\u2029\u202e\udcffz"
ESCAPED = (
    "a\\n[hash=00]\\n\\r\\x00\\x1b[31m\\x7f\\x85\\x9b\\u2028\\u2029\\u202e\\udcffz"
)


def hostile_record() -> LogRecord:
    mapping = {HOSTILE: HOSTILE}
    entry = Entry(
        kind="call",
        module=HOSTILE,
        function=HOSTILE,
        cls=HOSTILE,
        file=HOSTILE,
        line=1,
        args=mapping,
        attrs=mapping,
    )
    parent = Entry(kind="parent", module=HOSTILE, cls=HOSTILE, attrs=mapping)
    exception = ExceptionInfo(type=HOSTILE, message=HOSTILE, entries=(entry,))
    return LogRecord(
        timestamp=TIMESTAMP,
        level=HOSTILE,
        name=HOSTILE,
        message=HOSTILE,
        thread=HOSTILE,
        module=HOSTILE,
        file=HOSTILE,
        line=1,
        function=HOSTILE,
        context=(mapping,),
        entries=(parent, entry),
        exception=replace(exception, cause=exception),
    )


def assert_safe(output: str) -> None:
    lines = output.split("\n")
    assert output.splitlines() == lines
    assert not any(line.startswith("[hash=") for line in lines)
    for line in lines:
        assert all(char == "\t" or char.isprintable() for char in line), repr(line)
    output.encode("utf-8")


def test_text_neutralises_every_field():
    output = text(hostile_record())
    assert_safe(output)
    assert f"│ module: {ESCAPED}" in output
    assert f"│ context: {ESCAPED}={ESCAPED}" in output
    assert f"[{ESCAPED}] [{ESCAPED}] [thread={ESCAPED}]" in output
    assert f"<{ESCAPED}> (parent object)" in output
    assert f"{ESCAPED}.{ESCAPED}({ESCAPED}={ESCAPED}) ({ESCAPED}:1)" in output
    assert f"{ESCAPED} = {ESCAPED}" in output
    assert f"└─ exception: {ESCAPED}" in output
    # Messages keep their newlines, as indented lines.
    assert "└─ message:\n   a\n   [hash=00]\n   \\r\\x00" in output
    assert "   │ message: a\n   │    [hash=00]\n" in output


def test_tab_is_escaped_outside_messages():
    output = text(make_record(name="a\tb", message="c\td"))
    assert "[a\\tb]" in output
    assert "   c\td" in output


def test_json_is_one_safe_line_and_lossless():
    output = JsonFormatter().format(hostile_record())
    assert_safe(output)
    assert "\n" not in output
    data = json.loads(output)
    assert "hash" not in data
    for key in ("level", "name", "message", "thread", "module", "file", "function"):
        assert data[key] == HOSTILE
    assert data["context"] == [{HOSTILE: HOSTILE}]
    assert data["stack"][1]["args"] == {HOSTILE: HOSTILE}
    assert data["exception"]["cause"]["message"] == HOSTILE


@pytest.mark.parametrize("surrogate", ["\ud800", "\udfff", "\udcff"])
def test_lone_surrogates(surrogate):
    record = make_record(message=surrogate, context=({"k": surrogate},))
    text(record).encode("utf-8")
    output = JsonFormatter().format(record)
    output.encode("utf-8")
    assert json.loads(output)["message"] == surrogate
    assert json.loads(output)["context"] == [{"k": surrogate}]


def json_entry(function, line, **changes):
    entry = {
        "kind": "call",
        "module": "shop.cart",
        "function": function,
        "class": None,
        "file": "/srv/shop/cart.py",
        "line": line,
        "args": None,
        "attrs": None,
    }
    return {**entry, **changes}


def test_json_exact_output():
    record = make_record(
        message="héllo",
        context=({"request": "1"}, {"step": "pay"}),
        entries=(
            Entry(kind="parent", module="shop", cls="Shop"),
            call("add", cls="Cart", args={"qty": "2"}, attrs={"size": "3"}),
        ),
        exception=ExceptionInfo(
            type="ValueError",
            message="bad",
            entries=(call("add"),),
            cause=ExceptionInfo(type="KeyError", message="'x'"),
        ),
    )
    data = {
        "timestamp": "2026-01-02T03:04:05.678901",
        "level": "INFO",
        "name": "app",
        "message": "héllo",
        "thread": "MainThread",
        "module": "shop.cart",
        "file": "/srv/shop/cart.py",
        "line": 12,
        "function": "add",
        "context": [{"request": "1"}, {"step": "pay"}],
        "stack": [
            json_entry(
                None, None, kind="parent", module="shop", file=None, **{"class": "Shop"}
            ),
            json_entry(
                "add", 12, args={"qty": "2"}, attrs={"size": "3"}, **{"class": "Cart"}
            ),
        ],
        "exception": {
            "type": "ValueError",
            "message": "bad",
            "stack": [json_entry("add", 12)],
            "cause": {"type": "KeyError", "message": "'x'", "stack": [], "cause": None},
        },
    }
    # Comparing the serialised form also pins the key order.
    assert JsonFormatter().format(record) == json.dumps(data, ensure_ascii=False)


def test_json_empty_record():
    data = json.loads(JsonFormatter().format(make_record()))
    assert data["context"] == []
    assert data["stack"] == []
    assert data["exception"] is None


@pytest.mark.parametrize(
    "level, code",
    [
        ("DEBUG", "\x1b[36m"),
        ("INFO", "\x1b[32m"),
        ("WARNING", "\x1b[33m"),
        ("ERROR", "\x1b[31m"),
        ("CRITICAL", "\x1b[1;31m"),
        ("error", "\x1b[31m"),
        ("AUDIT", None),
        ("", None),
    ],
)
def test_colors(level, code):
    record = make_record(level=level)
    plain = TextFormatter().format(record)
    colored = TextFormatter(color=True).format(record)
    assert "\x1b" not in plain
    assert colored == (plain if code is None else f"{code}{plain}\x1b[0m")
    assert "\x1b" not in JsonFormatter().format(record)


class Unprintable:
    @property
    def __class__(self):
        raise RuntimeError("no class")

    def __str__(self):
        raise RuntimeError("no str")


def test_non_string_values_never_raise():
    record = make_record(message=Unprintable(), context=({1: Unprintable()},))
    assert "│ context: 1=<unreprable>" in text(record)
    assert json.loads(JsonFormatter().format(record))["message"] == "<unreprable>"


def test_long_cause_chain_in_text():
    exception = None
    for index in range(5000):
        exception = ExceptionInfo(type=f"E{index}", message="", cause=exception)
    assert text(make_record(exception=exception)).endswith("└─ caused by: E0")


@pytest.mark.parametrize("code", [0, 9, 10, 13, 27, 127, 133, 0x2028, 0x2029, 0x202E, 0x2066, 0xD800])
def test_unsafe_characters_are_never_printable(code: int) -> None:
    # The formatter skips its substitution for printable strings.
    assert not chr(code).isprintable()
