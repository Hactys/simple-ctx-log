# simple_ctx_log

[![PyPI - Version](https://img.shields.io/pypi/v/simple-ctx-log)](https://pypi.org/project/simple-ctx-log)
[![PyPI - Python Version](https://img.shields.io/pypi/pyversions/simple_ctx_log)](https://pypi.org/project/simple_ctx_log)
[![CI](https://img.shields.io/github/actions/workflow/status/Hactys/simple-ctx-log/version.yml?branch=main&label=CI)](https://github.com/Hactys/simple-ctx-log/actions/workflows/version.yml)

A lightweight but **deeply introspective logger** for Python.

`simple_ctx_log` focuses on **context reconstruction**, not just file/line logging.
It is designed to answer the question:

> *“From which object, through which call stack, did this log originate?”*

No dependencies outside the standard library.
No global configuration.
No magic decorators.
Just frames, objects, and clarity.

## What it does

- 🔍 Each entry carries the **call stack** that led to it, across your modules, with arguments and instance attributes
- 🧠 Shows the **parent objects** of the current instance (`parent`, `owner`)
- 🏷️ Adds a **logical context** (`request_id=...`) that follows threads and asyncio tasks
- 🙈 Masks values whose **name** looks secret (`password`, `token`, `api_key`, ...)
- 📐 Readable **tree output**, or one **JSON** object per line
- 🔌 Works on its own or as a handler of the standard `logging` module
- 🗂️ Log files with rotation, and an optional **hash chain** you can verify

It is meant for debugging object-oriented code, understanding “who called what”
in a large application, and keeping an audit trail you can check.

**Cost:** a filtered-out call takes under a microsecond. A written entry captures and
renders the whole stack: 0.1 to 0.2 ms for a shallow one and over 1 ms at 50 frames, several
times a plain `logging` call. Use it where that context is worth it, not in hot loops.
Measure on your machine with `python benchmarks/bench.py` from a source checkout.

[Install](#installation) ·
[Quick start](#quick-start) ·
[Context](#logical-context) ·
[Levels](#levels-and-exceptions) ·
[stdlib logging](#with-the-standard-logging-module) ·
[JSON](#json) ·
[Redaction](#redaction) ·
[Files](#files-and-rotation) ·
[Integrity](#integrity) ·
[Options](#options) ·
[Limitations](#limitations)

## Installation

```console
pip install simple_ctx_log
```

Python 3.10 or newer. Fully typed.

## Quick start

```python
from simple_ctx_log import Logger

logger = Logger()


def greet(name):
    logger.info(f"Hello {name}")


greet("world")
```

## Example output

Three files of a small application:

<!-- file: shop/payment.py -->
```python
# shop/payment.py
from simple_ctx_log import Logger

logger = Logger("shop")


class Payment:
    def __init__(self, order, gateway):
        self.parent = order
        self.gateway = gateway
        self.api_key = "sk_live_123456"

    def charge(self, amount):
        logger.info("charging the card")
```

<!-- file: shop/orders.py -->
```python
# shop/orders.py
from shop.payment import Payment


class Order:
    def __init__(self, order_id, total):
        self.order_id = order_id
        self.total = total

    def checkout(self, password):
        Payment(self, "stripe").charge(self.total)
```

<!-- run: main.py -->
```python
# main.py
from shop.orders import Order


def handle_request(order_id):
    Order(order_id, total=42.5).checkout(password="hunter2")


handle_request("A-1001")
```

`python main.py` prints (real output, with the directory shortened to `/app`):

<!-- output -->
```text
[2026-12-24T10:56:17.984] [INFO] [shop] [thread=MainThread]
│ module: shop.payment
│ location: /app/shop/payment.py:14
│ call stack:
│ ├─ <Order> (parent object)
│ │  attrs:
│ │    order_id = 'A-1001'
│ │    total = 42.5
│ ├─ <module> (/app/main.py:9)
│ ├─ handle_request(order_id='A-1001') (/app/main.py:6)
│ ├─ Order.checkout(password=***) (/app/shop/orders.py:11)
│ │  attrs:
│ │    order_id = 'A-1001'
│ │    total = 42.5
│ └─ Payment.charge(amount=42.5) (/app/shop/payment.py:14)
│    attrs:
│      parent = <Order>
│      gateway = 'stripe'
│      api_key = ***
│
└─ message:
   charging the card
```

The log call is in `shop/payment.py`, yet the entry shows how execution got there
from `main.py` and which objects were involved (parent objects come first), with
neither the password nor the API key.

Frames of the standard library and of installed packages are left out by default;
see `boundary` in [Options](#options).

## Logical context

`context()` attaches values to every entry logged inside the block, however deep.
It works as `with` and as `async with`, blocks nest, and each asyncio task sees
its own values.

```python
import asyncio

from simple_ctx_log import Logger

logger = Logger(log_args=False)


async def handle(request_id):
    async with logger.context(request_id=request_id):
        await asyncio.sleep(0)
        logger.info("handled")


async def main():
    with logger.context(service="api"):
        await asyncio.gather(handle("r-1"), handle("r-2"))


asyncio.run(main())
```

Each entry gets a line such as `│ context: service='api', request_id='r-1'`.
The context is shared by all loggers, including the stdlib integration.
`push_context(dict)`, `pop_context()` and `get_async_context()` are there when a
`with` block does not fit.

## Levels and exceptions

`debug`, `info`, `warning`, `error`, `critical` and `log(message, level)`.
The default level is `DEBUG`; change it with `level=` or `set_level()`.
A filtered call returns before any introspection, and `is_enabled(level)` lets you
skip building an expensive message. `log()` also accepts level names of your own,
which are always written.

`exception()` logs at level `ERROR` and adds the traceback, with the arguments of
each frame and the chain of causes. Every logging method also accepts `exc_info=`.

<!-- run: prices.py -->
```python
from simple_ctx_log import Logger

logger = Logger("shop")


def price_of(prices, sku):
    return prices[sku]


def quote(sku, quantity):
    try:
        return price_of({"A-1": 10}, sku) * quantity
    except KeyError:
        logger.exception("unknown article")


quote("B-2", 3)
```

<!-- output -->
```text
[2026-12-24T10:56:18.444] [ERROR] [shop] [thread=MainThread]
│ module: __main__
│ location: /app/prices.py:14
│ call stack:
│ ├─ <module> (/app/prices.py:17)
│ └─ quote(sku='B-2', quantity=3) (/app/prices.py:14)
│
└─ message:
   unknown article
└─ exception: KeyError
   │ message: 'B-2'
   │ traceback:
   │ ├─ quote(sku='B-2', quantity=3) (/app/prices.py:12)
   │ └─ price_of(prices={'A-1': 10}, sku='B-2') (/app/prices.py:7)
```

## With the standard `logging` module

Keep your `logging` calls and get the same entries. `ContextHandler` writes, rotates
and signs by itself; `ContextFormatter` plugs into any handler you already have.

<!-- run: worker.py -->
```python
import logging

from simple_ctx_log import ContextHandler

log = logging.getLogger("worker")
log.addHandler(ContextHandler())


def process(item):
    log.warning("slow item %s", item, extra={"elapsed_ms": 930})


process("A-1")
```

<!-- output -->
```text
[2026-12-24T10:56:18.634] [WARNING] [worker] [thread=MainThread]
│ module: __main__
│ location: /app/worker.py:10
│ context: elapsed_ms=930
│ call stack:
│ ├─ <module> (/app/worker.py:13)
│ └─ process(item='A-1') (/app/worker.py:10)
│
└─ message:
   slow item A-1
```

Fields given with `extra=` appear in the context line, and levels are filtered by
`logging` as usual. With your own handler:

```python
import logging
import sys

from simple_ctx_log import ContextFormatter

handler = logging.StreamHandler(sys.stdout)
handler.setFormatter(ContextFormatter("json"))
logging.getLogger().addHandler(handler)

logging.getLogger("app").warning("disk almost full")
```

The stack can only be read while the logging call is running. A record formatted
later or elsewhere (`QueueListener`, `MemoryHandler`, a direct `handler.handle(record)`)
shows only its location and its `extra=` fields, without stack or `context()`.

## JSON

`fmt="json"` writes one object per line, with the keys `timestamp`, `level`,
`name`, `message`, `thread`, `module`, `file`, `line`, `function`, `context`,
`stack` and `exception` (plus `hash` when signed). Argument and attribute values
are strings holding their representation.

<!-- run: jobs.py -->
```python
from simple_ctx_log import Logger

logger = Logger("jobs", fmt="json", boundary="module", max_depth=1)


def run(job_id, token):
    logger.info("started")


run(7, token="abc")
```

<!-- output -->
```text
{"timestamp": "2026-12-24T10:56:19.020412", "level": "INFO", "name": "jobs", "message": "started", "thread": "MainThread", "module": "__main__", "file": "/app/jobs.py", "line": 7, "function": "run", "context": [], "stack": [{"kind": "call", "module": "__main__", "function": "run", "class": null, "file": "/app/jobs.py", "line": 7, "args": {"job_id": "7", "token": "***"}, "attrs": null}], "exception": null}
```

## Redaction

A value is replaced by `***` when its **name** matches: argument names, attribute
names, context keys, `extra=` fields and dictionary keys, even nested. Matching
ignores case and works on whole words (`db_password`, `apiKey` and `userTokens`
match; `tokenizer` and `author` do not).

The default names are in `DEFAULT_REDACT`. Extend the set, or pass `redact=None`
to disable masking:

```python
from simple_ctx_log import DEFAULT_REDACT, Logger

logger = Logger(redact=DEFAULT_REDACT | {"iban"})


def pay(iban):
    logger.info("paying")


pay("FR76 0000")
```

Read the [limitations](#limitations): masking does not look inside values.

## Files and rotation

```python
from simple_ctx_log import Logger

with Logger(log_file="app.log", stdout=False, max_bytes=1_000_000, backup_count=3) as logger:
    logger.info("started")
```

`app.log` is rotated to `app.log.1`, `app.log.2`, ... like `RotatingFileHandler`;
`max_bytes` needs a `backup_count` of at least 1. The parent directory must exist.
Write errors never reach your code: they go to `on_error`, or produce a single
warning on stderr. `close()` releases the file, and logging again reopens it.

With rotation or signing, and always on Windows, writers of the same file (threads,
loggers, processes) take turns through a lock on `app.log.lock`, a file that stays next to the log.
Configure all writers of one file alike.

## Integrity

With `signing_key`, each entry is followed by an HMAC-SHA256 that also covers the
previous one, so editing, removing or reordering entries breaks the chain.
`hash_chain=True` without a key uses plain SHA-256. Nothing is signed by default.
The log file and stdout each have their own chain.

```python
from simple_ctx_log import Logger, verify_files

key = b"change-me"  # load it from your secret store

with Logger(
    "audit",
    stdout=False,
    log_file="audit.log",
    signing_key=key,
    checkpoint_file="audit.checkpoint",
) as logger:
    logger.info("user created")
    logger.info("user deleted")

result = verify_files(["audit.log"], key=key, checkpoint="audit.checkpoint")
print(result.ok, result.reason)
```

A writer that restarts continues the chain of the existing file. From the command
line (the key is read from a variable or a file, never given as an argument):

```console
$ export AUDIT_KEY=change-me
$ simple-ctx-log verify audit.log --key-env AUDIT_KEY --checkpoint audit.checkpoint
OK: 2 entries verified
$ sed -i 's/user deleted/user updated/' audit.log
$ simple-ctx-log verify audit.log --key-env AUDIT_KEY --checkpoint audit.checkpoint
BROKEN: hash mismatch at audit.log:10 (entry 2)
```

- `python -m simple_ctx_log verify` is the same command. Exit status: `0` intact,
  `1` broken, `2` usage or I/O error. `--key-file PATH` reads the key from a file.
- Rotated files are given oldest first: `verify app.log.2 app.log.1 app.log`.
  If the oldest ones were deleted, add `--partial`: the first remaining entry is
  trusted and checking starts from it.
- **Checkpoint**: a small file, authenticated when there is a key, recording the
  number of entries and the last hash. It reveals that the last entries were removed.
- If a crash left unsigned text at the end of a file, the next writer keeps it,
  signs it and marks it `[recovered: unsigned text above]`. Verification reports
  such entries as warnings, because someone else may have appended that text.
  `--strict` makes them a failure.
- Turning signing on for an existing unsigned log seals its content the same way, as one
  recovered entry. If that content is not valid UTF-8, the file is renamed to
  `<path>.unsigned`, unchanged, and a new log is started.

`parse_signed_logs()` and `recompute_hash_chain()` are available to check output
you captured yourself.

## Options

The first eight parameters may be positional; the others are keyword-only.
Invalid values raise `ValueError` when the logger is created.

| Option | Default | Meaning |
| --- | --- | --- |
| `name` | `None` | Name in the header (`NamelessLogger` when `None`) |
| `log_args` | `True` | Show function and method arguments |
| `log_attrs` | `True` | Show instance attributes |
| `log_private_attrs` | `False` | Include attributes starting with `_` |
| `max_depth` | `None` | Maximum stack entries, keeping those nearest the log call; `None` or `-1`: no limit |
| `log_file` | `None` | File to append to |
| `stdout` | `True` | Write to `sys.stdout` |
| `signing_key` | `None` | Sign entries with HMAC-SHA256; must not be empty |
| `level` | `"DEBUG"` | Lowest level written |
| `fmt` | `"text"` | `"text"` or `"json"` |
| `color` | `False` | Color by level on unsigned text stdout; `None`: only on a terminal without `NO_COLOR` |
| `boundary` | `"app"` | Which frames are shown, see below |
| `parent_attrs` | `("parent", "_parent", "owner", "_owner")` | Attributes followed to find parent objects |
| `max_value_length` | `200` | Maximum length of one rendered value |
| `max_items` | `20` | Maximum items shown for a container, and attributes for an object |
| `redact` | `DEFAULT_REDACT` | Names whose values are masked; `None` disables masking |
| `hash_chain` | `False` | Chain entries with SHA-256 without a key |
| `max_bytes` | `0` | Rotate the file at this size; `0`: never |
| `backup_count` | `0` | Rotated files kept |
| `checkpoint_file` | `None` | Checkpoint of the signed log file |
| `on_error` | `None` | Called with write errors |

`boundary` values:

| Value | Frames shown |
| --- | --- |
| `"app"` | Your code: skips the standard library and installed packages, but always keeps the caller's own package |
| `"package"` | Only the caller's top-level package |
| `"module"` | The caller's module, stopping at the first other one |
| `None` | Everything except `simple_ctx_log` itself |

`ContextFormatter` and `ContextHandler` take the same capture options
(`log_args` to `redact`).

## Design philosophy

`simple_ctx_log` intentionally does **not**:

* replace `logging` (it works beside it, or plugs into it)
* rely on decorators
* inject global hooks
* inspect the heap (`gc`)
* traverse object graphs downward to guess who owns whom

Instead, it:

* walks **upward** through frames
* follows only the ownership you declare (`parent`, `owner`)
* bounds what it captures and never raises from a logging call

The goal is **understanding**, not verbosity.

## Limitations

**Secrets**

- Redaction is **by name only**. A secret inside a string, a log message, an
  exception message or a value with an innocent name is written as it is. A dict or
  dataclass given as the message itself has its sensitive fields masked, but not one
  formatted into a string.
- A class with its own `__repr__` is shown through it, so whatever that method
  prints is logged. Arguments and attributes are logged by default: review what
  your entries contain, or turn off `log_args` and `log_attrs`.

**Capture**

- A custom `__repr__` also runs **in full** before its result is cut to
  `max_value_length`: a slow one makes logging slow.
- Frames are read with `sys._getframe`, which CPython and PyPy provide. PyPy is
  part of the CI matrix, which is not a proof that everything behaves there.
- Arguments show their value at the time of the log call, not at the time of the
  function call. Local variables are not shown.
- The stack is the one of the current thread or coroutine chain: it does not show
  who started a thread or created a task. A new thread does not inherit
  `context()` by default.
- Logging is synchronous, in the calling thread.

**Integrity**

- Without a key, the hash chain detects accidents, **not a deliberate rewrite**:
  anyone can recompute it. Keep the key away from whoever can edit the log.
- Removing the last entries is only detected with a checkpoint. Rolling back the
  log **and** the checkpoint together is not detected: copy checkpoints elsewhere
  if that matters.
- Each checkpoint update calls `fsync`, which can cost milliseconds per entry.
  The log itself is not synced, so after a power failure the checkpoint may be
  ahead of the log, and verification then fails.
- A signed stdout stream is only verifiable if nothing else writes into it, and
  each run starts a new chain.

**Files and terminals**

- Signing or rotation leaves a `<path>.lock` file next to the log; on Windows, any log
  file does.
- On a console that cannot encode a character, it is written as an escape.

## Documentation

The [code documentation](https://github.com/Hactys/simple-ctx-log/tree/main/docs) covers every
class, function and method, with cross-links and search. From a source checkout, open
`docs/index.html` in a browser; rebuild it with `python tools/build_docs.py`.

## Changelog and license

See the [changelog](https://github.com/Hactys/simple-ctx-log/blob/main/CHANGELOG.md).
`simple_ctx_log` is distributed under the terms of the
[MIT](https://spdx.org/licenses/MIT.html) license.
