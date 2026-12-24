"""
Contextual logging with call-stack capture and tamper-evident logs.

This is the public API: `Logger`, the stdlib integration (`ContextHandler`,
`ContextFormatter`), redaction (`Redactor`, `DEFAULT_REDACT`) and the verification of
signed logs (`verify_files`, `parse_signed_logs`, `recompute_hash_chain`).
Modules whose name starts with an underscore are implementation details.

Attributes:
    __version__: Version of the installed distribution, "0.0.0+unknown" when it is not installed.
        Looked up on first access by `__getattr__`.

Example:
    from simple_ctx_log import Logger

    logger = Logger()
    logger.info("ready")
"""

from ._redact import DEFAULT_REDACT, Redactor
from .handler import ContextFormatter, ContextHandler
from .logger import Logger
from .signer import parse_signed_logs, recompute_hash_chain
from .verify import VerifyResult, verify_files

__all__ = [
    "DEFAULT_REDACT",
    "ContextFormatter",
    "ContextHandler",
    "Logger",
    "Redactor",
    "VerifyResult",
    "__version__",
    "parse_signed_logs",
    "recompute_hash_chain",
    "verify_files",
]


def __getattr__(name: str) -> str:
    """
    Provide `__version__` on demand, so that importing the package stays fast.

    Args:
        name: The attribute that the module does not define.

    Returns:
        The version string, cached in the module for the next access.

    Raises:
        AttributeError: For any name other than `__version__`.

    Example:
        import simple_ctx_log

        print(simple_ctx_log.__version__)
    """
    # importlib.metadata is slow to import and the version is rarely asked for.
    if name != "__version__":
        raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
    from importlib.metadata import PackageNotFoundError, version

    try:
        value = version("simple_ctx_log")
    except PackageNotFoundError:
        value = "0.0.0+unknown"
    globals()[name] = value
    return value
