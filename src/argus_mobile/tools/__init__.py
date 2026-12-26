"""The phase registry. A new tool is one class plus one entry here."""

from __future__ import annotations

from .base import Tool


def registry(extra: list[dict] | None = None) -> list[Tool]:
    """Every phase, in the order it runs."""
    from ..checks import BUILTIN
    from .mobsf import Mobsf
    from .network import NETWORK
    from .static import STATIC

    return [cls() for cls in (*BUILTIN, *STATIC, Mobsf, *NETWORK)]
