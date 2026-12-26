"""The phase registry. A new tool is one class plus one entry here, or an entry in the user's settings."""

from __future__ import annotations

from .base import Tool


def registry(extra: list[dict] | None = None) -> list[Tool]:
    """Every phase, in the order it runs."""
    from ..checks import BUILTIN, LATE
    from .advanced import ADVANCED, ExternalTool
    from .dynamic import DYNAMIC
    from .ios import IOS_DYNAMIC, IOS_STATIC
    from .mobsf import Mobsf
    from .network import NETWORK
    from .static import STATIC

    tools = [cls() for cls in (*BUILTIN, *STATIC, *IOS_STATIC, *LATE, Mobsf, *NETWORK, *DYNAMIC, *IOS_DYNAMIC, *ADVANCED)]
    for spec in extra or []:
        tools.append(ExternalTool(spec, {t.id for t in tools}))
    return tools
