"""scrub — AI-ready reversible secret & PII sanitizer with built-in MCP server."""

from .engine import ScrubConfig, ScrubFinding, ScrubResult, restore_text, scrub_text

__version__ = "1.2.0"

__all__ = [
    "__version__",
    "ScrubConfig",
    "ScrubFinding",
    "ScrubResult",
    "scrub_text",
    "restore_text",
]
