"""Exceptions raised by the core package."""

from __future__ import annotations

from typing import Optional


class DeepSearchError(Exception):
    """Base class of every exception raised on purpose by :mod:`deep_search.core`."""


class ParseError(DeepSearchError, ValueError):
    """Malformed input: a search pattern, a query or stored state.

    ``position`` is the character offset of the problem inside the parsed
    text when it is known, otherwise ``None``.
    """

    def __init__(self, message: str, position: Optional[int] = None) -> None:
        self.message = message
        self.position = position
        if position is None:
            text = message
        else:
            text = "%s (at offset %d)" % (message, position)
        super().__init__(text)


class NewerFormatError(ParseError):
    """A stored document was written by a newer version of Deep Search (it must be kept, not overwritten)."""


class CompileCancelled(DeepSearchError):
    """Compiling a pattern stopped early because its cancel callback asked to stop (or failed)."""
