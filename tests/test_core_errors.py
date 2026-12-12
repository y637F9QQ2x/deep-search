"""The exceptions of the core package."""

from __future__ import annotations

import pytest

from deep_search.core.errors import DeepSearchError, NewerFormatError, ParseError


def test_parse_error_keeps_its_message_and_position():
    plain = ParseError("bad pattern")
    assert str(plain) == "bad pattern" and plain.message == "bad pattern" and plain.position is None
    placed = ParseError("invalid character", 7)
    assert str(placed) == "invalid character (at offset 7)"
    assert placed.message == "invalid character" and placed.position == 7


def test_hierarchy():
    assert issubclass(ParseError, DeepSearchError) and issubclass(ParseError, ValueError)
    assert issubclass(NewerFormatError, ParseError)
    with pytest.raises(ParseError):
        raise NewerFormatError("written by a newer version")
    with pytest.raises(ValueError):
        raise ParseError("callers that expect ValueError still catch it")
