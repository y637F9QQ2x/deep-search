"""Text helpers shared by labels, reports and error messages."""

from __future__ import annotations

import pytest

from deep_search.core.textutil import format_size, mark_position, printable, short_size, truncate


def test_printable_escapes_what_cannot_be_shown():
    assert printable("abc") == "abc"
    assert printable("a\nb\tc\x00") == "a\\nb\\tc\\x00"
    assert printable("caf\u00e9") == "caf\u00e9"
    assert printable("\u200b") == "\\u200b"  # a zero-width space is not printable


@pytest.mark.parametrize("text, limit, expected", [
    ("abcdef", 10, "abcdef"),
    ("abcdef", 6, "abcdef"),
    ("abcdefgh", 6, "abc..."),
    ("abcdef", 3, "abc"),
    ("abcdef", 0, ""),
    ("abcdef", -1, ""),
])
def test_truncate(text, limit, expected):
    assert truncate(text, limit) == expected


def test_sizes():
    assert format_size(1) == "1 byte" and format_size(512) == "512 bytes"
    assert format_size(48234496) == "46.0 MiB (48234496 bytes)"
    assert format_size(1 << 50).startswith("1024.0 TiB")
    assert short_size(100) == "100 bytes" and short_size(1) == "1 byte"
    assert short_size(1 << 16) == "64 KiB" and short_size(1 << 28) == "256 MiB" and short_size(3 << 30) == "3 GiB"
    assert short_size(1500) == "1500 bytes"  # not an exact multiple of a unit


def test_mark_position():
    assert mark_position("4D 5A G0 00", 6) == "4D 5A >>G0 00"
    assert mark_position("abc", 99) == "abc>>"
    assert mark_position("abc", -5) == ">>abc"
    long = "x" * 100
    marked = mark_position(long, 50, width=10)
    assert marked == "..." + "x" * 10 + ">>" + "x" * 10 + "..."
    assert mark_position("a\nb", 2) == "a\\n>>b"
