"""Small text helpers shared by the labels and reports."""

from __future__ import annotations


def printable(text: str) -> str:
    """``text`` with every non-printable character written as a Python escape."""
    return "".join(char if char.isprintable() else char.encode("unicode_escape").decode("ascii") for char in text)


def latin1_label(text: str) -> str:
    """``text`` with every character above U+00FF written as a Python escape (``\\u30d1``).

    Binary Ninja encodes the labels of a choice list with the ``charmap``
    (Latin-1) codec, which fails on any other character, so a label built
    from stored or binary-derived text (a remembered Japanese text search, a
    function name) must not carry one.
    """
    return "".join(char if ord(char) <= 0xFF else char.encode("unicode_escape").decode("ascii") for char in text)


def has_lone_surrogate(text: str) -> bool:
    """True when ``text`` holds a surrogate code point, which no UTF-8 text can carry."""
    return any(0xD800 <= ord(char) < 0xE000 for char in text)


def utf8_safe(text: str) -> str:
    """``text`` with every lone surrogate written as a ``\\udXXX`` escape, so it can be encoded as UTF-8."""
    if not has_lone_surrogate(text):
        return text
    return "".join(char.encode("unicode_escape").decode("ascii") if 0xD800 <= ord(char) < 0xE000 else char
                   for char in text)


def truncate(text: str, limit: int) -> str:
    """``text`` cut to at most ``limit`` characters, ending in ``...`` when cut."""
    if limit < 4 or len(text) <= limit:
        return text if len(text) <= max(limit, 0) else text[: max(limit, 0)]
    return text[: limit - 3] + "..."


def format_size(count: int) -> str:
    """``512 bytes``, ``1 byte`` or ``46.0 MiB (48234496 bytes)``."""
    if count < 1024:
        return "%d byte%s" % (count, "" if count == 1 else "s")
    value = float(count)
    for unit in ("KiB", "MiB", "GiB", "TiB"):
        value /= 1024.0
        if value < 1024.0 or unit == "TiB":
            break
    return "%.1f %s (%d bytes)" % (value, unit, count)


def short_size(count: int) -> str:
    """``64 KiB``, ``1 MiB`` or ``100 bytes`` (exact multiples only use the larger unit)."""
    for shift, unit in ((30, "GiB"), (20, "MiB"), (10, "KiB")):
        if count >= 1 << shift and count % (1 << shift) == 0:
            return "%d %s" % (count >> shift, unit)
    return "%d byte%s" % (count, "" if count == 1 else "s")


def mark_position(text: str, position: int, width: int = 24) -> str:
    """``text`` around ``position`` with ``>>`` before the character there (for error messages)."""
    position = max(0, min(position, len(text)))
    start = max(0, position - width)
    end = min(len(text), position + width)
    before = ("..." if start else "") + text[start:position]
    after = text[position:end] + ("..." if end < len(text) else "")
    return printable(before) + ">>" + printable(after)
