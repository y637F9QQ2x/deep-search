"""Bounds-checked byte cursor used by the pattern parsers.

Every out-of-range access raises :class:`~.errors.ParseError` (with the
offending offset) instead of ``IndexError``, so parser code never has to
index raw buffers directly.
"""

from __future__ import annotations

from typing import Callable, Optional, Union

from .errors import ParseError

BytesLike = Union[bytes, bytearray, memoryview]


def _is_index(value: object) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


class ByteReader:
    """Forward cursor over an immutable copy of ``data``."""

    __slots__ = ("_data", "_pos")

    def __init__(self, data: BytesLike, position: int = 0) -> None:
        if isinstance(data, (bytearray, memoryview)):
            data = bytes(data)
        if not isinstance(data, bytes):
            raise ParseError("ByteReader expects bytes, not %s" % type(data).__name__)
        if not _is_index(position) or not 0 <= position <= len(data):
            raise ParseError("reader position out of range", position if _is_index(position) else None)
        self._data = data
        self._pos = position

    # -- state ---------------------------------------------------------
    @property
    def position(self) -> int:
        return self._pos

    @property
    def size(self) -> int:
        return len(self._data)

    @property
    def remaining(self) -> int:
        return len(self._data) - self._pos

    def at_end(self) -> bool:
        return self._pos >= len(self._data)

    def seek(self, position: int) -> None:
        if not _is_index(position) or not 0 <= position <= len(self._data):
            raise ParseError("seek out of range", position if _is_index(position) else None)
        self._pos = position

    # -- reads ---------------------------------------------------------
    def peek(self, offset: int = 0) -> Optional[int]:
        """The byte ``offset`` bytes ahead, or ``None`` outside the data."""
        if not _is_index(offset):
            return None
        index = self._pos + offset
        if index < 0 or index >= len(self._data):
            return None
        return self._data[index]

    def read_u8(self) -> int:
        if self._pos >= len(self._data):
            raise ParseError("unexpected end of input", self._pos)
        value = self._data[self._pos]
        self._pos += 1
        return value

    def read(self, count: int) -> bytes:
        if not _is_index(count) or count < 0:
            raise ParseError("invalid read length", self._pos)
        if count > len(self._data) - self._pos:
            raise ParseError("unexpected end of input", len(self._data))
        start = self._pos
        self._pos += count
        return self._data[start : self._pos]

    def skip(self, count: int) -> None:
        self.read(count)

    def startswith(self, prefix: bytes) -> bool:
        return self._data.startswith(prefix, self._pos)

    def expect(self, value: int, what: str) -> None:
        """Consume one byte that must equal ``value``."""
        found = self.peek()
        if found != value:
            if found is None:
                raise ParseError("expected %s, found end of input" % what, self._pos)
            shown = chr(found) if 0x20 < found < 0x7F else "\\x%02x" % found
            raise ParseError("expected %s, found '%s'" % (what, shown), self._pos)
        self._pos += 1

    def take_while(self, predicate: Callable[[int], bool], limit: int) -> bytes:
        """Consume bytes while ``predicate`` holds, at most ``limit`` of them."""
        if not _is_index(limit) or limit < 0:
            raise ParseError("invalid limit", self._pos)
        start = self._pos
        end = min(len(self._data), start + limit)
        index = start
        while index < end and predicate(self._data[index]):
            index += 1
        self._pos = index
        return self._data[start:index]
