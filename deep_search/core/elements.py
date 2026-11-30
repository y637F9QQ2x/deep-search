"""Parsed form of byte patterns.

A pattern is a tuple of elements:

* :class:`ByteMatch` - one byte, compared under a bit mask and optionally
  negated (``4D``, ``??``, ``4?``, ``?D``, ``~4D``; the hex kind also writes
  arbitrary masks such as ``b0100????``),
* :class:`Jump` - a run of ``low``..``high`` arbitrary bytes (``[2-4]``),
* :class:`Alternation` - one of several element sequences (``( 4D | 5A 90 )``).

Elements validate themselves on construction and know their canonical
YARA-style text, so ``format_elements`` and the parsers round-trip.
"""

from __future__ import annotations

import functools
from dataclasses import dataclass, field
from typing import Iterable, Optional, Sequence, Tuple, Union

from .errors import ParseError

MASKS = (0x00, 0x0F, 0xF0, 0xFF)  # the nibble masks that YARA hex strings can express
MAX_DEPTH = 64  # nesting limit for alternations built through the API


def _is_int(value: object) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


@dataclass(frozen=True)
class ByteMatch:
    """Matches a byte ``b`` when ``(b & mask) == value`` (inverted if ``negated``)."""

    value: int
    mask: int = 0xFF
    negated: bool = False

    def __post_init__(self) -> None:
        if not _is_int(self.value) or not 0 <= self.value <= 0xFF:
            raise ParseError("byte value out of range: %r" % (self.value,))
        if not _is_int(self.mask) or not 0 <= self.mask <= 0xFF:
            raise ParseError("unsupported byte mask: %r" % (self.mask,))
        if self.value & ~self.mask & 0xFF:
            raise ParseError("byte value 0x%02X has bits outside mask 0x%02X" % (self.value, self.mask))
        if not isinstance(self.negated, bool):
            raise ParseError("negated must be a bool")
        if self.negated and self.mask == 0:
            raise ParseError("a negated wildcard (~??) can never match")

    @property
    def is_wildcard(self) -> bool:
        return self.mask == 0

    @property
    def is_exact(self) -> bool:
        return self.mask == 0xFF and not self.negated

    @property
    def is_nibble_mask(self) -> bool:
        """True when the mask can be written with nibble wildcards (``4?``, ``?D``)."""
        return self.mask in MASKS

    def accepts(self, byte: int) -> bool:
        return ((byte & self.mask) == self.value) != self.negated

    def accepted(self) -> Tuple[int, ...]:
        """Every byte value this element matches, ascending."""
        return _accepted(self.value, self.mask, self.negated)

    def table(self) -> bytes:
        """A ``bytes.translate`` table mapping the accepted byte values to 1 and the others to 0."""
        return _table(self.value, self.mask, self.negated)

    def to_text(self) -> str:
        if not self.is_nibble_mask:
            # one character per bit, most significant first: b0100???? is 0x40-0x4F
            bits = "".join(
                ("1" if self.value & bit else "0") if self.mask & bit else "?" for bit in (0x80 >> i for i in range(8))
            )
            return ("~" if self.negated else "") + "b" + bits
        high = "%X" % (self.value >> 4) if self.mask & 0xF0 else "?"
        low = "%X" % (self.value & 0x0F) if self.mask & 0x0F else "?"
        return ("~" if self.negated else "") + high + low


@functools.lru_cache(maxsize=1024)
def _accepted(value: int, mask: int, negated: bool) -> Tuple[int, ...]:
    return tuple(byte for byte in range(256) if ((byte & mask) == value) != negated)


@functools.lru_cache(maxsize=1024)
def _table(value: int, mask: int, negated: bool) -> bytes:
    return bytes(1 if ((byte & mask) == value) != negated else 0 for byte in range(256))


@dataclass(frozen=True)
class Jump:
    """Between ``low`` and ``high`` arbitrary bytes; ``high=None`` is unbounded."""

    low: int
    high: Optional[int]

    def __post_init__(self) -> None:
        if not _is_int(self.low) or self.low < 0:
            raise ParseError("invalid jump length: %r" % (self.low,))
        if self.high is not None:
            if not _is_int(self.high) or self.high < 0:
                raise ParseError("invalid jump length: %r" % (self.high,))
            if self.high < self.low:
                raise ParseError("invalid jump range [%d-%d]" % (self.low, self.high))

    @property
    def bounded(self) -> bool:
        return self.high is not None

    def to_text(self) -> str:
        if self.high is None:
            return "[-]" if self.low == 0 else "[%d-]" % self.low
        if self.low == self.high and self.low > 0:
            return "[%d]" % self.low
        return "[%d-%d]" % (self.low, self.high)


@dataclass(frozen=True)
class Alternation:
    """Matches one of ``options`` (tried in order)."""

    options: Tuple[Tuple["Element", ...], ...]
    depth: int = field(default=1, init=False, compare=False, repr=False)

    def __post_init__(self) -> None:
        if not isinstance(self.options, tuple) or not self.options:
            raise ParseError("an alternation needs at least one alternative")
        deepest = 0
        for option in self.options:
            if not isinstance(option, tuple) or not option:
                raise ParseError("empty alternative")
            for element in option:
                if isinstance(element, Alternation):
                    deepest = max(deepest, element.depth)
                elif not isinstance(element, (ByteMatch, Jump)):
                    raise ParseError("invalid pattern element: %r" % (element,))
        if deepest + 1 > MAX_DEPTH:
            raise ParseError("alternations nested deeper than %d levels" % MAX_DEPTH)
        object.__setattr__(self, "depth", deepest + 1)

    def to_text(self) -> str:
        return "( " + " | ".join(format_elements(option) for option in self.options) + " )"


Element = Union[ByteMatch, Jump, Alternation]


def validate_elements(elements: Iterable[object]) -> Tuple[Element, ...]:
    """Return ``elements`` as a tuple after checking every item's type."""
    result = tuple(elements)
    for element in result:
        if not isinstance(element, (ByteMatch, Jump, Alternation)):
            raise ParseError("invalid pattern element: %r" % (element,))
    return result


def format_elements(elements: Sequence[Element]) -> str:
    """Canonical text (upper-case hex, single spaces) that the parsers read back."""
    return " ".join(element.to_text() for element in elements)


def length_bounds(elements: Sequence[Element]) -> Tuple[int, Optional[int]]:
    """``(minimum, maximum)`` match length in bytes; maximum is ``None`` if unbounded."""
    low = 0
    high: Optional[int] = 0
    for element in elements:
        if isinstance(element, ByteMatch):
            element_low, element_high = 1, 1
        elif isinstance(element, Jump):
            element_low, element_high = element.low, element.high
        elif isinstance(element, Alternation):
            bounds = [length_bounds(option) for option in element.options]
            element_low = min(bound[0] for bound in bounds)
            highs = [bound[1] for bound in bounds]
            element_high = None if any(h is None for h in highs) else max(h for h in highs if h is not None)
        else:
            raise ParseError("invalid pattern element: %r" % (element,))
        low += element_low
        high = None if high is None or element_high is None else high + element_high
    return low, high


def nesting_depth(elements: Sequence[Element]) -> int:
    return max((element.depth for element in elements if isinstance(element, Alternation)), default=0)


def iter_bytes(elements: Sequence[Element]) -> Iterable[ByteMatch]:
    """Every :class:`ByteMatch`, including those inside alternations."""
    for element in elements:
        if isinstance(element, ByteMatch):
            yield element
        elif isinstance(element, Alternation):
            for option in element.options:
                yield from iter_bytes(option)
