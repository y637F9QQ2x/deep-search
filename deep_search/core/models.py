"""Plain result records passed between the adapter and the report renderers."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Optional, Tuple

from .matcher import Match


@dataclass(frozen=True)
class Location:
    """Where an address lives: section names, the containing function and the containing data symbol.

    ``symbol``/``symbol_start`` name the data variable or symbol that
    contains an address outside any function (``""``/``None`` if none).
    """

    sections: Tuple[str, ...] = ()
    function: str = ""
    function_start: Optional[int] = None
    symbol: str = ""
    symbol_start: Optional[int] = None

    @staticmethod
    def _offset_name(name: str, start: Optional[int], address: int) -> str:
        if start is not None and address > start:
            return "%s+0x%x" % (name, address - start)
        if start is not None and address < start:
            return "%s-0x%x" % (name, start - address)
        return name

    def describe(self, address: int) -> str:
        """``name+0x10 [.text]``, ``name [.text]``, ``data_name+0x4 [.rdata]``, ``[.data]`` or ``""``."""
        parts = []
        if self.function:
            parts.append(self._offset_name(self.function, self.function_start, address))
        elif self.symbol:
            parts.append(self._offset_name(self.symbol, self.symbol_start, address))
        if self.sections:
            parts.append("[%s]" % ", ".join(self.sections))
        return " ".join(parts)


NOWHERE = Location()


@dataclass(frozen=True)
class ByteHit:
    """A byte-pattern match and what is known about it.

    For a search of the raw file (``in_raw_file``) ``match.offset`` is a
    file offset and ``mapped_address`` the virtual address it is loaded at
    (``None`` when that part of the file is not mapped).  ``variant`` names
    the form of a text string or value that matched (``xor 0x5a``,
    ``utf16le``, ``big endian``); ``refs`` holds up to a few addresses that
    reference the match, ``more_refs`` tells whether there are more.
    """

    match: Match
    location: Location = NOWHERE
    in_raw_file: bool = False
    mapped_address: Optional[int] = None
    variant: str = ""
    refs: Tuple[int, ...] = ()
    more_refs: bool = False

    @property
    def address(self) -> Optional[int]:
        """The virtual address of the match (``None`` for an unmapped part of the raw file)."""
        return self.mapped_address if self.in_raw_file else self.match.offset

    @property
    def file_offset(self) -> Optional[int]:
        return self.match.offset if self.in_raw_file else None


@dataclass(frozen=True)
class IlHit:
    """A matching disassembly/IL line."""

    address: int
    text: str
    function: str = ""
    function_start: Optional[int] = None


@dataclass(frozen=True)
class SearchSummary:
    """Report header: a title, ``(label, value)`` detail lines and free-form notes."""

    title: str
    details: Tuple[Tuple[str, str], ...] = ()
    notes: Tuple[str, ...] = ()
