"""Result records passed between the adapter and the report renderers."""

from __future__ import annotations

import dataclasses

import pytest

from deep_search.core.matcher import Match
from deep_search.core.models import NOWHERE, ByteHit, IlHit, Location, SearchSummary


def test_location_describes_functions_symbols_and_sections():
    assert Location((".text",), "main", 0x1000).describe(0x1010) == "main+0x10 [.text]"
    assert Location((".text",), "main", 0x1000).describe(0x1000) == "main [.text]"
    assert Location(symbol="g_table", symbol_start=0x2000).describe(0x1FF0) == "g_table-0x10"
    assert Location((".data", ".tls")).describe(0x3000) == "[.data, .tls]"
    assert Location(("x",), "f", None, "ignored", 0).describe(5) == "f [x]"  # a function wins over a symbol
    assert NOWHERE == Location() and NOWHERE.describe(0) == ""


def test_byte_hits_of_the_view_and_of_the_raw_file():
    match = Match(0x401000, 2, b"MZ")
    in_view = ByteHit(match)
    assert in_view.address == 0x401000 and in_view.file_offset is None and in_view.location is NOWHERE
    raw = ByteHit(Match(0x400, 2, b"MZ"), in_raw_file=True, mapped_address=0x401000)
    assert raw.address == 0x401000 and raw.file_offset == 0x400
    unmapped = ByteHit(Match(0x10, 2, b"MZ"), in_raw_file=True)
    assert unmapped.address is None and unmapped.file_offset == 0x10


def test_records_are_immutable():
    hit = IlHit(0x401000, "call eax", "main", 0x400FF0)
    summary = SearchSummary("Deep Search: x", (("Query", "x"),), ("a note",))
    for record in (hit, summary, Location(), ByteHit(Match(0, 1, b"\x00"))):
        with pytest.raises(dataclasses.FrozenInstanceError):
            setattr(record, dataclasses.fields(record)[0].name, None)
    assert SearchSummary("t").details == () and SearchSummary("t").notes == ()
