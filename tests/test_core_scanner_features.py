"""Known readable ranges, anchors next to holes, cancellation inside a chunk, groups and notes."""

from __future__ import annotations

import csv
import io
import json

import pytest

import deep_search.core.scanner as scanner_module
from deep_search.core.models import ByteHit, SearchSummary
from deep_search.core.pattern import compile_pattern
from deep_search.core.report import render_export
from deep_search.core.scanner import chunked_scan, scan


class Sparse:
    """Readable islands in a large address space; everything else is unreadable."""

    def __init__(self, islands, fill=b"\x00"):
        self.islands = list(islands)
        self.fill = fill
        self.calls = []

    def __call__(self, address, length):
        self.calls.append((address, length))
        for start, end in self.islands:
            if start <= address < end:
                return self.fill * (min(end, address + length) - address)
        return b""


ISLANDS = [(0, 0x1000), (0x300000, 0x300100), (0x400000, 0x401000)]


def test_known_readable_ranges_find_a_small_island_in_a_large_gap():
    memory = Sparse(ISLANDS)
    result = scan(memory, [(0, 0x401000)], compile_pattern("00", "hex"), max_results=100000, readable=ISLANDS)
    assert len(result.matches) == 0x1000 + 0x100 + 0x1000 == 8448
    # the gaps are skipped on purpose, so they are reported as unmapped, not as unreadable
    assert result.unmapped == [(0x1000, 0x300000), (0x300100, 0x400000)]
    assert result.unmapped_bytes == 0x401000 - 8448
    assert result.unreadable == [] and result.unreadable_bytes == 0
    assert all(start < 0x1000 or 0x300000 <= start for start, _length in memory.calls)  # gaps are never read
    assert result.notes == ["%d byte(s) between the mapped ranges were skipped without reading (nothing is mapped "
                            "there)." % (0x401000 - 8448)]


def test_probing_without_known_ranges_can_miss_an_island():
    # the documented limit of blind probing (the island lies between two unreadable probes)
    result = scan(Sparse(ISLANDS), [(0, 0x401000)], compile_pattern("00", "hex"), max_results=100000)
    assert len(result.matches) == 8192


def test_known_ranges_and_holes_inside_them():
    data = bytearray(0x3000)
    data[0x10:0x12] = b"MZ"
    data[0x2100:0x2102] = b"MZ"

    def read(address, length):
        if 0x2000 <= address < 0x2080:
            return b""  # a hole inside a known-readable range
        end = min(address + length, len(data))
        if address < 0x2000 < end:
            end = 0x2000
        return bytes(data[address:end])

    result = scan(read, [(0, 0x3000)], compile_pattern("4D 5A", "hex"), readable=[(0, 0x1000), (0x2000, 0x3000)],
                  chunk_size=0x400)
    assert [m.offset for m in result.matches] == [0x10, 0x2100]
    assert result.unmapped == [(0x1000, 0x2000)] and result.unmapped_bytes == 0x1000
    assert result.unreadable == [(0x2000, 0x2080)] and result.unreadable_bytes == 0x80
    assert result.bytes_scanned == result.bytes_total == 0x3000
    assert len(result.notes) == 2 and "skipped without reading" in result.notes[0]
    assert result.notes[1] == "128 byte(s) could not be read (the view returned no data for them) and were skipped."


def test_known_ranges_outside_the_searched_range():
    data = b"MZ" * 8
    read = lambda address, length: data[address : address + length]  # noqa: E731
    pattern = compile_pattern("4D 5A", "hex")
    nothing = scan(read, [(0, 16)], pattern, readable=[])
    assert nothing.unmapped == [(0, 16)] and nothing.unreadable == [] and nothing.matches == []
    tail = scan(read, [(0, 16)], pattern, readable=[(0, 4)])
    assert [m.offset for m in tail.matches] == [0, 2] and tail.unmapped == [(4, 16)] and tail.unreadable == []
    assert chunked_scan(read, [(0, 16)], pattern, readable=[(8, 100)])[0].offset == 8


def test_lookbehind_context_stays_inside_the_readable_range():
    data = b"\x01\x02" + b"\x00" * 6 + b"\x02"
    pattern = compile_pattern(r"(?<=\x01)\x02|(?<!\x01)\x02", "regex")
    reads = []

    def read(address, length):
        reads.append(address)
        return data[address : address + length]

    result = scan(read, [(0, 9)], pattern, readable=[(0, 2), (8, 9)])
    assert [m.offset for m in result.matches] == [1, 8]
    assert all(address in (0, 1, 8) for address in reads)


@pytest.mark.parametrize("readable", [None, [(0, 0x1000), (0x1100, 0x2000)]])
def test_anchors_do_not_match_next_to_a_hole(readable):
    data = bytearray(0x2000)
    data[0:2] = b"MZ"
    data[0x1100:0x1102] = b"MZ"
    data[0xFFE:0x1000] = b"MZ"
    data[0x1FFE:0x2000] = b"MZ"

    def read(address, length):
        if 0x1000 <= address < 0x1100:
            return b""
        end = min(address + length, len(data))
        if address < 0x1000 < end:
            end = 0x1000
        return bytes(data[address:end])

    for chunk in (0x100, 0x1000, 1 << 20):
        start = scan(read, [(0, 0x2000)], compile_pattern("^MZ", "regex"), readable=readable, chunk_size=chunk)
        assert [m.offset for m in start.matches] == [0], chunk
        for text in ("MZ$", r"MZ\Z"):
            end = scan(read, [(0, 0x2000)], compile_pattern(text, "regex"), readable=readable, chunk_size=chunk)
            assert [m.offset for m in end.matches] == [0x1FFE], (text, chunk)


def test_end_anchor_of_an_unbounded_regex_at_a_chunk_boundary():
    data = b"\x00" * 7 + b"AB" + b"\x00" * 7 + b"AB"
    pattern = compile_pattern(r"A+B$", "regex")
    for chunk in (1, 4, 8):
        result = scan(lambda a, n: data[a : a + n], [(0, len(data))], pattern, chunk_size=chunk, unbounded_overlap=2)
        assert [m.offset for m in result.matches] == [16], chunk


def test_cancellation_inside_a_chunk_stops_the_scan():
    data = b"\x01\x02" * 50000
    pattern = compile_pattern("01 [0-1] 02", "yara_hex")
    polls = []

    def cancelled():
        polls.append(1)
        return len(polls) > 2  # the chunk check passes, then the search inside the chunk is told to stop

    result = scan(lambda a, n: data[a : a + n], [(0, len(data))], pattern, cancelled=cancelled, max_results=100000)
    assert result.cancelled and 0 < len(result.matches) < 50000
    assert result.bytes_scanned < len(data)


def test_group_spans_reach_the_scan_result():
    data = b"\x00" * 10 + b"ver=1.2;" + b"\x00" * 10
    result = scan(lambda a, n: data[a : a + n], [(0, len(data))],
                  compile_pattern(r"ver=(?P<v>[0-9.]+);", "regex"), chunk_size=4)
    assert [(m.offset, m.groups) for m in result.matches] == [(10, ((4, 7),))]


def test_the_bytes_kept_of_all_matches_are_capped(monkeypatch):
    monkeypatch.setattr(scanner_module, "MAX_KEPT_TOTAL", 4096)
    data = bytes(range(256)) * 40
    result = scan(lambda a, n: data[a : a + n], [(0, len(data))], compile_pattern(r".{100}", "regex", overlapping=True),
                  max_results=100000)
    matches = result.matches
    assert len(matches) == len(data) - 99
    # 41 matches of 100 bytes reach the 4096 bytes; every later one keeps 64 bytes and is marked incomplete
    assert all(match.complete and len(match.matched_bytes) == 100 for match in matches[:41])
    assert all(not match.complete and match.matched_bytes == data[match.offset : match.offset + 64]
               for match in matches[41:])
    shortened = [note for note in result.notes if "of each further match" in note]
    assert shortened == ["After 4 KiB of match bytes, only the first 64 bytes of each further match were kept."]
    hits = [ByteHit(match) for match in matches[39:44]]
    kind, text = render_export("hits.csv", SearchSummary("t"), byte_hits=hits)
    rows = list(csv.DictReader(io.StringIO(text)))
    assert kind == "csv" and [row["complete"] for row in rows] == ["yes", "yes", "no", "no", "no"]
    kind, text = render_export("hits.json", SearchSummary("t"), byte_hits=hits)
    assert kind == "json" and [item["complete"] for item in json.loads(text)["matches"]] == [True, True, False,
                                                                                             False, False]
    assert scanner_module.MAX_KEPT_TOTAL == 4096 and scanner_module.SHORT_KEPT == 64


def test_note_for_open_ended_patterns():
    data = b"\x00" * 64
    result = scan(lambda a, n: data[a : a + n], [(0, 64)], compile_pattern("01 [-] 02", "yara_hex"),
                  unbounded_overlap=1 << 16, overlap_hint=" (setting x.y)")
    assert result.notes == ["The pattern has no maximum length: a match is only found if it ends within 64 KiB after "
                            "the end of the 1 MiB block it starts in (setting x.y)."]
    odd = scan(lambda a, n: data[a : a + n], [(0, 64)], compile_pattern("01 [-] 02", "yara_hex"),
               unbounded_overlap=1000, chunk_size=1500)
    assert "within 1000 bytes after the end of the 1500 bytes block" in odd.notes[0]
    with pytest.raises(TypeError):
        scan(lambda a, n: b"", [(0, 1)], compile_pattern("00", "hex"), overlap_hint=5)
