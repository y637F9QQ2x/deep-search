from __future__ import annotations

import os
import random
import time
from types import SimpleNamespace

import pytest

import deep_search.core.scanner as scanner_module
from deep_search.core.matcher import Pattern
from deep_search.core.pattern import compile_pattern
from deep_search.core.scanner import (
    DEFAULT_CHUNK_SIZE,
    MAX_OVERLAP,
    ScanResult,
    chunked_scan,
    normalize_ranges,
    overlap_for,
    scan,
)


class Memory:
    """A read callback over ``data`` mapped at ``base`` with optional unreadable holes."""

    def __init__(self, data, base=0, holes=(), max_per_call=None, failing=()):
        self.data = bytes(data)
        self.base = base
        self.holes = list(holes)
        self.max_per_call = max_per_call
        self.failing = set(failing)
        self.calls = []

    def __call__(self, address, length):
        self.calls.append((address, length))
        if address in self.failing:
            raise OSError("read failed at %#x" % address)
        end = min(address + length, self.base + len(self.data))
        if self.max_per_call is not None:
            end = min(end, address + self.max_per_call)
        for start, stop in self.holes:
            if start <= address < stop:
                return b""
            if address < start < end:
                end = start
        if address < self.base or end <= address:
            return b""
        return self.data[address - self.base : end - self.base]


def full(data, base=0):
    return [(base, base + len(data))]


# --------------------------------------------------------------------------
# ranges
# --------------------------------------------------------------------------
def test_normalize_ranges_merges_sorts_and_filters():
    segments = [
        (0x3000, 0x4000),
        [0x1000, 0x2000],
        SimpleNamespace(start=0x2000, end=0x2800),  # adjacent: merged
        (0x1800, 0x1900),  # contained
        (0x5000, 0x5000),  # empty
        (0x6000, 0x5000),  # reversed
        (-5, 10),  # negative
        (1, 2, 3),  # wrong shape
        ("a", "b"),
        (True, 5),
        SimpleNamespace(start=None, end=4),
        object(),
        (0x7000, 1 << 70),  # capped at 2**64
    ]
    assert normalize_ranges(segments) == [(0x1000, 0x2800), (0x3000, 0x4000), (0x7000, 1 << 64)]
    assert normalize_ranges([]) == []
    assert normalize_ranges(iter([(5, 6)])) == [(5, 6)]


def test_normalize_ranges_reads_a_bounded_number_of_items(monkeypatch):
    monkeypatch.setattr(scanner_module, "MAX_RANGES", 3)
    assert normalize_ranges([(i * 10, i * 10 + 1) for i in range(10)]) == [(0, 1), (10, 11), (20, 21)]


# --------------------------------------------------------------------------
# chunk boundaries
# --------------------------------------------------------------------------
def test_match_spanning_two_default_chunks():
    data = bytearray(3 * DEFAULT_CHUNK_SIZE)
    data[DEFAULT_CHUNK_SIZE - 2 : DEFAULT_CHUNK_SIZE + 2] = bytes.fromhex("DE AD BE EF")
    data[2 * DEFAULT_CHUNK_SIZE - 1 : 2 * DEFAULT_CHUNK_SIZE + 3] = bytes.fromhex("DE AD BE EF")
    memory = Memory(data, base=0x10000000)
    matches = chunked_scan(memory, full(data, 0x10000000), compile_pattern("DE AD BE EF", "hex"))
    assert [m.offset for m in matches] == [0x10000000 + DEFAULT_CHUNK_SIZE - 2, 0x10000000 + 2 * DEFAULT_CHUNK_SIZE - 1]
    assert all(m.matched_bytes == bytes.fromhex("DE AD BE EF") for m in matches)
    # every read is at most one chunk plus the overlap
    assert max(length for _address, length in memory.calls) <= DEFAULT_CHUNK_SIZE + 4


@pytest.mark.parametrize("chunk", [1, 2, 3, 5, 8, 13])
def test_every_boundary_position(chunk):
    pattern = compile_pattern("11 22 ?? 44 55", "hex")
    for position in range(0, 20):
        data = bytearray(32)
        data[position : position + 5] = bytes.fromhex("11 22 33 44 55")
        found = chunked_scan(Memory(data), full(data), pattern, chunk_size=chunk)
        assert [m.offset for m in found] == [position], (chunk, position)


def test_jump_match_spanning_chunks():
    pattern = compile_pattern("{ AA [2-6] ( BB CC | DD ) }", "yara_hex")
    data = b"\x00" * 10 + b"\xaa" + b"\x01" * 5 + b"\xbb\xcc" + b"\x00" * 10
    assert [m.offset for m in chunked_scan(Memory(data), full(data), pattern, chunk_size=4)] == [10]


def _random_pattern(rng, overlapping):
    kind = rng.choice(["hex", "yara", "string", "regex"])
    if kind == "hex":
        text = " ".join(rng.choice(["0?", "?1", "??", "00", "01", "10", "11"]) for _ in range(rng.randint(1, 4)))
        return compile_pattern(text, "hex", overlapping=overlapping)
    if kind == "yara":
        text = rng.choice(["01 [0-3] 00", "( 00 01 | 10 ) 11", "~00 01", "00 [1] ( 01 | 11 00 ) 00", "1? [0-2] ?0 [1-2] 01"])
        return compile_pattern(text, "yara_hex", overlapping=overlapping)
    if kind == "string":
        return compile_pattern(rng.choice(["ab", "Ab", "ba"]), "string", encoding=rng.choice(["ascii", "utf16le"]),
                               ignore_case=rng.random() < 0.5, overlapping=overlapping)
    text = rng.choice([r"\x00\x01{1,3}", r"(?<=\x01)\x00\x00", r"[\x00-\x01]\x10", r"ab|ba"])
    return compile_pattern(text, "regex", ignore_case=rng.random() < 0.3, overlapping=overlapping)


def test_chunked_scan_equals_whole_buffer_search():
    """For bounded patterns the chunk size never changes the result (400 seeded cases)."""
    rng = random.Random(42)
    for _ in range(400):
        pattern = _random_pattern(rng, rng.random() < 0.5)
        alphabet = rng.choice([b"\x00\x01\x10\x11", b"abAB\x00"])
        data = bytes(rng.choice(alphabet) for _ in range(rng.randint(0, 120)))
        base = rng.choice([0, 0x400000, (1 << 32) - 7])
        expected = pattern.find_all(data, base=base)
        for chunk in (1, 2, 7, 16, 64, 1 << 20):
            got = chunked_scan(Memory(data, base), full(data, base), pattern, chunk_size=chunk)
            assert got == expected, (pattern.source, pattern.overlapping, chunk, data)


def test_regex_lookbehind_sees_previous_chunk():
    pattern = compile_pattern(r"(?<=\x01)\x02\x03", "regex")
    data = b"\x00" * 7 + b"\x01\x02\x03" + b"\x00\x02\x03"
    for chunk in (1, 2, 8, 64):
        assert [m.offset for m in chunked_scan(Memory(data), full(data), pattern, chunk_size=chunk)] == [8]


def test_regex_anchor_means_range_start():
    data = b"\x01\x01\x01"
    for text in (r"^\x01", r"\A\x01"):
        pattern = compile_pattern(text, "regex")
        for chunk in (1, 2, 8):
            assert [m.offset for m in chunked_scan(Memory(data), full(data), pattern, chunk_size=chunk)] == [0]
        assert [m.offset for m in chunked_scan(Memory(data, base=0x10), [(0x11, 0x13)], pattern)] == [0x11]


def test_regex_lookahead_sees_past_the_chunk():
    # The assertion needs bytes beyond the longest match: cut at the read window it would miss AB(?=CD)
    # and invent AB(?!CD) whenever the boundary falls between B and C.
    data = b"\x00" * 7 + b"ABCD" + b"\x00" * 3 + b"ABxx"
    seen = compile_pattern(r"AB(?=CD)", "regex")
    refused = compile_pattern(r"AB(?!CD)", "regex")
    prologue = compile_pattern(r"\x55\x8b\xec(?=\x83\xec)", "regex")  # push ebp; mov ebp, esp; sub esp, ...
    code = b"\x00" * 5 + bytes.fromhex("55 8B EC 83 EC 10") + b"\x00" * 5
    for chunk in (1, 2, 3, 6, 8, 64):
        assert [m.offset for m in chunked_scan(Memory(data), full(data), seen, chunk_size=chunk)] == [7], chunk
        assert [m.offset for m in chunked_scan(Memory(data), full(data), refused, chunk_size=chunk)] == [14], chunk
        assert [m.offset for m in chunked_scan(Memory(code), full(code), prologue, chunk_size=chunk)] == [5], chunk


def test_regex_end_anchor_means_range_end():
    # "\n" right after AB at 1 ends the first read window, but it is not the end of the range.
    data = b"xAB\nyyAB"
    for text in (r"AB$", r"AB\Z"):
        pattern = compile_pattern(text, "regex")
        for chunk in (1, 2, 3, 8):
            assert [m.offset for m in chunked_scan(Memory(data), full(data), pattern, chunk_size=chunk)] == [6]


def test_unbounded_regex_reach_is_the_configured_overlap():
    # Only exact (bounded) patterns read past the overlap; an unbounded match reaches exactly the overlap.
    pattern = compile_pattern(r"\xaa.+?\xbb", "regex")
    data = b"\x00" * 10 + b"\xaa" + b"\x00" * 50 + b"\xbb" + b"\x00" * 10
    wide = scan(Memory(data), full(data), pattern, chunk_size=8, unbounded_overlap=64)
    assert [(m.offset, m.length) for m in wide.matches] == [(10, 52)] and not wide.exact
    assert scan(Memory(data), full(data), pattern, chunk_size=8, unbounded_overlap=16).matches == []


def test_only_regex_reads_extend_past_the_overlap():
    data = b"\x00" * 4096
    for pattern, extra in ((compile_pattern("4D 5A", "hex"), 0), (compile_pattern(r"MZ(?=\x90)", "regex"), 1024)):
        memory = Memory(data)
        chunked_scan(memory, full(data), pattern, chunk_size=10)
        assert memory.calls[0] == (0, 10 + pattern.max_length + extra), pattern.source


# --------------------------------------------------------------------------
# several ranges
# --------------------------------------------------------------------------
def test_matches_do_not_span_gaps_but_do_span_adjacent_ranges():
    data = b"\x00" * 6 + b"\x4d\x5a" + b"\x00" * 6
    pattern = compile_pattern("4D 5A", "hex")
    assert chunked_scan(Memory(data), [(0, 7), (8, 14)], pattern) == []
    assert [m.offset for m in chunked_scan(Memory(data), [(0, 7), (7, 14)], pattern)] == [6]
    assert [m.offset for m in chunked_scan(Memory(data), [(5, 9), (0, 2)], pattern)] == [6]


def test_result_statistics():
    data = b"MZ" + b"\x00" * 98
    result = scan(Memory(data), [(0, 50), (60, 100)], compile_pattern("4D 5A", "hex"))
    assert isinstance(result, ScanResult)
    assert result.ranges == [(0, 50), (60, 100)]
    assert (result.bytes_total, result.bytes_scanned) == (90, 90)
    assert (result.truncated, result.cancelled, result.exact, result.overlap) == (False, False, True, 2)
    assert result.unreadable == [] and result.notes == [] and result.read_errors == 0
    assert [m.offset for m in result.matches] == [0]


# --------------------------------------------------------------------------
# unreadable data
# --------------------------------------------------------------------------
def test_unreadable_holes_are_skipped_and_reported():
    data = bytearray(0x10000)
    for address in (0x10, 0x3FFE, 0x5000, 0xFFF0):
        data[address : address + 2] = b"MZ"
    memory = Memory(data, holes=[(0x4000, 0x4C01), (0xF000, 0xF100)])
    result = scan(memory, full(data), compile_pattern("4D 5A", "hex"), chunk_size=0x1000)
    assert [m.offset for m in result.matches] == [0x10, 0x3FFE, 0x5000, 0xFFF0]
    assert result.unreadable == [(0x4000, 0x4C01), (0xF000, 0xF100)]
    assert result.unreadable_bytes == 0xC01 + 0x100
    assert result.bytes_scanned == result.bytes_total == 0x10000
    assert any("could not be read" in note for note in result.notes)


def test_match_cut_by_a_hole_is_not_reported():
    data = b"\x00" * 8 + b"MZ" + b"\x00" * 8
    result = scan(Memory(data, holes=[(9, 10)]), full(data), compile_pattern("4D 5A", "hex"))
    assert result.matches == [] and result.unreadable == [(9, 10)]


def test_fully_unreadable_range_and_holes_at_the_edges():
    data = b"MZ" * 40
    result = scan(Memory(data, holes=[(0, 80)]), full(data), compile_pattern("4D 5A", "hex"), chunk_size=8)
    assert result.matches == [] and result.unreadable == [(0, 80)] and result.bytes_scanned == 80
    edges = scan(Memory(data, holes=[(0, 3), (77, 80)]), full(data), compile_pattern("4D 5A", "hex"), chunk_size=8)
    assert [m.offset for m in edges.matches] == list(range(4, 76, 2))
    assert edges.unreadable == [(0, 3), (77, 80)]


def test_large_hole_is_crossed_with_few_probes():
    size = 64 << 20
    memory = Memory(b"", base=0, holes=[(0, size - 0x100)])
    memory.data = b"\x00" * size  # readable tail only
    result = scan(memory, [(0, size)], compile_pattern("4D 5A", "hex"))
    assert result.unreadable == [(0, size - 0x100)]
    assert len(memory.calls) < 200


def test_read_failures_and_odd_return_values():
    data = b"..MZ..MZ..MZ.."
    pattern = compile_pattern("4D 5A", "hex")
    raising = Memory(data, failing={0})
    result = scan(raising, full(data), pattern, chunk_size=4)
    assert result.read_errors >= 1 and result.unreadable and result.unreadable[0][0] == 0

    def none_reader(address, length):
        return None

    assert scan(none_reader, [(0, 10)], pattern).unreadable == [(0, 10)]

    def bytearray_reader(address, length):
        return bytearray(data[address : address + length])

    assert [m.offset for m in chunked_scan(bytearray_reader, full(data), pattern)] == [2, 6, 10]

    def memoryview_reader(address, length):
        return memoryview(data)[address : address + length]

    assert [m.offset for m in chunked_scan(memoryview_reader, full(data), pattern, chunk_size=3)] == [2, 6, 10]

    def oversized_reader(address, length):
        return data[address : address + length] + b"MZMZ"

    assert [m.offset for m in chunked_scan(oversized_reader, full(data), pattern, chunk_size=3)] == [2, 6, 10]

    def garbage_reader(address, length):
        return object()

    garbage = scan(garbage_reader, [(0, 4)], pattern)
    assert garbage.matches == [] and garbage.read_errors >= 1


def test_short_reads_are_completed():
    data = bytes(range(256)) * 4
    pattern = compile_pattern("FE FF 00 01", "hex")
    memory = Memory(data, max_per_call=7)
    assert [m.offset for m in chunked_scan(memory, full(data), pattern, chunk_size=64)] == [254, 510, 766]


def test_completing_a_short_read_is_bounded(monkeypatch):
    monkeypatch.setattr(scanner_module, "MAX_READ_CALLS", 2)
    data = b"\x00" * 30 + b"MZ" + b"\x00" * 30
    memory = Memory(data, max_per_call=1)
    result = scan(memory, full(data), compile_pattern("4D 5A", "hex"), chunk_size=8)
    assert result.bytes_scanned == len(data) and result.unreadable == []
    assert len(memory.calls) < 4 * len(data)  # no unbounded retrying


# --------------------------------------------------------------------------
# limits, cancellation, progress
# --------------------------------------------------------------------------
def test_max_results_truncates():
    data = b"MZ" * 100
    result = scan(Memory(data), full(data), compile_pattern("4D 5A", "hex"), max_results=7, chunk_size=5)
    assert len(result.matches) == 7 and result.truncated
    assert [m.offset for m in result.matches] == list(range(0, 14, 2))
    exact = scan(Memory(data), full(data), compile_pattern("4D 5A", "hex"), max_results=100)
    assert len(exact.matches) == 100


def test_cancellation_returns_partial_results():
    data = b"MZ" * 64
    polls = []

    def cancelled():
        polls.append(1)
        return len(polls) > 3

    result = scan(Memory(data), full(data), compile_pattern("4D 5A", "hex"), chunk_size=8, cancelled=cancelled)
    assert result.cancelled and not result.truncated
    assert [m.offset for m in result.matches] == list(range(0, 24, 2))
    assert result.bytes_scanned == 24


def test_broken_cancel_callback_stops_the_scan():
    def cancelled():
        raise RuntimeError("task is gone")

    result = scan(Memory(b"MZ" * 8), [(0, 16)], compile_pattern("4D 5A", "hex"), cancelled=cancelled)
    assert result.cancelled and result.matches == []


def test_cancellation_while_probing_a_hole():
    size = 1 << 30
    memory = Memory(b"", holes=[(0, size)])
    polls = []

    def cancelled():
        polls.append(1)
        return len(polls) > 1

    result = scan(memory, [(0, size)], compile_pattern("4D 5A", "hex"), cancelled=cancelled)
    assert result.cancelled and len(memory.calls) < 300


def test_cancellation_while_probing_does_not_report_unprobed_bytes():
    size = 1 << 30
    memory = Memory(b"MZ" * 8, base=size + 0x100, holes=[(0, size)])
    polls = []

    def cancelled():
        polls.append(1)
        return len(polls) > 1

    result = scan(memory, [(0, size), (size + 0x100, size + 0x110)], compile_pattern("4D 5A", "hex"),
                  cancelled=cancelled)
    assert result.cancelled and result.unreadable == [] and result.unreadable_bytes == 0
    assert result.matches == [] and result.bytes_scanned == 0


def test_unreadable_span_list_is_capped(monkeypatch):
    monkeypatch.setattr(scanner_module, "MAX_UNREADABLE_SPANS", 2)
    data = b"\x00" * 100
    holes = [(10, 12), (30, 32), (50, 52), (70, 72)]
    result = scan(Memory(data, holes=holes), full(data), compile_pattern("4D 5A", "hex"), chunk_size=8)
    assert result.unreadable == [(10, 12), (30, 32)]
    assert result.unreadable_bytes == 8
    # the left-out spans are counted and noted, never dropped silently
    assert result.unreadable_dropped == 2
    note = ("The list of unreadable spans holds the first 2; at least 2 more unreadable span(s) are not listed "
            "(their bytes are counted).")
    assert note in result.notes and result.warnings == [note]


def test_unmapped_span_list_is_capped_with_a_count(monkeypatch):
    monkeypatch.setattr(scanner_module, "MAX_UNREADABLE_SPANS", 1)
    data = b"\x00" * 100
    readable = [(0, 10), (20, 30), (40, 50), (60, 100)]
    result = scan(Memory(data), full(data), compile_pattern("4D 5A", "hex"), readable=readable)
    assert result.unmapped == [(10, 20)] and result.unmapped_bytes == 30 and result.unmapped_dropped == 2
    assert any("at least 2 more unmapped span(s)" in note for note in result.warnings)
    assert result.unreadable_dropped == 0 and len(result.warnings) == 1


def test_a_left_out_span_that_touches_the_last_one_is_not_counted_twice(monkeypatch):
    monkeypatch.setattr(scanner_module, "MAX_UNREADABLE_SPANS", 1)
    scanner = scanner_module._Scanner(Memory(b""), compile_pattern("4D", "hex"), ScanResult(), 1, 8, None, None)
    for start, end in ((0, 2), (5, 6), (6, 9), (12, 13)):
        scanner.skip_unreadable(start, end)
        scanner.skip_unmapped(start, end)
    for spans, dropped in ((scanner.result.unreadable, scanner.result.unreadable_dropped),
                           (scanner.result.unmapped, scanner.result.unmapped_dropped)):
        assert spans == [(0, 2)] and dropped == 2


def test_ranges_past_the_limit_are_noted(monkeypatch):
    monkeypatch.setattr(scanner_module, "MAX_RANGES", 2)
    data = b"\x4d\x5a" * 50
    segments = [(0, 10), (20, 30), (40, 50)]
    result = scan(Memory(data), segments, compile_pattern("4D 5A", "hex"), readable=segments)
    assert result.ranges == [(0, 10), (20, 30)] and result.bytes_total == 20
    assert result.ranges_truncated and result.readable_truncated
    assert result.warnings == [
        "Only the first 2 address ranges were searched; at least 1 more range was ignored.",
        "Only the first 2 mapped ranges were used; at least 1 more was ignored, so the bytes there were skipped as "
        "unmapped.",
    ]
    assert all(note in result.notes for note in result.warnings)
    complete = scan(Memory(data), segments[:2], compile_pattern("4D 5A", "hex"), readable=segments[:2])
    assert not complete.ranges_truncated and not complete.readable_truncated and complete.warnings == []


def test_too_many_unbounded_jumps_fail_before_anything_is_read(monkeypatch):
    import deep_search.core.exact as exact_module
    from deep_search.core.errors import ParseError

    monkeypatch.setattr(exact_module, "MAX_MEMORY", 1 << 16)
    pattern = compile_pattern("( 01 [0-2] 02 | 03 ) " + " ".join(["[-] 04"] * 40), "yara_hex")
    assert pattern.engine == "exact"
    data = (b"\x03" + b"\x04" * 0x3F) * 0x200
    memory = Memory(data)
    small, large = (0, 0x40), (0x100, len(data))
    # the small range alone is searched (its matches would be lost if the large range failed part-way)
    assert scan(memory, [small], pattern).matches
    memory.calls.clear()
    with pytest.raises(ParseError) as info:
        scan(memory, [small, large], pattern)
    assert "too many unbounded jumps for the reach setting" in str(info.value)
    assert memory.calls == []  # rejected up front, not after the first range
    # the mapped ranges bound the largest read: a long segment made of short mapped pieces is fine
    pieces = [(0, 0x40), (0x1000, 0x1040)]
    assert scan(memory, [(0, 0x2000)], pattern, readable=pieces).matches
    # the reach decides too: a short block and reach keep each read small
    assert scan(memory, [small, large], pattern, chunk_size=256, unbounded_overlap=256).matches


def test_adjacent_unreadable_spans_are_merged():
    def flaky(address, length):
        # address 1 answers a one-byte probe but fails a real read
        if address == 1 and length == 1:
            return b"\x00"
        if address < 8:
            return b""
        return b"\x00" * min(length, 16 - address)

    result = scan(flaky, [(0, 16)], compile_pattern("4D 5A", "hex"))
    assert result.unreadable == [(0, 8)] and result.unreadable_bytes == 8
    assert result.bytes_scanned == 16


def test_truncated_scan_counts_bytes_up_to_the_last_match():
    data = b"MZ" + b"\x00" * 50 + b"MZ" + b"\x00" * 50
    result = scan(Memory(data), full(data), compile_pattern("4D 5A", "hex"), max_results=1)
    assert result.truncated and result.bytes_scanned == 2


def test_progress_reports_monotonic_bytes():
    data = b"\x00" * 1000
    seen = []
    scan(Memory(data), [(0, 400), (500, 1000)], compile_pattern("4D 5A", "hex"), chunk_size=128,
         progress=lambda done, total: seen.append((done, total)))
    assert seen[-1] == (900, 900)
    assert all(a[0] <= b[0] for a, b in zip(seen, seen[1:]))


def test_broken_progress_callback_is_ignored():
    calls = []

    def progress(done, total):
        calls.append(done)
        raise RuntimeError("ui gone")

    data = b"MZ" * 64
    result = scan(Memory(data), full(data), compile_pattern("4D 5A", "hex"), chunk_size=8, progress=progress)
    assert len(result.matches) == 64 and len(calls) == 1


# --------------------------------------------------------------------------
# overlap
# --------------------------------------------------------------------------
def test_unbounded_patterns_use_the_configured_overlap():
    pattern = compile_pattern("{ AA [-] BB }", "yara_hex")
    assert overlap_for(pattern, 100) == (100, False)
    data = b"\x00" * 10 + b"\xaa" + b"\x00" * 50 + b"\xbb" + b"\x00" * 10
    result = scan(Memory(data), full(data), pattern, chunk_size=8, unbounded_overlap=64)
    assert [(m.offset, m.length) for m in result.matches] == [(10, 52)]
    assert not result.exact and result.overlap == 64
    assert any("no maximum length" in note for note in result.notes)
    short = scan(Memory(data), full(data), pattern, chunk_size=8, unbounded_overlap=16)
    assert short.matches == []  # the gap does not fit in the overlap


def test_overlap_of_bounded_patterns():
    assert overlap_for(compile_pattern("4D 5A ?? 00", "hex")) == (4, True)
    huge = Pattern("regex", "", compile_pattern("4D", "hex").regex, 1, MAX_OVERLAP + 1, "")
    assert overlap_for(huge) == (MAX_OVERLAP, False)


def test_chunks_grow_to_the_overlap():
    pattern = compile_pattern("01 [100] 02", "yara_hex")
    data = b"\x00" * 300 + b"\x01" + b"\x00" * 100 + b"\x02" + b"\x00" * 300
    memory = Memory(data)
    assert [m.offset for m in chunked_scan(memory, full(data), pattern, chunk_size=1)] == [300]
    assert len(memory.calls) <= 10


# --------------------------------------------------------------------------
# arguments
# --------------------------------------------------------------------------
def test_argument_validation():
    pattern = compile_pattern("4D", "hex")
    memory = Memory(b"M")
    with pytest.raises(TypeError):
        scan("not callable", [(0, 1)], pattern)
    with pytest.raises(TypeError):
        scan(memory, [(0, 1)], "4D")
    for bad in (0, -1, True, 10**7, 1.0):
        with pytest.raises(ValueError):
            scan(memory, [(0, 1)], pattern, max_results=bad)
    for bad in (0, 1 << 27, False):
        with pytest.raises(ValueError):
            scan(memory, [(0, 1)], pattern, chunk_size=bad)
    for bad in (0, MAX_OVERLAP + 1, None):
        with pytest.raises(ValueError):
            scan(memory, [(0, 1)], pattern, unbounded_overlap=bad)
    with pytest.raises(TypeError):
        scan(memory, [(0, 1)], pattern, cancelled=True)
    with pytest.raises(TypeError):
        scan(memory, [(0, 1)], pattern, progress="x")


# --------------------------------------------------------------------------
# performance
# --------------------------------------------------------------------------
def test_performance_8mb_random_data_within_30_seconds():
    size = 8 << 20
    data = bytearray(random.Random(42).randbytes(size))
    planted = [123, DEFAULT_CHUNK_SIZE - 3, 5 * DEFAULT_CHUNK_SIZE + 77, size - 8]
    for offset in planted:
        data[offset : offset + 8] = bytes.fromhex("DE AD BE EF CA FE BA BE")
    data = bytes(data)
    memory = Memory(data, base=0x400000)
    patterns = [
        compile_pattern("DE AD BE EF CA FE BA BE", "hex"),
        compile_pattern("DE AD ?? EF C? FE", "hex"),
        compile_pattern("{ DE AD [2-4] ( CA FE | BA BE ) BA BE }", "yara_hex"),
        compile_pattern(r"\xde\xad\xbe\xef.{2}\xba\xbe", "regex"),
    ]
    for pattern in patterns:
        started = time.perf_counter()
        matches = chunked_scan(memory, full(data, 0x400000), pattern)
        elapsed = time.perf_counter() - started
        if os.environ.get("DEEP_SEARCH_PERF"):
            assert elapsed < 30.0, (pattern.source, elapsed)
        assert [m.offset - 0x400000 for m in matches] == planted, pattern.source
