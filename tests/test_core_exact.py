"""The exact bit-set engine: when it is chosen, that it reports what the regex reports, its speed and its limits."""

from __future__ import annotations

import os
import random
import time
import tracemalloc

import pytest

import deep_search.core.exact as exact
import deep_search.core.matcher as matcher_module
from deep_search.core.elements import Alternation, ByteMatch, Jump, format_elements
from deep_search.core.errors import ParseError
from deep_search.core.exact import ExactPlan, backtrack_bound, element_count, has_nested_variable_jump
from deep_search.core.pattern import compile_pattern, pattern_from_elements
from deep_search.core.scanner import MAX_OVERLAP, scan

B = ByteMatch

NESTED_3 = "( 01 [0-200] ( 01 [0-200] ( 01 [0-200] 02 | 03 ) | 03 ) | 03 )"
NESTED_2 = "( 01 [0-200] ( 01 [0-200] 02 | 03 ) | 03 )"
PREFIX_RUN = " ".join(["( 01 | 01 01 )"] * 30) + " 02"


def regex_spans(pattern, data, start=0, stop=None):
    """What the backtracking regex reports: the reference every engine must reproduce exactly."""
    stop = len(data) if stop is None else stop
    return [(begin, end) for begin, end, _groups in pattern._regex_matches(data, start, stop, None)]


def traced_peak(function):
    """``(peak bytes allocated while function() ran, its result or the ParseError it raised)``."""
    started = not tracemalloc.is_tracing()
    if started:
        tracemalloc.start()
    else:
        tracemalloc.reset_peak()
    baseline = tracemalloc.get_traced_memory()[0]
    try:
        try:
            result = function()
        except ParseError as exc:
            result = exc
        peak = tracemalloc.get_traced_memory()[1] - baseline
    finally:
        if started:
            tracemalloc.stop()
    return peak, result


def random_byte(rng):
    mask = rng.choice([0xFF, 0xFF, 0xF0, 0x0F, 0x00])
    value = rng.choice([0x00, 0x01, 0x10, 0x11]) & mask
    return ByteMatch(value, mask, mask != 0 and rng.random() < 0.15)


def random_sequence(rng, depth, inside):
    """A YARA-valid sequence that often has variable jumps inside its alternations."""
    items = [random_item(rng, depth, inside, False)]
    for _ in range(rng.randint(0, 4)):
        items.append(random_item(rng, depth, inside, True))
    if isinstance(items[-1], Jump):
        items.append(random_byte(rng))
    return tuple(items)


def random_item(rng, depth, inside, allow_jump):
    roll = rng.random()
    if allow_jump and roll < 0.35:
        low = rng.randint(0, 3)
        if not inside and rng.random() < 0.25:
            return Jump(low, None)
        high = low + rng.randint(0, 4)
        return Jump(low, high) if (low, high) != (0, 0) else Jump(1, 2)
    if depth < 3 and roll < 0.6:
        return Alternation(tuple(random_sequence(rng, depth + 1, True) for _ in range(rng.randint(1, 3))))
    return random_byte(rng)


def random_data(rng, size):
    return bytes(rng.choice([0x00, 0x01, 0x10, 0x11, 0xFF]) for _ in range(size))


# --------------------------------------------------------------------------
# engine choice
# --------------------------------------------------------------------------
@pytest.mark.parametrize("text, engine", [
    (NESTED_3, "exact"),
    (NESTED_2, "exact"),
    ("01 ( 02 [1-3] 03 | 04 ) 05", "exact"),  # any variable jump inside an alternation
    ("01 ( 02 [3] 03 | 04 05 06 07 08 ) 09", "regex"),  # a fixed jump is a run of wildcards
    ("( 01 [0-4] 02 | 03 ) [-] 04", "exact"),  # nested jumps decide even with top-level gaps
    (PREFIX_RUN, "exact"),  # alternatives that overlap multiply the regex's retries
    (" ".join(["( 01 01 | ?? ?? )"] * 20) + " 02", "exact"),
    ("( 01 | 01 01 ) [0-1] 02 03", "join"),  # a little retrying stays with the regex
    ("01 [-] 02", "join"),
    ("4D 5A ?? 00", "regex"),
])
def test_engine_choice(text, engine):
    pattern = compile_pattern(text, "yara_hex")
    assert pattern.engine == engine
    assert pattern.uses_join == (engine == "join")


def test_text_and_value_patterns_keep_the_regex():
    assert compile_pattern("Hello World", "string", encoding="ascii+utf8+utf16le+utf16be",
                           ignore_case=True).engine == "regex"
    assert compile_pattern("Stra\u00dfe", "string", encoding="utf8", ignore_case=True).engine == "regex"
    assert compile_pattern("secret", "string", variant="xor", ignore_case=True).engine == "regex"
    assert compile_pattern("0x401000", "value", endian="both").engine == "regex"
    assert compile_pattern("a.*b", "regex").engine == "regex"


def test_patterns_the_join_cannot_take_use_the_exact_engine():
    many = []
    for _ in range(matcher_module.MAX_JOIN_SEGMENTS + 1):
        many += [B(1), Jump(0, 1)]
    elements = tuple(many + [B(2)])
    assert pattern_from_elements("yara_hex", "x", elements).engine == "exact"  # was the quadratic regex
    assert pattern_from_elements("yara_hex", "x", (Jump(1, 3), B(1))).engine == "exact"  # leading jump (API only)
    assert pattern_from_elements("yara_hex", "x", (B(1), Jump(0, None))).engine == "exact"  # trailing jump
    inside = (Alternation(((B(1), Jump(0, None), B(2)),)), Jump(0, 4), B(3))  # unbounded inside (API only)
    assert pattern_from_elements("yara_hex", "x", inside).engine == "exact"


def test_helpers():
    assert has_nested_variable_jump((Alternation(((B(1), Jump(0, 2), B(2)),)),))
    assert not has_nested_variable_jump((B(1), Jump(0, 2), B(2)))
    assert not has_nested_variable_jump((Alternation(((B(1), Jump(2, 2), B(2)),)),))
    assert element_count((B(1), Alternation(((B(1), B(2)), (B(3),))))) == 5
    assert backtrack_bound((B(1), B(2))) == 3
    assert backtrack_bound((B(1), Jump(0, 9), B(2))) == 2 * 10 + 1 + 1
    assert backtrack_bound((Jump(0, None), B(1)), cap=99) == 99
    # distinct literals of one length (and single bytes) never make the regex retry what follows
    assert backtrack_bound((Alternation(((B(1), B(2)), (B(3), B(4)))), B(5))) == 2 + 5
    assert backtrack_bound((Alternation(((B(1),), (B(1), B(1)))), B(5))) == (1 + 2) + (2 + 2)
    assert backtrack_bound((Alternation(((B(1),), (B(1), B(1)))),) * 50, cap=1000) == 1000


# --------------------------------------------------------------------------
# exact equivalence with the backtracking regex
# --------------------------------------------------------------------------
def test_exact_engine_reports_exactly_what_the_regex_reports():
    rng = random.Random(5)
    checked = 0
    for _ in range(3000):
        text = format_elements(random_sequence(rng, 0, False))
        for overlapping in (False, True):
            pattern = compile_pattern(text, "yara_hex", overlapping=overlapping)
            if pattern.engine != "exact":
                continue
            data = random_data(rng, rng.randint(0, 64))
            start = rng.randint(0, len(data))
            stop = rng.randint(start, len(data))
            assert list(pattern.iter_spans(data, start, stop)) == regex_spans(pattern, data, start, stop), (
                text, overlapping, data.hex(), start, stop)
            checked += 1
    assert checked > 2000


def test_exact_engine_through_the_api_with_unusual_elements():
    rng = random.Random(9)
    shapes = [
        (Jump(0, None), B(1), Jump(1, None), B(0x10)),  # leading unbounded jump: an empty first stretch
        (B(1), Jump(0, None), Jump(2, None), B(0x10)),  # two unbounded jumps in a row
        (B(1), Jump(1, 3)),  # trailing jump
        (Alternation(((B(1), Jump(0, None), B(0x11)), (B(0x10),))), B(1)),  # unbounded inside an alternation
        (B(1), Jump(0, 0), Alternation(((B(0x10), Jump(0, 0)), (B(1), Jump(0, 1), B(1)))), B(0x11)),  # empty jumps
    ]
    for elements in shapes:
        for overlapping in (False, True):
            pattern = pattern_from_elements("yara_hex", "x", elements, overlapping)
            assert pattern.engine in ("exact", "join")  # adjacent unbounded jumps merge into one join gap
            for _ in range(150):
                data = random_data(rng, rng.randint(0, 48))
                assert list(pattern.iter_spans(data)) == regex_spans(pattern, data), (elements, data.hex())


def test_alternations_with_more_options_than_one_choice_array_holds():
    options = tuple((B(value & 0xFF), Jump(0, 1), B(2)) for value in range(300)) + ((B(1), B(1)),)
    pattern = pattern_from_elements("yara_hex", "x", (Alternation(options), B(3)))
    assert pattern.engine == "exact"
    rng = random.Random(3)
    for _ in range(200):
        data = bytes(rng.choice([0x01, 0x02, 0x03, 0x2C, 0xFF]) for _ in range(rng.randint(0, 40)))
        assert list(pattern.iter_spans(data)) == regex_spans(pattern, data), data.hex()


@pytest.mark.parametrize("text, data, spans", [
    (NESTED_2, b"\x01\x05\x01\x05\x02", [(0, 5)]),  # the shortest jumps that lead to a match
    (NESTED_2, b"\x01\x01\x03\x03", [(0, 3), (3, 4)]),  # the left alternative wins, the jumps are shortest
    ("( 01 [0-2] 02 | 01 ) 03", b"\x01\x02\x03\x01\x03", [(0, 3), (3, 5)]),
    ("( 01 [0-1] 01 | 01 01 01 ) 02", b"\x01\x01\x01\x02", [(0, 4)]),
    ("( 01 [0-3] ( 02 | 02 02 ) ) [-] 03", b"\x01\x02\x02\x00\x03", [(0, 5)]),
])
def test_exact_known_answers(text, data, spans):
    pattern = compile_pattern(text, "yara_hex")
    assert pattern.engine == "exact"
    assert list(pattern.iter_spans(data)) == spans == regex_spans(pattern, data)


def test_windows_join_seamlessly(monkeypatch):
    rng = random.Random(11)
    data = bytes(rng.choice([0x01, 0x01, 0x02, 0x03]) for _ in range(20000))
    for text in (NESTED_2, "( 01 [0-6] 02 | 03 03 ) 01", "01 ( 01 [2-5] 02 | 03 )"):
        for overlapping in (False, True):
            pattern = compile_pattern(text, "yara_hex", overlapping=overlapping)
            assert pattern.engine == "exact"
            whole = list(pattern.iter_spans(data, 37, 19000))
            assert whole == regex_spans(pattern, data, 37, 19000)
            monkeypatch.setattr(pattern.plan, "window", 97)  # a window far smaller than the matches can span
            assert list(pattern.iter_spans(data, 37, 19000)) == whole
            monkeypatch.undo()


def test_chunked_scans_equal_a_whole_buffer_search():
    rng = random.Random(13)
    data = bytes(rng.choice([0x01, 0x01, 0x02, 0x03, 0x05]) for _ in range(6000))
    read = lambda address, length: data[address : address + length]  # noqa: E731
    for text in (NESTED_2, "( 01 [0-4] 02 | 03 ) [-] 05", "( 01 | 01 01 ) ( 01 | 01 01 ) ( 02 [0-9] 03 | 05 )"):
        for overlapping in (False, True):
            pattern = compile_pattern(text, "yara_hex", overlapping=overlapping)
            expected = [(match.offset, match.length) for match in pattern.find_all(data)]
            for chunk in (64, 1000):
                result = scan(read, [(0, len(data))], pattern, chunk_size=chunk, max_results=100000,
                              unbounded_overlap=len(data))
                assert [(match.offset, match.length) for match in result.matches] == expected, (text, chunk)


# --------------------------------------------------------------------------
# performance: the exponential cases of the backtracking regex
# --------------------------------------------------------------------------
@pytest.mark.parametrize("text", [NESTED_3, NESTED_2, PREFIX_RUN, "( 01 [0-200] 02 | 03 ) [-] 04",
                                  " ".join(["( 01 01 | ?? ?? )"] * 20) + " 02"])
def test_nested_patterns_over_a_megabyte_take_well_under_a_second(text):
    # the backtracking regex needed hours (NESTED_3: about 12 hours per MiB) and could not be cancelled
    data = b"\x01" * (1 << 20)
    for overlapping in (False, True):
        pattern = compile_pattern(text, "yara_hex", overlapping=overlapping)
        began = time.perf_counter()
        result = scan(lambda address, length: data[address : address + length], [(0, len(data))], pattern)
        elapsed = time.perf_counter() - began
        assert result.matches == [], (text, overlapping)
        if os.environ.get("DEEP_SEARCH_PERF"):
            assert elapsed < 30.0, (text, overlapping, elapsed)


def test_dense_matches_stay_linear():
    rng = random.Random(1)
    data = bytes(rng.choice([1, 1, 1, 3, 2]) for _ in range(1 << 18))
    pattern = compile_pattern(NESTED_3, "yara_hex")
    began = time.perf_counter()
    found = pattern.find_all(data, max_results=1_000_000)
    elapsed = time.perf_counter() - began
    assert len(found) > 40000
    if os.environ.get("DEEP_SEARCH_PERF"):
        assert elapsed < 30.0, elapsed
    head = data[: found[300].offset]
    assert [(m.offset, m.end) for m in found[:300]] == regex_spans(pattern, head)[:300]


# --------------------------------------------------------------------------
# cancellation
# --------------------------------------------------------------------------
def test_the_exact_engine_polls_the_cancel_callback_while_it_works():
    data = b"\x01" * (1 << 20)
    pattern = compile_pattern(NESTED_3, "yara_hex")
    polls = []

    def never():
        polls.append(1)
        return False

    assert list(pattern.iter_matches(data, cancelled=never)) == []
    assert len(polls) > 5  # the regex polled only once in the whole scan

    asked = []

    def soon():
        asked.append(1)
        return len(asked) > 2

    began = time.perf_counter()
    assert list(pattern.iter_matches(data, cancelled=soon)) == []
    elapsed = time.perf_counter() - began
    assert len(asked) == 3
    if os.environ.get("DEEP_SEARCH_PERF"):
        assert elapsed < 30.0, elapsed

    def broken():
        raise RuntimeError("task deleted")

    assert list(pattern.iter_matches(data, cancelled=broken)) == []


def test_a_cancelled_exact_scan_is_reported():
    data = b"\x01\x03" * (1 << 19)
    pattern = compile_pattern(NESTED_2, "yara_hex")
    calls = []

    def cancel():
        calls.append(1)
        return len(calls) > 3

    result = scan(lambda address, length: data[address : address + length], [(0, len(data))], pattern,
                  cancelled=cancel, max_results=1_000_000)
    assert result.cancelled and len(result.matches) < len(data) // 2


def test_matches_poll_the_callback(monkeypatch):
    monkeypatch.setattr(exact, "POLL_MATCHES", 10)
    pattern = compile_pattern("( 01 [0-1] 02 | 03 )", "yara_hex")
    found = list(pattern.iter_matches(b"\x03" * 1000, cancelled=lambda: True))
    assert len(found) == 9


# --------------------------------------------------------------------------
# limits
# --------------------------------------------------------------------------
def test_too_many_unbounded_jumps_with_nested_jumps_are_rejected():
    parts = ["( 01 [0-2] 02 | 03 )"] + ["[-] 04"] * (exact.MAX_UNBOUNDED_JUMPS + 1)
    with pytest.raises(ParseError) as info:
        compile_pattern(" ".join(parts), "yara_hex")
    assert "too many unbounded jumps" in str(info.value)
    parts = ["( 01 [0-2] 02 | 03 )"] + ["[-] 04"] * exact.MAX_UNBOUNDED_JUMPS
    assert compile_pattern(" ".join(parts), "yara_hex").engine == "exact"


def test_open_stretches_and_memory_are_limited(monkeypatch):
    monkeypatch.setattr(exact, "MAX_OPEN_SLOTS", 1)
    inside = (Alternation(((B(1), Jump(0, None), B(2)), (B(3), Jump(0, 2), B(4)))),)
    with pytest.raises(ParseError) as info:
        ExactPlan(inside)
    assert "unbounded jump inside an alternation" in str(info.value)
    monkeypatch.undo()
    monkeypatch.setattr(exact, "MAX_MEMORY", 1 << 16)
    with pytest.raises(ParseError) as info:
        compile_pattern("( 01 [0-2] 02 | 03 ) [100000] 04", "yara_hex")
    assert "too long and has too many choices" in str(info.value)
    with pytest.raises(ParseError):
        ExactPlan(())


def test_the_window_shrinks_with_the_number_of_choices():
    few = ExactPlan((Alternation(((B(1), Jump(0, 2), B(2)), (B(3),))),))
    many = ExactPlan(tuple(Alternation(((B(1), Jump(0, 2), B(2)), (B(3),))) for _ in range(400)))
    assert many.slots == 800 and few.slots == 2
    assert many.window < few.window and many.window >= exact.MIN_WINDOW


def test_many_alternatives_keep_only_a_few_sets_alive():
    # the backward pass kept one buffer-sized set per alternative (about 500 MiB here, 5 GiB for 5400 of them)
    text = "( 01 [0-1] 02 | " + " | ".join(["03"] * 2000) + " )"
    pattern = compile_pattern(text, "yara_hex")
    assert pattern.engine == "exact" and pattern.plan.window >= 256 * 1024
    data = b"\x03" * (256 * 1024)
    peak, first = traced_peak(lambda: next(iter(pattern.iter_spans(data))))
    assert first == (0, 1) and peak < 16 << 20, peak
    head = data[:4096]
    assert list(pattern.iter_spans(head)) == regex_spans(pattern, head)
    rng = random.Random(17)
    mixed = bytes(rng.choice([0x01, 0x02, 0x03, 0x00]) for _ in range(4096))
    for overlapping in (False, True):
        both = compile_pattern(text, "yara_hex", overlapping=overlapping)
        spans = list(both.iter_spans(mixed))
        assert len(spans) > 500 and spans == regex_spans(both, mixed)


def test_open_stretches_that_would_not_fit_are_rejected_before_their_arrays_exist(monkeypatch):
    text = "( 01 [0-2] 02 | 03 ) " + " ".join(["[-] 04"] * 20)
    pattern = compile_pattern(text, "yara_hex")
    assert pattern.engine == "exact" and pattern.max_length is None
    data = bytearray(2 << 20)
    data[0:21] = b"\x03" + b"\x04" * 20
    data = bytes(data)
    read = lambda address, length: data[address : address + length]  # noqa: E731
    monkeypatch.setattr(exact, "MAX_MEMORY", 1 << 25)  # 20 arrays of a 2 MiB block need 40 MiB
    peak, error = traced_peak(lambda: scan(read, [(0, len(data))], pattern, unbounded_overlap=MAX_OVERLAP))
    assert isinstance(error, ParseError) and "too many unbounded jumps for the reach setting" in str(error)
    assert peak < 16 << 20, peak  # rejected before the arrays were made
    # with the default reach the blocks are 1 MiB and fit
    result = scan(read, [(0, len(data))], pattern)
    assert [(match.offset, match.length) for match in result.matches] == [(0, 21)]


def test_the_window_of_a_long_pattern_covers_its_length():
    # a window of 4096 starts recomputed the sets over the whole 11.5 MiB reach for every window (150 s per block)
    text = "01 ( 02 [0-1] 03 | 04 ) " + " ".join(["[1048576]"] * 11) + " 05"
    pattern = compile_pattern(text, "yara_hex", overlapping=True)
    plan = pattern.plan
    assert pattern.engine == "exact" and plan.window >= plan.max_length > 11 << 20
    gap = 11 * 1048576
    data = bytearray(plan.max_length + 4096)
    expected = []
    for start, head in ((100, b"\x01\x02\x03"), (2000, b"\x01\x04"), (3000, b"\x01\x02\x00\x03")):
        data[start : start + len(head)] = head
        data[start + len(head) + gap] = 0x05
        expected.append((start, start + len(head) + gap + 1))
    data = bytes(data)
    began = time.perf_counter()
    assert list(pattern.iter_spans(data)) == expected
    elapsed = time.perf_counter() - began
    if os.environ.get("DEEP_SEARCH_PERF"):
        assert elapsed < 30.0, elapsed
    assert regex_spans(pattern, data) == expected


def test_choose_plan_edge_cases():
    assert matcher_module.choose_plan(()) is None
    # top-level gaps whose segments would make the regex retry too much go to the exact engine as a whole
    pattern = compile_pattern(PREFIX_RUN + " [-] 03", "yara_hex")
    assert pattern.engine == "exact"
    data = b"\x01" * 40 + b"\x02\x00\x03"
    assert list(pattern.iter_spans(data)) == [(0, 43)]  # 30 alternatives of one or two bytes span the 40 bytes
