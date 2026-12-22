"""The linear-time matching of patterns with top-level jumps, and the other matcher extras."""

from __future__ import annotations

import os
import random
import time

import pytest

import deep_search.core.matcher as matcher_module
from deep_search.core.elements import Alternation, ByteMatch, Jump, format_elements
from deep_search.core.errors import ParseError
from deep_search.core.matcher import Match, _JoinPlan, _Program, first_bytes
from deep_search.core.pattern import compile_pattern, pattern_from_elements
from deep_search.core.scanner import scan

B = ByteMatch


def random_byte(rng):
    mask = rng.choice([0xFF, 0xFF, 0xF0, 0x0F, 0x00])
    value = rng.choice([0x00, 0x01, 0x10, 0x11]) & mask
    negated = mask != 0 and rng.random() < 0.15
    return ByteMatch(value, mask, negated)


def random_sequence(rng, depth, inside):
    """A YARA-valid sequence with jumps (unbounded ones at the top level) and variable-length alternations."""
    items = [random_item(rng, depth, inside, allow_jump=False)]
    for _ in range(rng.randint(0, 4)):
        items.append(random_item(rng, depth, inside, allow_jump=True))
    if isinstance(items[-1], Jump):
        items.append(random_byte(rng))
    return tuple(items)


def random_item(rng, depth, inside, allow_jump):
    roll = rng.random()
    if allow_jump and roll < 0.3:
        low = rng.randint(0, 3)
        if not inside and rng.random() < 0.3:
            return Jump(low, None)
        high = low + rng.randint(0, 3)
        return Jump(low, high) if (low, high) != (0, 0) or rng.random() < 0.5 else Jump(1, 1)
    if depth < 3 and roll < 0.5:
        return Alternation(tuple(random_sequence(rng, depth + 1, True) for _ in range(rng.randint(1, 3))))
    return random_byte(rng)


def regex_spans(pattern, data, start=0, stop=None):
    """What the backtracking regex reports (the reference the plan must reproduce exactly)."""
    stop = len(data) if stop is None else stop
    return [(begin, end) for begin, end, _groups in pattern._regex_matches(data, start, stop, None)]


# --------------------------------------------------------------------------
# when the plan is used
# --------------------------------------------------------------------------
def test_plan_is_used_only_for_variable_top_level_jumps():
    assert compile_pattern("01 [-] 02", "yara_hex").uses_join
    assert compile_pattern("01 [2-4] 02", "yara_hex").uses_join
    assert not compile_pattern("01 [4] 02", "yara_hex").uses_join  # a fixed jump is a run of wildcards
    assert not compile_pattern("01 ( 02 [1-3] 03 | 04 ) 05", "yara_hex").uses_join  # jumps inside groups only
    assert not compile_pattern("4D 5A ?? 00", "hex").uses_join
    assert not compile_pattern("abc", "string").uses_join
    assert not compile_pattern("a.*b", "regex").uses_join


def test_plan_build_edge_cases():
    # adjacent jumps merge; a merged fixed jump stays inside its segment
    plan = _JoinPlan.build((B(1), Jump(1, 2), Jump(0, None), B(2)))
    assert plan is not None and plan.gaps == [(1, None)]
    assert _JoinPlan.build((B(1), Jump(2, 2), Jump(3, 3), B(2))) is None
    # leading or trailing jumps (only possible through the API) use the plain regex
    assert _JoinPlan.build((Jump(1, 3), B(1))) is None
    assert _JoinPlan.build((B(1), Jump(1, 3))) is None
    assert _JoinPlan.build(()) is None
    # an unbounded jump inside an alternation (API only) cannot be enumerated per segment
    inner = Alternation(((B(1), Jump(0, None), B(2)),))
    assert _JoinPlan.build((inner, Jump(0, 4), B(3))) is None
    # too many segments fall back to the regex
    many = []
    for _ in range(matcher_module.MAX_JOIN_SEGMENTS + 1):
        many += [B(1), Jump(0, 1)]
    assert _JoinPlan.build(tuple(many + [B(2)])) is None


def test_program_rejects_unbounded_jumps():
    with pytest.raises(ParseError):
        _Program((B(1), Jump(0, None)))


def test_program_reports_ends_in_backtracking_order():
    # ( 01 | 01 01 ) [0-1] 02 : ends are tried alternative by alternative, then jump length by length
    program = _Program((Alternation(((B(1),), (B(1), B(1)))), Jump(0, 1), B(2)))
    assert program.ends(b"\x01\x01\x02\x02", 0) == [3, 4]
    assert program.ends(b"\x01\x02", 0) == [2]
    assert program.ends(b"\x03", 0) == []
    nested = _Program((Alternation(((Alternation(((B(1),), (B(1), B(1)))), B(1)), (B(1),))),))
    assert nested.ends(b"\x01\x01\x01", 0) == [2, 3, 1]


# --------------------------------------------------------------------------
# exact equivalence with the backtracking regex
# --------------------------------------------------------------------------
def test_plan_reports_exactly_what_the_regex_reports():
    rng = random.Random(2024)
    checked = 0
    for _ in range(4000):
        elements = random_sequence(rng, 0, False)
        text = format_elements(elements)
        for overlapping in (False, True):
            pattern = compile_pattern(text, "yara_hex", overlapping=overlapping)
            if not pattern.uses_join:
                continue
            data = bytes(rng.choice([0x00, 0x01, 0x10, 0x11, 0xFF]) for _ in range(rng.randint(0, 48)))
            start = rng.randint(0, len(data))
            stop = rng.randint(start, len(data))
            assert list(pattern.iter_spans(data, start, stop)) == regex_spans(pattern, data, start, stop), (
                text, overlapping, data.hex(), start, stop)
            checked += 1
    assert checked > 1000


@pytest.mark.parametrize(
    "text, data, spans",
    [
        ("01 [0-4] 02", b"\x01\x02\x02", [(0, 2)]),  # the shortest jump wins
        ("01 [-] 02 [-] 03", b"\x01\x02\x01\x02\x03", [(0, 5)]),
        ("01 [1-2] 02", b"\x01\x01\x01\x02", [(0, 4)]),
        ("( 01 | 01 01 ) [0-1] 02 03", b"\x01\x01\x02\x03", [(0, 4)]),  # backtracks into the alternation
        ("( 01 01 | 01 ) [0-1] 02", b"\x01\x01\x02", [(0, 3)]),
        ("01 [2-] 02", b"\x01\x02\x00\x02\x02", [(0, 4)]),
        ("01 [0-1] 01", b"\x01\x01\x01\x01", [(0, 2), (2, 4)]),
    ],
)
def test_plan_known_answers(text, data, spans):
    pattern = compile_pattern(text, "yara_hex")
    assert pattern.uses_join
    assert list(pattern.iter_spans(data)) == spans == regex_spans(pattern, data)


def test_plan_skips_hits_that_cannot_reach_the_next_segment():
    data = bytearray(b"\x01" * 5000)
    for position in range(999, 5000, 1000):
        data[position] = 0x02
    pattern = compile_pattern("01 [0-10] 02", "yara_hex")
    assert list(pattern.iter_spans(bytes(data))) == [(988, 1000), (1988, 2000), (2988, 3000), (3988, 4000),
                                                     (4988, 5000)]
    assert list(pattern.iter_spans(bytes(data))) == regex_spans(pattern, bytes(data))


# --------------------------------------------------------------------------
# performance: the quadratic cases of the backtracking regex
# --------------------------------------------------------------------------
@pytest.mark.parametrize("text", ["01 [-] 02", "01 [0-1048576] 02", "01 [-] 01 [-] 02", "01 [1-3] 01 [-] 02",
                                  "( 01 | 01 01 ) [-] 02"])
def test_jump_over_a_megabyte_of_repeats_is_linear(text):
    data = b"\x01" * (1 << 20)
    for overlapping in (False, True):
        pattern = compile_pattern(text, "yara_hex", overlapping=overlapping)
        began = time.perf_counter()
        result = scan(lambda address, length: data[address : address + length], [(0, len(data))], pattern)
        elapsed = time.perf_counter() - began
        assert result.matches == [], (text, overlapping)
        if os.environ.get("DEEP_SEARCH_PERF"):
            assert elapsed < 30.0, (text, overlapping, elapsed)


def test_realistic_padding_patterns_are_fast():
    zeros = b"\x00" * (1 << 20)
    int3 = b"\xcc" * (1 << 20)
    began = time.perf_counter()
    assert compile_pattern("00 00 [-] DE AD", "yara_hex").find_all(zeros) == []
    assert compile_pattern("CC [0-4096] C3", "yara_hex").find_all(int3) == []
    elapsed = time.perf_counter() - began
    if os.environ.get("DEEP_SEARCH_PERF"):
        assert elapsed < 30.0, elapsed


# --------------------------------------------------------------------------
# cancellation inside one buffer
# --------------------------------------------------------------------------
def test_plan_search_can_be_cancelled(monkeypatch):
    monkeypatch.setattr(matcher_module, "CANCEL_INTERVAL", 4)
    data = b"\x01\x02" * 2000
    pattern = compile_pattern("01 [0-1] 02", "yara_hex")
    polls = []

    def cancelled():
        polls.append(1)
        return len(polls) > 3

    found = list(pattern.iter_matches(data, cancelled=cancelled))
    assert 0 < len(found) < 2000 and len(polls) == 4

    def broken():
        raise RuntimeError("task deleted")

    assert list(pattern.iter_matches(data, cancelled=broken)) == []


def test_regex_search_can_be_cancelled_between_matches():
    data = b"A" * 5000
    for overlapping in (False, True):
        pattern = compile_pattern("A", "regex", overlapping=overlapping)
        found = list(pattern.iter_matches(data, cancelled=lambda: True))
        assert len(found) == 255  # the callback is polled every 256 matches

        def broken():
            raise RuntimeError("gone")

        assert len(list(pattern.iter_matches(data, cancelled=broken))) == 255


# --------------------------------------------------------------------------
# anchors, groups and helpers
# --------------------------------------------------------------------------
def test_anchored_regexes_skip_buffers_away_from_the_range_ends():
    start = compile_pattern("^MZ", "regex")
    assert list(start.iter_spans(b"MZ")) == [(0, 2)]
    assert list(start.iter_matches(b"MZ", at_start=False)) == []
    end = compile_pattern(r"MZ\Z", "regex")
    assert list(end.iter_matches(b"xMZ", at_end=False)) == []
    assert list(end.iter_matches(b"xMZ")) == [(1, 3, ())]


def test_find_all_keeps_group_spans():
    pattern = compile_pattern(rb"(\x01)(\x02)?".decode("latin-1"), "regex")
    assert pattern.find_all(b"\x01\x02\x01") == [Match(0, 2, b"\x01\x02", ((0, 1), (1, 2))),
                                                 Match(2, 1, b"\x01", ((0, 1), None))]


def test_first_bytes():
    assert first_bytes((B(0x41),)) == frozenset({0x41})
    assert first_bytes((Alternation(((B(1),), (B(2), B(3)))),)) == frozenset({1, 2})
    assert first_bytes((Jump(1, 2), B(1))) == frozenset(range(256))
    assert first_bytes(()) == frozenset(range(256))


def test_pattern_from_elements_with_variants():
    pattern = pattern_from_elements("string", "x", (Alternation(((B(1),), (B(2),))),),
                                    variants=[("one", (B(1),)), ("two", (B(2),))])
    assert [variant.label for variant in pattern.variants] == ["one", "two"]
    assert pattern.variant_of(Match(0, 1, b"\x02")) == "two"
