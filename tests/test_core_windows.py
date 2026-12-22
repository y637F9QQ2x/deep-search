"""Regex searches split into windows of start positions (for cancelling) and the slow-regex warning."""

from __future__ import annotations

import os
import random
import re
import sys
import time

import pytest

import deep_search.core.matcher as matcher_module
from deep_search.core.matcher import windowed_search
from deep_search.core.pattern import compile_pattern, slow_regex_warning


ATOMIC = [r"(?>[a-z]+)\x00"] if sys.version_info >= (3, 11) else []  # atomic groups need Python 3.11


def finditer_spans(pattern, data):
    """The unwindowed reference: one finditer call (non-overlapping) or repeated searches (overlapping)."""
    if not pattern.overlapping:
        return [found.span() for found in pattern.regex.finditer(data)]
    spans, position = [], 0
    while True:
        found = pattern.regex.search(data, position)
        if found is None:
            return spans
        spans.append(found.span())
        position = found.start() + 1


# --------------------------------------------------------------------------
# which patterns are windowed
# --------------------------------------------------------------------------
@pytest.mark.parametrize("text, kind, windowed", [
    ("4D 5A ?? 00", "hex", True),
    ("abc", "string", True),
    (r"MZ.{58}PE", "regex", True),
    (r"[\x20-\x7e]{8,256}\x00", "regex", True),
    (r"(?<=\x00)MZ", "regex", True),  # lookbehind looks back, not past the window
    (r"\bMZ\b", "regex", True),  # a word boundary looks one byte ahead, inside the reach
    (r"[\x20-\x7e]{8,}\x00", "regex", False),  # no maximum length
    (r"MZ$", "regex", False),
    (r"(MZ\Z|PE)", "regex", False),
    (r"MZ(?=PE)", "regex", False),
    (r"MZ(?!PE)", "regex", False),
])
def test_which_patterns_are_windowed(text, kind, windowed):
    pattern = compile_pattern(text, kind)
    assert pattern.windowed is windowed


def test_windows_give_the_same_matches(monkeypatch):
    monkeypatch.setattr(matcher_module, "SEARCH_WINDOW", 7)
    rng = random.Random(4)
    data = bytes(rng.choice(b"MZPE\x00 ab") for _ in range(4000))
    for text, kind in ((r"MZ.{0,9}PE", "regex"), (r"(?<=\x00)[a-z]{1,4}", "regex"), (r"\bab\b", "regex"),
                       ("4D 5A", "hex"), ("( 4D | 50 45 ) 00", "yara_hex"), ("ab", "string")):
        for overlapping in (False, True):
            pattern = compile_pattern(text, kind, overlapping=overlapping)
            assert pattern.windowed
            spans = list(pattern.iter_spans(data))
            assert spans and spans == finditer_spans(pattern, data), (text, overlapping)
            if overlapping:  # every start position is reported, so a sub-range is a filter of the whole
                expected = [span for span in spans if 100 <= span[0] < 3000]
            else:
                expected = [found.span() for found in pattern.regex.finditer(data, 100) if found.start() < 3000]
            assert list(pattern.iter_spans(data, 100, 3000)) == expected, (text, overlapping)


def test_windowed_search_helper():
    regex = re.compile(rb"ab", re.DOTALL)
    polls = []
    data = b"x" * 300 + b"ab"
    found = windowed_search(regex, data, 0, len(data), 2, lambda: polls.append(1))
    assert found.span() == (300, 302) and len(polls) == 0  # one window holds everything
    assert windowed_search(regex, data, 0, 300, 2, lambda: None) is None  # the match begins at the stop
    assert windowed_search(regex, data, 0, 301, None, lambda: None).span() == (300, 302)
    assert windowed_search(regex, data, 0, 300, None, lambda: None) is None
    assert windowed_search(regex, data, 5, 5, 2, lambda: None) is None


def test_windows_poll_the_cancel_callback(monkeypatch):
    monkeypatch.setattr(matcher_module, "SEARCH_WINDOW", 1000)
    data = b"\x20" * 100000  # a long printable run without a NUL: no match at all
    pattern = compile_pattern(r"[\x20-\x7e]{8,256}\x00", "regex")
    polls = []

    def cancel():
        polls.append(1)
        return len(polls) >= 5

    assert list(pattern.iter_matches(data, cancelled=cancel)) == []
    assert len(polls) == 5  # stopped after five windows instead of searching the whole buffer


def test_windows_of_a_regex_with_a_long_reach_cover_that_reach():
    # 64 KiB windows each searched up to the 8 MB reach again: 128 calls over 8 MiB (57 times one finditer)
    pattern = compile_pattern(r"[\x01\x03]\x05.{0,8000000}\x02", "regex")
    assert pattern.windowed and pattern.max_length == 8000003
    data = bytearray(8 << 20)
    data[5 << 20 : (5 << 20) + 2] = b"\x01\x05"
    data[(5 << 20) + 100] = 0x02
    data = bytes(data)
    polls = []

    def never():
        polls.append(1)
        return False

    began = time.perf_counter()
    spans = [(begin, end) for begin, end, _groups in pattern.iter_matches(data, cancelled=never)]
    elapsed = time.perf_counter() - began
    assert spans == finditer_spans(pattern, data) == [(5 << 20, (5 << 20) + 101)]
    assert len(polls) <= 4, len(polls)
    if os.environ.get("DEEP_SEARCH_PERF"):
        assert elapsed < 30.0, (len(polls), elapsed)


def test_a_bounded_repeat_stays_fast_where_an_unbounded_one_is_slow():
    data = b"\x20" * 200000
    began = time.perf_counter()
    assert compile_pattern(r"[\x20-\x7e]{8,256}\x00", "regex").find_all(data) == []
    elapsed = time.perf_counter() - began
    if os.environ.get("DEEP_SEARCH_PERF"):
        assert elapsed < 30.0, elapsed


def test_join_segments_are_searched_in_windows(monkeypatch):
    monkeypatch.setattr(matcher_module, "SEARCH_WINDOW", 64)
    monkeypatch.setattr(matcher_module, "CANCEL_INTERVAL", 1 << 30)  # only the window polls remain
    data = b"\x00" * 10000 + b"\x01\x05\x02"
    pattern = compile_pattern("01 [0-4] 02", "yara_hex")
    assert pattern.uses_join
    assert list(pattern.iter_spans(data)) == [(10000, 10003)]
    polls = []

    def cancel():
        polls.append(1)
        return len(polls) >= 3

    assert list(pattern.iter_matches(data, cancelled=cancel)) == []
    assert len(polls) == 3


# --------------------------------------------------------------------------
# the slow-regex warning
# --------------------------------------------------------------------------
@pytest.mark.parametrize("text", [r"[\x20-\x7e]{8,}\x00", r".*PE", r"MZ.+?PE", r"(?:ab+)c", r"[a-z]+$", r"(a|b+)+",
                                  r"x(?=[a-z]*q)", r"(?:[a-z]+)\x00"] + ATOMIC)
def test_slow_regexes_are_flagged(text):
    warning = slow_regex_warning(text)
    assert warning and "{8,256}" in warning and "followed by more pattern" in warning


@pytest.mark.parametrize("text", [r"[\x20-\x7e]{8,256}\x00", r"MZ.{58}PE", r"[\x20-\x7e]{4,}", r"MZ", r"a*"])
def test_linear_regexes_are_not_flagged(text):
    assert slow_regex_warning(text) is None


def test_overlapping_mode_flags_any_unbounded_repeat():
    warning = slow_regex_warning(r"[\x20-\x7e]{4,}", overlapping=True)
    assert warning and "followed by more pattern" not in warning
    assert slow_regex_warning(r"[\x20-\x7e]{4,64}", overlapping=True) is None


def test_the_warning_ignores_what_it_cannot_parse(monkeypatch):
    assert slow_regex_warning("(") is None
    assert slow_regex_warning(3) is None
    assert slow_regex_warning("\u0100+x") is None  # not latin-1: the form rejects it anyway
    import deep_search.core.pattern as pattern_module

    monkeypatch.setattr(pattern_module, "_parser_module", lambda: None)
    assert slow_regex_warning(r".*PE") is None
    assert compile_pattern(r"MZ.{4}", "regex").end_sensitive  # without the parser nothing is assumed


def test_join_windows_without_a_cancel_callback(monkeypatch):
    monkeypatch.setattr(matcher_module, "SEARCH_WINDOW", 64)
    data = b"\x00" * 1000 + b"\x01\x02"
    assert list(compile_pattern("01 [0-4] 02", "yara_hex").iter_spans(data)) == [(1000, 1002)]


def test_conditional_groups_and_deep_trees_are_inspected():
    import deep_search.core.pattern as pattern_module

    assert slow_regex_warning(r"(a)?(?(1)b+c|d)") is not None
    assert slow_regex_warning(r"(a)?(?(1)b{1,4}c)") is None
    assert compile_pattern(r"(a)?(?(1)b\Z|c)", "regex").end_sensitive
    parser = pattern_module._parser_module()
    # past the depth guard nothing more is inspected: assume the worst for windows, nothing for warnings
    assert pattern_module._end_sensitive_items(parser, [], depth=10 ** 6)
    assert not pattern_module._unbounded_items(parser, [], False, False, depth=10 ** 6)
