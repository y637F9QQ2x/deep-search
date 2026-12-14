from __future__ import annotations

import re
import threading

import pytest

from deep_search.core.elements import Alternation, ByteMatch, Jump
from deep_search.core.errors import CompileCancelled, ParseError
from deep_search.core.matcher import MAX_KEPT_BYTES, Match, Pattern, byte_class, compile_elements, compile_regex
from deep_search.core.pattern import compile_pattern

B = ByteMatch


def raw_pattern(source, overlapping=False):
    """A Pattern around an arbitrary regex (bypassing compile_pattern's checks)."""
    return Pattern("regex", "", re.compile(source, re.DOTALL), 0, None, "", None, overlapping)


def test_match_properties():
    match = Match(0x10, 4, b"MZ\x90\x00")
    assert match.end == 0x14 and match.complete
    assert not Match(0, 5000, b"x" * MAX_KEPT_BYTES).complete
    assert match == Match(0x10, 4, b"MZ\x90\x00") and hash(match) == hash(Match(0x10, 4, b"MZ\x90\x00"))


@pytest.mark.parametrize(
    "values, regex",
    [
        ([0x41], b"\\x41"),
        (range(256), b"."),
        ([0x41, 0x42], b"[\\x41\\x42]"),
        ([0x41, 0x42, 0x43], b"[\\x41-\\x43]"),
        ([0x10, 0x20, 0x30], b"[\\x10\\x20\\x30]"),
        ([0x43, 0x41, 0x42, 0x41], b"[\\x41-\\x43]"),
        (list(range(1, 256)), b"[^\\x00]"),
        ([v for v in range(256) if v not in (0x0A, 0x0D)], b"[^\\x0a\\x0d]"),
        ([0x5D, 0x5C, 0x5E, 0x2D], b"[\\x2d\\x5c-\\x5e]"),
    ],
)
def test_byte_class(values, regex):
    assert byte_class(list(values)) == regex
    compiled = re.compile(regex, re.DOTALL)
    accepted = set(values)
    assert {value for value in range(256) if compiled.fullmatch(bytes([value]))} == accepted


def test_byte_class_rejects_empty_sets():
    with pytest.raises(ParseError):
        byte_class([])
    with pytest.raises(ParseError):
        byte_class([300, -1, "x"])


def test_compile_elements():
    elements = (B(0x4D), B(0, 0), B(0, 0), B(0x50, 0xF0), Jump(1, 3), Alternation(((B(1), B(2)), (B(3),))), B(0, 0))
    assert compile_elements(elements) == b"\\x4d.{2}[\\x50-\\x5f].{1,3}?(?:\\x01\\x02|\\x03)."
    assert compile_elements(()) == b""
    assert compile_elements((Jump(2, 2),)) == b".{2}"
    with pytest.raises(ParseError):
        compile_elements((B(1), "junk"))


def test_compile_regex_reports_parse_errors():
    with pytest.raises(ParseError) as info:
        compile_regex(b"ab(", 0)
    assert info.value.position == 2
    with pytest.raises(ParseError):
        compile_regex(b"a{99999999999999999999}", 0)
    with pytest.raises(ParseError):
        compile_regex(b"(?P<1>a)", 0)
    assert compile_regex(b"ab", re.DOTALL).pattern == b"ab"


def test_compile_regex_converts_unexpected_exceptions(monkeypatch):
    import deep_search.core.matcher as matcher

    def explode(source, flags):
        raise RecursionError("maximum recursion depth exceeded")

    monkeypatch.setattr(matcher.re, "compile", explode)
    with pytest.raises(ParseError) as info:
        compile_regex(b"a", 0)
    assert "rejected" in str(info.value)


def test_a_cancellable_regex_compile_returns_as_soon_as_it_is_cancelled(monkeypatch):
    import deep_search.core.matcher as matcher

    release = threading.Event()
    real = matcher._compile_regex

    def slow(source, flags):  # re.compile of a long text string's XOR forms takes seconds and cannot be interrupted
        release.wait(60)
        return real(source, flags)

    monkeypatch.setattr(matcher, "_compile_regex", slow)
    polls = []

    def cancelled():
        polls.append(1)
        return len(polls) > 3

    try:
        with pytest.raises(CompileCancelled):
            compile_regex(b"ab", 0, cancelled)  # without the poll this waits for the release
        assert len(polls) == 4
    finally:
        release.set()
    # not cancelled: the regex and the errors are those of the plain compile
    assert compile_regex(b"ab", re.DOTALL, lambda: False).pattern == b"ab"
    with pytest.raises(ParseError) as info:
        compile_regex(b"ab(", 0, lambda: False)
    assert info.value.position == 2
    with pytest.raises(CompileCancelled):
        compile_regex(b"ab", 0, lambda: True)  # asked before the compile starts


def test_a_cancellable_regex_compile_runs_inline_when_no_thread_can_start(monkeypatch):
    import deep_search.core.matcher as matcher

    class NoThread:
        def __init__(self, *args, **kwargs):
            pass

        def start(self):
            raise RuntimeError("can't start new thread")

    monkeypatch.setattr(matcher.threading, "Thread", NoThread)
    assert compile_regex(b"ab", 0, lambda: False).pattern == b"ab"


def test_find_all_offsets_bytes_and_base():
    pattern = compile_pattern("4D 5A", "hex")
    data = b"xMZyyMZ"
    assert pattern.find_all(data) == [Match(1, 2, b"MZ"), Match(5, 2, b"MZ")]
    assert [m.offset for m in pattern.find_all(data, base=0x1000)] == [0x1001, 0x1005]
    assert pattern.find_all(bytearray(data)) == pattern.find_all(data)
    assert pattern.find_all(memoryview(data)) == pattern.find_all(data)
    assert pattern.find_all(data, max_results=1) == [Match(1, 2, b"MZ")]
    assert pattern.find_all(b"") == []


def test_find_all_argument_checks():
    pattern = compile_pattern("4D", "hex")
    with pytest.raises(TypeError):
        pattern.find_all("MZ")
    with pytest.raises(TypeError):
        pattern.find_all(b"M", base=1.0)
    for bad in (0, -1, True, 1.5):
        with pytest.raises(ValueError):
            pattern.find_all(b"M", max_results=bad)


def test_overlapping_and_non_overlapping():
    data = b"\x90" * 5
    assert [m.offset for m in compile_pattern("90 90", "hex").find_all(data)] == [0, 2]
    assert [m.offset for m in compile_pattern("90 90", "hex", overlapping=True).find_all(data)] == [0, 1, 2, 3]
    aaa = compile_pattern("aa", "string", overlapping=True)
    assert [m.offset for m in aaa.find_all(b"aaab aa")] == [0, 1, 5]


def test_overlapping_reports_the_match_at_every_start():
    pattern = compile_pattern("01 [0-3] 02", "yara_hex", overlapping=True)
    data = bytes.fromhex("01 01 01 02")
    assert [(m.offset, m.length) for m in pattern.find_all(data)] == [(0, 4), (1, 3), (2, 2)]


def test_matched_bytes_are_capped():
    pattern = compile_pattern("A{5000}", "regex")
    match = pattern.find_all(b"A" * 5000)[0]
    assert match.length == 5000 and len(match.matched_bytes) == MAX_KEPT_BYTES and not match.complete


def test_iter_spans_window():
    pattern = compile_pattern("4D", "hex")
    data = b"M.M.M.M"
    assert list(pattern.iter_spans(data)) == [(0, 1), (2, 3), (4, 5), (6, 7)]
    assert list(pattern.iter_spans(data, 1, 5)) == [(2, 3), (4, 5)]
    assert list(pattern.iter_spans(data, -5, 100)) == list(pattern.iter_spans(data))
    assert list(pattern.iter_spans(data, 5, 5)) == []
    assert list(pattern.iter_spans(data, 6, 2)) == []
    overlapping = compile_pattern("4D", "hex", overlapping=True)
    assert list(overlapping.iter_spans(data, 1, 5)) == [(2, 3), (4, 5)]
    assert list(overlapping.iter_spans(b"....", 0, 4)) == []
    # a match that starts past the stop ends the iteration
    assert list(overlapping.iter_spans(b"..M", 0, 2)) == []


def test_empty_matches_are_never_reported():
    pattern = raw_pattern(b"a*")
    assert [(m.offset, m.length) for m in pattern.find_all(b"baab")] == [(1, 2)]
    overlapping = raw_pattern(b"a*", overlapping=True)
    assert [(m.offset, m.length) for m in overlapping.find_all(b"baab")] == [(1, 2), (2, 1)]


def test_pattern_properties():
    pattern = compile_pattern("4D [2-] 5A", "yara_hex")
    assert not pattern.bounded and pattern.regex_source == b"\\x4d.{2,}?\\x5a"
    assert compile_pattern("4D", "hex").bounded
