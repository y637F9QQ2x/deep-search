"""The delta engine for many fixed strings of one length (the XOR forms of a text string)."""

from __future__ import annotations

import os
import random
import time
from pathlib import Path

import pytest

import deep_search.core.delta as delta_module
from deep_search.core.delta import DeltaPlan, delta_of
from deep_search.core.elements import Alternation, ByteMatch, Jump
from deep_search.core.pattern import compile_pattern, pattern_from_elements
from deep_search.core.scanner import chunked_scan


def B(value):
    return ByteMatch(value)


def literal(data):
    return tuple(B(value) for value in data)


def reference_spans(regex, data, overlapping, start=0, stop=None):
    """What the backtracking regex reports for matches beginning in [start, stop)."""
    stop = len(data) if stop is None else stop
    spans, position = [], start
    while position < stop:
        found = regex.search(data, position)
        if found is None or found.start() >= stop:
            break
        spans.append(found.span())
        position = found.start() + 1 if overlapping else max(found.end(), found.start() + 1)
    return spans


def brute_force(strings, data, overlapping):
    """Every leftmost start where one of ``strings`` (all of one length) occurs."""
    length = len(next(iter(strings)))
    spans, position = [], 0
    while position + length <= len(data):
        if data[position : position + length] in strings:
            spans.append((position, position + length))
            position += 1 if overlapping else length
        else:
            position += 1
    return spans


def plan_spans(pattern, data, start=0, stop=None):
    return list(pattern.iter_spans(data, start, stop))


# --------------------------------------------------------------------------
# building
# --------------------------------------------------------------------------
def test_delta_of():
    assert delta_of(b"") == b"" and delta_of(b"A") == b""
    assert delta_of(b"\x01\x03\x07") == b"\x02\x04"
    data = bytes(range(256)) * 3
    assert delta_of(data) == bytes(a ^ b for a, b in zip(data, data[1:]))
    assert delta_of(b"\x00\x00\xff") == b"\x00\xff"  # leading zero bytes are kept


def test_xor_forms_of_a_text_use_the_delta_engine():
    pattern = compile_pattern("secret", "string", variant="xor")
    assert pattern.engine == "delta" and isinstance(pattern.plan, DeltaPlan)
    assert pattern.plan.length == 6 and len(pattern.plan.groups) == 1
    assert compile_pattern("secret", "string", variant="xor", xor_keys="0x20-0x40", null_terminated=True).engine \
        == "delta"
    # several encodings of one length share the engine, one delta group per encoding
    both = compile_pattern("secret", "string", variant="xor", encoding="utf16le+utf16be")
    assert both.engine == "delta" and len(both.plan.groups) == 2


@pytest.mark.parametrize("kwargs", [
    {"ignore_case": True},  # case variants are not fixed bytes
    {"xor_keys": "1-3"},  # too few forms: the regex is quick
    {"encoding": "ascii+utf16le"},  # forms of different lengths
])
def test_other_xor_searches_keep_their_engine(kwargs):
    assert compile_pattern("secret", "string", variant="xor", **kwargs).engine != "delta"


def test_readme_states_when_the_delta_engine_applies():
    # the README's Limitations bullet names these conditions; keep it and the engine choice in step
    assert compile_pattern("1234", "string", variant="xor", ignore_case=True).engine == "delta"  # no cased letters
    assert compile_pattern("abcd", "string", variant="xor", ignore_case=True).engine != "delta"
    assert compile_pattern("abcd", "string", variant="xor", xor_keys="1-7").engine != "delta"  # 7 forms
    assert compile_pattern("abcd", "string", variant="xor", xor_keys="1-8").engine == "delta"
    assert compile_pattern("abcd", "string", variant="xor", xor_keys="1-4",
                           encoding="utf16le+utf16be").engine == "delta"  # 4 keys x 2 encodings = 8 forms
    readme = " ".join((Path(__file__).resolve().parents[1] / "README.md").read_text(encoding="utf-8").split())
    assert "8 or more XOR forms" in readme
    assert "case-sensitive or the text has no letters that change with case" in readme
    # the fallback example counts forms, not keys: 4 keys in two encodings already use the delta engine
    assert "fewer than 8 XOR forms" in readme
    assert "fewer than 8 keys" not in readme


def test_build_rejects_what_it_cannot_match():
    options = tuple(literal(bytes([key, key ^ 1])) for key in range(10))
    assert DeltaPlan.build((Alternation(options),)) is not None
    assert DeltaPlan.build((Alternation(options), B(1))) is None  # more than the alternation
    assert DeltaPlan.build((B(1),)) is None
    assert DeltaPlan.build((Alternation(options[: delta_module.MIN_OPTIONS - 1]),)) is None
    assert DeltaPlan.build((Alternation(tuple(literal(bytes([key])) for key in range(10))),)) is None  # one byte
    assert DeltaPlan.build((Alternation(options + (literal(b"abc"),)),)) is None  # lengths differ
    assert DeltaPlan.build((Alternation(options + ((B(1), ByteMatch(0x40, 0xF0)),)),)) is None  # a nibble mask
    assert DeltaPlan.build((Alternation(options + ((B(1), ByteMatch(2, negated=True)),)),)) is None
    assert DeltaPlan.build((Alternation(options + ((B(1), Jump(1, 1)),)),)) is None
    many = tuple(literal(bytes([0, value])) for value in range(delta_module.MAX_DELTAS + 1))
    assert DeltaPlan.build((Alternation(many),)) is None  # too many distinct deltas
    assert DeltaPlan.build((Alternation(many[: delta_module.MAX_DELTAS]),)) is not None


# --------------------------------------------------------------------------
# same matches as the regex
# --------------------------------------------------------------------------
def test_known_xor_matches():
    data = b"..." + bytes(c ^ 0x37 for c in b"secret") + b"secret" + bytes(c ^ 0xFF for c in b"secret") + b".."
    pattern = compile_pattern("secret", "string", variant="xor")
    matches = pattern.find_all(data, base=0x1000)
    assert [(m.offset, m.length, pattern.variant_of(m)) for m in matches] == [
        (0x1003, 6, "xor 0x37"), (0x100F, 6, "xor 0xff")]  # key 0 is not in 1-255
    with_zero = compile_pattern("secret", "string", variant="xor", xor_keys="0-255")
    assert [with_zero.variant_of(m) for m in with_zero.find_all(data)] == ["xor 0x37", "xor 0x00", "xor 0xff"]


def test_overlapping_and_non_overlapping_runs():
    pattern = compile_pattern("aa", "string", variant="xor", xor_keys="0-255")
    overlapping = compile_pattern("aa", "string", variant="xor", xor_keys="0-255", overlapping=True)
    data = b"\x05" * 7
    assert plan_spans(pattern, data) == reference_spans(pattern.regex, data, False) == [(0, 2), (2, 4), (4, 6)]
    assert plan_spans(overlapping, data) == reference_spans(overlapping.regex, data, True) == \
        [(i, i + 2) for i in range(6)]


def test_seeded_property_against_the_regex_and_brute_force(monkeypatch):
    rng = random.Random(0xDE17A)
    for case in range(2000):
        monkeypatch.setattr(delta_module, "WINDOW", rng.choice([1, 2, 3, 5, 8, 64, 1 << 20]))
        alphabet = rng.choice([b"ab", b"abc\x00", bytes(range(256))])
        text = bytes(rng.choice(alphabet) for _ in range(rng.randint(2, 5)))
        if rng.random() < 0.3:
            # several bases of one length: one delta group each
            bases = {text} | {bytes(rng.choice(alphabet) for _ in text) for _ in range(rng.randint(1, 3))}
        else:
            bases = {text}
        keys = sorted(rng.sample(range(256), rng.randint(delta_module.MIN_OPTIONS, 40)))
        strings = sorted({bytes(value ^ key for value in base) for base in sorted(bases) for key in keys})
        if len(strings) < delta_module.MIN_OPTIONS:
            continue
        overlapping = rng.random() < 0.5
        pattern = pattern_from_elements("yara_hex", "x", (Alternation(tuple(literal(s) for s in strings)),),
                                        overlapping=overlapping)
        if pattern.engine != "delta":
            assert len({delta_of(s) for s in strings}) > delta_module.MAX_DELTAS
            continue
        data = bytearray(bytes(rng.choice(alphabet) for _ in range(rng.randint(0, 120))))
        for _ in range(rng.randint(0, 4)):  # plant some forms, sometimes overlapping each other
            planted = rng.choice(strings)
            at = rng.randint(0, max(0, len(data) - len(planted)))
            data[at : at + len(planted)] = planted
        data = bytes(data)
        expected = reference_spans(pattern.regex, data, overlapping)
        assert plan_spans(pattern, data) == expected, case
        assert expected == brute_force(set(strings), data, overlapping), case
        start = rng.randint(0, len(data))
        stop = rng.randint(start, len(data))
        assert plan_spans(pattern, data, start, stop) == reference_spans(pattern.regex, data, overlapping, start,
                                                                         stop), case


def test_xor_text_searches_match_the_regex_and_the_chunked_scan(monkeypatch):
    rng = random.Random(0x0D5)
    for case in range(300):
        monkeypatch.setattr(delta_module, "WINDOW", rng.choice([1, 7, 64, 1 << 20]))
        text = "".join(rng.choice("Ab\u00e9z") for _ in range(rng.randint(1, 6)))
        encoding = rng.choice(["ascii", "latin1", "utf8", "utf16le", "utf16le+utf16be"])
        try:
            plain = [text.encode(name.replace("utf16", "utf-16-")) for name in encoding.split("+")]
        except UnicodeEncodeError:
            continue
        overlapping = rng.random() < 0.5
        low = rng.randint(0, 255)
        high = rng.randint(low, min(255, low + rng.choice([10, 60, 255])))
        pattern = compile_pattern(text, "string", encoding=encoding, variant="xor", xor_keys=(low, high),
                                  overlapping=overlapping)
        data = bytearray(rng.randbytes(rng.randint(0, 300)))
        for _ in range(rng.randint(0, 5)):
            form = bytes(value ^ rng.randint(low, high) for value in rng.choice(plain))
            at = rng.randint(0, max(0, len(data) - len(form)))
            data[at : at + len(form)] = form
        data = bytes(data)
        expected = reference_spans(pattern.regex, data, overlapping)
        assert plan_spans(pattern, data) == expected, case
        chunk = rng.randint(1, 40)
        scanned = chunked_scan(lambda address, size: data[address : address + size], [(0, len(data))], pattern,
                               chunk_size=chunk)
        assert [(m.offset, m.offset + m.length) for m in scanned] == expected, case
        for match in pattern.find_all(data):
            label = pattern.variant_of(match) or "xor 0x%02x" % low  # one form only: no variant labels
            key = int(label.split()[1], 16)
            assert low <= key <= high


def test_cancelling_stops_the_search(monkeypatch):
    monkeypatch.setattr(delta_module, "WINDOW", 16)
    pattern = compile_pattern("aa", "string", variant="xor", xor_keys="0-255")
    data = b"\x00" * 4096
    assert list(pattern.iter_matches(data, cancelled=lambda: True)) == []
    calls = []

    def later():
        calls.append(1)
        return len(calls) > 3

    found = list(pattern.iter_matches(data, cancelled=later))
    assert 0 < len(found) < 2048 and len(calls) == 4
    assert list(pattern.iter_matches(data, cancelled=lambda: 1 / 0)) == []  # a failing callback stops it too


def test_candidates_poll_the_cancel_callback(monkeypatch):
    monkeypatch.setattr(delta_module, "POLL_CANDIDATES", 8)
    pattern = compile_pattern("aa", "string", variant="xor", xor_keys="0-255", overlapping=True)
    calls = []

    def count():
        calls.append(1)
        return False

    assert len(list(pattern.iter_matches(b"\x00" * 100, cancelled=count))) == 99
    assert len(calls) >= 99 // 8


def test_rejected_runs_are_skipped_not_walked(monkeypatch):
    # "aaaa" has a zero delta, so every start in a run of one byte is a delta hit; with keys 1-255
    # the byte "a" itself is never a first byte, so all of them are rejected.  The candidates the
    # engine visits (one poll each with POLL_CANDIDATES = 1) must not grow with the run length.
    monkeypatch.setattr(delta_module, "POLL_CANDIDATES", 1)
    pattern = compile_pattern("aaaa", "string", variant="xor")
    assert pattern.engine == "delta"
    calls = []

    def count():
        calls.append(1)
        return False

    data = b"a" * (1 << 16)
    assert list(pattern.iter_matches(data, cancelled=count)) == []
    assert len(calls) <= 4, len(calls)
    # runs of a rejected byte between runs of accepted ones still find exactly what the regex finds
    for overlapping in (False, True):
        variant = compile_pattern("aaaa", "string", variant="xor", overlapping=overlapping)
        mixed = (b"a" * 1000 + b"\x05" * 7 + b"a" * 3 + b"\x05\x05\x05\x05" + b"a" * 500 + b"b" * 9) * 3
        expected = reference_spans(variant.regex, mixed, overlapping)
        assert expected
        calls.clear()
        spans = [(begin, end) for begin, end, _groups in variant.iter_matches(mixed, cancelled=count)]
        assert spans == expected
        assert len(calls) <= 2 * len(expected) + 16, (len(calls), len(expected))


def test_large_xor_search_finds_every_planted_key():
    rng = random.Random(7)
    data = bytearray(rng.randbytes(3 << 20))
    planted = {}
    for key in (1, 0x37, 0x80, 0xFF):
        at = rng.randrange(0, len(data) - 32)
        data[at : at + 18] = bytes(c ^ key for c in b"CreateRemoteThread")
        planted[at] = key
    data = bytes(data)
    pattern = compile_pattern("CreateRemoteThread", "string", variant="xor")
    began = time.perf_counter()
    matches = pattern.find_all(data)
    elapsed = time.perf_counter() - began
    assert {m.offset: pattern.variant_of(m) for m in matches} == {at: "xor 0x%02x" % key
                                                                  for at, key in planted.items()}
    if os.environ.get("DEEP_SEARCH_PERF"):
        assert elapsed < 2.0, elapsed
