"""Seeded fuzzing of every parser and of the scanner.

Every parser must either return a valid result or raise ParseError - never
IndexError, struct.error, RecursionError, MemoryError or anything else.
Valid results are checked against invariants (round trips, a brute-force
reference matcher, whole-buffer search).  All generators are seeded, so a
failure is reproducible.
"""

from __future__ import annotations

import json
import random

import pytest

from deep_search.core.elements import Alternation, ByteMatch, Jump, format_elements
from deep_search.core.errors import ParseError
from deep_search.core.pattern import compile_pattern, normalize_encodings, parse_hex, parse_yara_hex
from deep_search.core.query import (
    SearchQuery,
    dump_json,
    highlights_from_json,
    highlights_to_json,
    history_from_json,
    history_to_json,
    load_json,
    state_from_json,
    state_to_json,
)
from deep_search.core.reader import ByteReader
from deep_search.core.scanner import chunked_scan, scan
from deep_search.core.text_search import search_il_text

ITERATIONS = 2500
SEED = 42

HEX_ALPHABET = "0123456789abcdefABCDEF??  \t\n"
YARA_ALPHABET = HEX_ALPHABET + "[]()|~{}-/*" + "0123456789" * 2 + "xG"
REGEX_ALPHABET = "ab\\x0()[]{}|*+?.^$-,:=!<>Pi#sdwbAZ12"


def mutate(rng, text, alphabet):
    """Insert, delete or replace a few characters of ``text``."""
    chars = list(text)
    for _ in range(rng.randint(1, 4)):
        operation = rng.random()
        position = rng.randint(0, len(chars))
        if operation < 0.4 or not chars:
            chars.insert(position, rng.choice(alphabet))
        elif operation < 0.7:
            del chars[min(position, len(chars) - 1)]
        else:
            chars[min(position, len(chars) - 1)] = rng.choice(alphabet)
    return "".join(chars)


def random_text(rng, alphabet, low=0, high=40):
    return "".join(rng.choice(alphabet) for _ in range(rng.randint(low, high)))


def noise(rng):
    """Arbitrary characters, including non-ASCII and surrogates."""
    return "".join(chr(rng.choice([rng.randint(0, 0x7F), rng.randint(0, 0xFFFF), rng.randint(0, 0x10FFFF)]))
                   for _ in range(rng.randint(0, 30)))


# --------------------------------------------------------------------------
# reference matcher
# --------------------------------------------------------------------------
def reference_ends(elements, data, position):
    """Every end offset at which ``elements`` can match ``data`` from ``position``."""
    ends = {position}
    for element in elements:
        following = set()
        for point in ends:
            if isinstance(element, ByteMatch):
                if point < len(data) and element.accepts(data[point]):
                    following.add(point + 1)
            elif isinstance(element, Jump):
                high = len(data) - point if element.high is None else element.high
                following.update(point + step for step in range(element.low, high + 1) if point + step <= len(data))
            else:
                for option in element.options:
                    following |= reference_ends(option, data, point)
        ends = following
        if not ends:
            break
    return ends


def check_against_reference(elements, data):
    starts = {p for p in range(len(data)) if reference_ends(elements, data, p)}
    overlapping = compile_pattern(format_elements(elements), "yara_hex", overlapping=True)
    found = overlapping.find_all(data)
    assert {m.offset for m in found} == starts
    for match in found:
        assert match.end in reference_ends(elements, data, match.offset)
    leftmost = compile_pattern(format_elements(elements), "yara_hex").find_all(data)
    position = 0
    for match in leftmost:
        assert match.offset == min(p for p in starts if p >= position)
        assert match.end in reference_ends(elements, data, match.offset)
        position = match.end
    assert not any(p >= position for p in starts)


def random_byte(rng):
    mask = rng.choice([0xFF, 0xFF, 0xF0, 0x0F, 0x00])
    value = rng.choice([0x00, 0x01, 0x10, 0x11]) & mask
    negated = mask != 0 and rng.random() < 0.15
    return ByteMatch(value, mask, negated)


def random_sequence(rng, depth, inside):
    """A sequence that obeys YARA's rules (no jump first or last, bounded small jumps inside groups)."""
    items = [random_item(rng, depth, inside, allow_jump=False)]
    for _ in range(rng.randint(0, 3)):
        items.append(random_item(rng, depth, inside, allow_jump=True))
    if isinstance(items[-1], Jump):
        items.append(random_byte(rng))
    return tuple(items)


def random_item(rng, depth, inside, allow_jump):
    roll = rng.random()
    if allow_jump and roll < 0.25:
        low = rng.randint(0, 3)
        if not inside and rng.random() < 0.3:
            return Jump(low, None)
        high = low + rng.randint(0, 3)
        return Jump(low, high) if (low, high) != (0, 0) or rng.random() < 0.5 else Jump(1, 1)
    if depth < 3 and roll < 0.45:
        return Alternation(tuple(random_sequence(rng, depth + 1, True) for _ in range(rng.randint(1, 3))))
    return random_byte(rng)


def test_fuzz_element_round_trip_and_reference_semantics():
    rng = random.Random(SEED)
    for _ in range(ITERATIONS):
        elements = random_sequence(rng, 0, False)
        text = format_elements(elements)
        assert parse_yara_hex(text) == elements, text
        assert parse_yara_hex("{ " + text.replace(" ", "  ") + " }") == elements
        data = bytes(rng.choice([0x00, 0x01, 0x10, 0x11, 0xFF]) for _ in range(rng.randint(0, 24)))
        check_against_reference(elements, data)


def test_fuzz_hex_parser():
    rng = random.Random(SEED)
    seeds = ["4D 5A 90 00", "?? ?A B? 3?", "E8 ? ? ? ?", "4d5a"]
    for index in range(ITERATIONS):
        choice = index % 3
        if choice == 0:
            text = random_text(rng, HEX_ALPHABET)
        elif choice == 1:
            text = mutate(rng, rng.choice(seeds), HEX_ALPHABET + "[]~{x")
        else:
            text = noise(rng)
        try:
            elements = parse_hex(text)
        except ParseError as error:
            assert error.position is None or 0 <= error.position <= len(text)
            continue
        assert elements and all(isinstance(e, ByteMatch) and not e.negated for e in elements)
        assert parse_hex(format_elements(elements)) == elements
        pattern = compile_pattern(text, "hex")
        assert pattern.min_length == pattern.max_length == len(elements)
        pattern.find_all(bytes(rng.randrange(256) for _ in range(32)))


def test_fuzz_yara_parser():
    rng = random.Random(SEED)
    seeds = ["{ 3C 91 ?? 7E B? 0D }", "6A 1F [4-6] 8E 03", "6A 1F ( 8E 03 | C5 | 72 ?? 2B ) 72", "~00 [-] ~?1 // c\n 00",
             "{ 4D /* x */ ( 5A [0-2] 90 | 00 ) [3-] 01 }"]
    for index in range(ITERATIONS):
        choice = index % 3
        if choice == 0:
            text = random_text(rng, YARA_ALPHABET)
        elif choice == 1:
            text = mutate(rng, rng.choice(seeds), YARA_ALPHABET)
        else:
            text = noise(rng)
        try:
            pattern = compile_pattern(text, "yara_hex")
        except ParseError as error:
            assert error.position is None or 0 <= error.position <= len(text)
            continue
        assert parse_yara_hex(pattern.canonical) == pattern.elements
        assert pattern.min_length >= 1
        assert pattern.max_length is None or pattern.max_length >= pattern.min_length
        pattern.find_all(bytes(rng.randrange(256) for _ in range(32)))


@pytest.mark.filterwarnings("ignore::FutureWarning")  # re warns about sets such as "[[" in random regexes
@pytest.mark.filterwarnings("ignore::DeprecationWarning")  # Python 3.10: inline flags not at the start
def test_fuzz_regex_compilation():
    rng = random.Random(SEED)
    seeds = [r"MZ.{2}\x00", r"(?<=\x01)ab+", r"[a-z]{2,4}|x", r"(?i)mz(?:pe)?"]
    for index in range(ITERATIONS):
        choice = index % 3
        if choice == 0:
            text = random_text(rng, REGEX_ALPHABET, 1, 24)
        elif choice == 1:
            text = mutate(rng, rng.choice(seeds), REGEX_ALPHABET)
        else:
            text = noise(rng)
        try:
            pattern = compile_pattern(text, "regex", ignore_case=rng.random() < 0.3, overlapping=rng.random() < 0.3)
        except ParseError:
            continue
        assert pattern.min_length >= 1
        for match in pattern.find_all(bytes(rng.choice(b"abAZx\x00\x01") for _ in range(24))):
            assert match.length >= 1


def test_fuzz_string_patterns():
    rng = random.Random(SEED)
    encodings = ["ascii", "utf8", "utf16le", "utf16be", "ascii+utf16le", "utf8,utf16be", "bogus", "", "wide"]
    for _ in range(ITERATIONS):
        text = noise(rng) if rng.random() < 0.5 else random_text(rng, "abcXYZ019 .-", 0, 12)
        encoding = rng.choice(encodings)
        try:
            pattern = compile_pattern(text, "string", encoding=encoding, ignore_case=rng.random() < 0.5, overlapping=True)
        except ParseError:
            continue
        assert pattern.min_length >= 1
        names = normalize_encodings(encoding)
        data = b"\x00" + text.encode({"ascii": "ascii", "utf8": "utf-8", "utf16le": "utf-16-le",
                                      "utf16be": "utf-16-be"}[names[0]]) + b"\x00"
        assert 1 in [m.offset for m in pattern.find_all(data, max_results=4)]


def test_fuzz_ascii_ignore_case_against_brute_force():
    rng = random.Random(SEED)
    for _ in range(ITERATIONS):
        text = random_text(rng, "aBc", 1, 3)
        encoding = rng.choice(["ascii", "utf16le", "utf16be"])
        codec = {"ascii": "ascii", "utf16le": "utf-16-le", "utf16be": "utf-16-be"}[encoding]
        width = 1 if encoding == "ascii" else 2
        pieces = [rng.choice(["x", text, text.swapcase(), text.upper(), "Ab"]) for _ in range(rng.randint(0, 5))]
        data = "".join(pieces).encode(codec)
        pattern = compile_pattern(text, "string", encoding=encoding, ignore_case=True, overlapping=True)
        size = len(text) * width
        expected = [p for p in range(len(data) - size + 1) if _decodes_to(data[p : p + size], codec, text)]
        assert [m.offset for m in pattern.find_all(data)] == expected


def _decodes_to(chunk, codec, text):
    try:
        return chunk.decode(codec).lower() == text.lower()
    except UnicodeDecodeError:
        return False


def test_fuzz_encoding_names():
    rng = random.Random(SEED)
    for _ in range(ITERATIONS):
        value = rng.choice([random_text(rng, "asciutf8l6be+,|- wide", 0, 20), noise(rng),
                            [random_text(rng, "asciutf8", 0, 6) for _ in range(rng.randint(0, 3))], None, 7])
        try:
            names = normalize_encodings(value)
        except ParseError:
            continue
        assert names and len(set(names)) == len(names)


def test_fuzz_history_documents():
    rng = random.Random(SEED)
    valid = history_to_json([SearchQuery("hex", "4D 5A"), SearchQuery("string", "ab", encoding="utf16le"),
                             SearchQuery("il", "call"), SearchQuery("regex", "a+", scope="selection", selection=(1, 9))])
    keys = ["kind", "text", "encoding", "ignore_case", "overlapping", "scope", "il_level", "selection", "x"]
    values = ["hex", "il", "string", "regex", "yara", "4D", "", "ascii", "selection", "hlil", True, False, None, 0,
              -1, 1 << 70, [1, 2], [2, 1], {}, [], 1.5]
    for index in range(ITERATIONS):
        choice = index % 4
        if choice == 0:
            text = mutate(rng, valid, '{}[]",:01aeltrux ')
        elif choice == 1:
            queries = [{rng.choice(keys): rng.choice(values) for _ in range(rng.randint(0, 6))} for _ in range(3)]
            for query in queries:
                if rng.random() < 0.7:
                    query.update(kind=rng.choice(["hex", "string", "il"]), text=rng.choice(["4D", "ab", "x y"]))
            text = json.dumps({"version": rng.choice([1, 1, 2, "1", True]), "queries": queries})
        elif choice == 2:
            text = noise(rng)
        else:
            text = bytes(rng.randrange(256) for _ in range(rng.randint(0, 40)))
        try:
            history = history_from_json(text)
        except ParseError:
            continue
        assert all(isinstance(query, SearchQuery) for query in history)
        assert history_from_json(history_to_json(history)) == history


def test_fuzz_highlight_documents():
    rng = random.Random(SEED)
    valid = highlights_to_json([(0x401000, 0x401004), (0x402000, 0x402010)])
    for index in range(ITERATIONS):
        if index % 2:
            text = mutate(rng, valid, "[]{},:0123456789-ehilgstv\"")
        else:
            items = [[rng.choice([0, 5, -1, 1 << 64, True, "a", None]), rng.randint(0, 1 << 66)]
                     for _ in range(rng.randint(0, 4))]
            text = dump_json({"version": 1, "highlights": items + [rng.choice([[], [1], "x", 3])]})
        try:
            records = highlights_from_json(text)
        except ParseError:
            continue
        assert records == sorted(set(records))
        assert highlights_from_json(highlights_to_json(records)) == records


def test_fuzz_state_documents():
    rng = random.Random(SEED)
    valid = state_to_json([SearchQuery("hex", "4D 5A"), SearchQuery("il", "call")], [(0x401000, 0x401004)])
    for index in range(ITERATIONS):
        if index % 2:
            text = mutate(rng, valid, '{}[]",:0123456789aeghilqrstuvx ')
        else:
            parts = {"version": rng.choice([1, 1, 2, 0, True, "1"]),
                     "queries": rng.choice([[], [{"kind": "hex", "text": "01"}, 5], {}, "x", None]),
                     "highlights": rng.choice([[[1, 2], [3]], [[True, 1]], "x", 7, [[1 << 64, 1]]])}
            text = dump_json({key: value for key, value in parts.items() if rng.random() < 0.8})
        try:
            state = state_from_json(text)
        except ParseError:
            continue
        assert all(isinstance(query, SearchQuery) for query in state.history)
        assert list(state.highlights) == sorted(set(state.highlights))
        assert state_from_json(state_to_json(state.history, state.highlights)) == state


def test_fuzz_json_loader():
    rng = random.Random(SEED)
    for _ in range(ITERATIONS):
        depth = rng.randint(0, 3000)
        text = rng.choice(["[" * depth, "{\"a\":" * depth, "9" * rng.randint(1, 60), "-" + "1" * rng.randint(1, 40),
                           "1e" + str(rng.randint(0, 999)), "NaN", "-Infinity", noise(rng)])
        try:
            load_json(text)
        except ParseError:
            pass


def test_fuzz_query_dicts():
    rng = random.Random(SEED)
    fields = {
        "kind": ["hex", "yara", "regex", "string", "il", "x", 1, None],
        "text": ["4D", "", "a" * 5, 3, None, "\n"],
        "encoding": ["ascii", "utf16le+ascii", "bad", 1],
        "ignore_case": [True, False, "x", 0],
        "overlapping": [True, False, None],
        "scope": ["segments", "selection", "view", "nope", 3],
        "il_level": ["hlil", "llil", "x"],
        "selection": [None, [1, 5], [5, 1], [1], "1-5", [True, 2], [0, 1 << 64]],
    }
    for _ in range(ITERATIONS):
        data = {key: rng.choice(options) for key, options in fields.items() if rng.random() < 0.8}
        try:
            query = SearchQuery.from_dict(data)
        except ParseError:
            continue
        assert SearchQuery.from_dict(query.to_dict()) == query
        assert isinstance(query.label(), str)


def test_fuzz_byte_reader():
    rng = random.Random(SEED)
    for _ in range(ITERATIONS):
        data = bytes(rng.randrange(256) for _ in range(rng.randint(0, 16)))
        try:
            reader = ByteReader(data, rng.choice([0, 1, len(data), len(data) + 1, -1]))
        except ParseError:
            continue
        for _ in range(8):
            operation = rng.randrange(7)
            argument = rng.choice([-2, -1, 0, 1, 2, 3, 20, None, True])
            try:
                if operation == 0:
                    reader.read_u8()
                elif operation == 1:
                    reader.read(argument)
                elif operation == 2:
                    reader.skip(argument)
                elif operation == 3:
                    reader.seek(argument)
                elif operation == 4:
                    assert reader.peek(argument) is None or 0 <= reader.peek(argument) <= 255
                elif operation == 5:
                    reader.expect(rng.randrange(256), "a byte")
                else:
                    reader.take_while(lambda value: value < 128, argument)
            except ParseError:
                pass
            assert 0 <= reader.position <= reader.size


def test_fuzz_il_text_search():
    rng = random.Random(SEED)
    pool = ["mov eax, ebx", "call sub_1", " x = [y + 4] ", "", "\t", "RETURN 0", noise(rng)]
    for _ in range(ITERATIONS):
        lines = [rng.choice([(rng.randint(-2, 9), rng.choice(pool)), (rng.randint(0, 9), None), "x", None,
                             (1, 2, 3), [rng.randint(0, 9), rng.choice(pool)]]) for _ in range(rng.randint(0, 6))]
        query = rng.choice([random_text(rng, "movcalx=[]+ 4", 0, 10), noise(rng), None])
        try:
            found = search_il_text(lines, query, case_sensitive=rng.random() < 0.5,
                                   max_results=rng.choice([None, 1, 3]))
        except ParseError:
            continue
        assert all(isinstance(address, int) and isinstance(text, str) for address, text in found)


@pytest.mark.parametrize("overlapping", [False, True])
def test_fuzz_scanner_with_failing_reads(overlapping):
    rng = random.Random(SEED + int(overlapping))
    patterns = [compile_pattern(text, kind, overlapping=overlapping) for text, kind in (
        ("01 ?1", "hex"), ("( 00 01 | 11 ) [0-2] 10", "yara_hex"), (r"\x01+\x00", "regex"), ("ab", "string"),
        ("01 [1-] 10", "yara_hex"))]
    for _ in range(ITERATIONS // 2):
        pattern = rng.choice(patterns)
        data = bytes(rng.choice(b"\x00\x01\x10\x11ab") for _ in range(rng.randint(0, 80)))
        base = rng.choice([0, 0x1000, (1 << 63)])
        holes = [(base + a, base + a + rng.randint(0, 8)) for a in rng.sample(range(0, 81), rng.randint(0, 3))]
        failing = {base + a for a in rng.sample(range(0, 81), rng.randint(0, 2))}
        limit = rng.choice([None, 1, 3, 1000])

        def read(address, length):
            if address in failing:
                raise OSError("boom")
            end = min(address + length, base + len(data))
            if limit is not None:
                end = min(end, address + limit)
            for start, stop in holes:
                if start <= address < stop:
                    return rng.choice([b"", None])
                if address < start < end:
                    end = start
            if address < base or end <= address:
                return b""
            return data[address - base : end - base]

        ranges = [(base + rng.randint(-5, 40), base + rng.randint(0, 90)) for _ in range(rng.randint(0, 3))]
        result = scan(read, ranges, pattern, chunk_size=rng.choice([1, 3, 16, 1 << 20]),
                      max_results=rng.choice([1, 5, 10000]), unbounded_overlap=rng.choice([1, 8, 64]))
        assert result.bytes_scanned == result.bytes_total or result.truncated
        offsets = [m.offset for m in result.matches]
        assert offsets == sorted(offsets)
        if not overlapping:
            assert all(a.end <= b.offset for a, b in zip(result.matches, result.matches[1:]))
        if pattern.bounded and not holes and not failing and ranges == [(base, base + len(data))]:
            assert result.matches == pattern.find_all(data, base=base)[: len(result.matches)]


def test_fuzz_scanner_matches_whole_buffer_for_clean_reads():
    rng = random.Random(SEED)
    for _ in range(ITERATIONS):
        elements = random_sequence(rng, 1, True)  # bounded (no unbounded jumps inside groups)
        pattern = compile_pattern(format_elements(elements), "yara_hex", overlapping=rng.random() < 0.5)
        data = bytes(rng.choice(b"\x00\x01\x10\x11") for _ in range(rng.randint(0, 60)))
        got = chunked_scan(lambda a, n: data[a : a + n], [(0, len(data))], pattern, chunk_size=rng.randint(1, 9))
        assert got == pattern.find_all(data)
