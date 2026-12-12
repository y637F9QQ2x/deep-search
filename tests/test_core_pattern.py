"""Pattern parsing and compilation.

Every known-answer vector here was written for these tests.  The YARA hex
strings exercise each construct of the public hex-string syntax (wildcards,
nibbles, jumps, alternatives, ``~``) with byte values of our own; the
UTF-8 and UTF-16 vectors were worked out by hand from the code points with
the encoding rules of RFC 3629 and RFC 2781 section 2.1.
"""

from __future__ import annotations

import re

import pytest

from deep_search.core.elements import Alternation, ByteMatch, Jump, format_elements
from deep_search.core.errors import ParseError
from deep_search.core.pattern import (
    KIND_HEX,
    KIND_REGEX,
    KIND_STRING,
    KIND_YARA,
    MAX_JUMP,
    MAX_NESTING,
    MAX_PATTERN_CHARS,
    MAX_REGEX_NESTING,
    MAX_SPAN,
    REGEX_LOOKAHEAD,
    REGEX_LOOKBEHIND,
    compile_pattern,
    normalize_encodings,
    normalize_kind,
    parse_hex,
    parse_yara_hex,
    pattern_from_elements,
    string_elements,
)

B = ByteMatch
ANY = ByteMatch(0, 0)


def offsets(pattern, data):
    return [m.offset for m in pattern.find_all(data)]


# --------------------------------------------------------------------------
# names
# --------------------------------------------------------------------------
@pytest.mark.parametrize(
    "alias, kind",
    [("hex", KIND_HEX), (" HEX ", KIND_HEX), ("bytes", KIND_HEX), ("yara", KIND_YARA), ("yara-hex", KIND_YARA),
     ("YARA_HEX", KIND_YARA), ("regex", KIND_REGEX), ("re", KIND_REGEX), ("regexp", KIND_REGEX),
     ("string", KIND_STRING), ("text", KIND_STRING), ("str", KIND_STRING)],
)
def test_kind_aliases(alias, kind):
    assert normalize_kind(alias) == kind


@pytest.mark.parametrize("kind", ["", "glob", None, 3, "hexx"])
def test_unknown_kinds(kind):
    with pytest.raises(ParseError):
        normalize_kind(kind)


def test_encoding_names():
    assert normalize_encodings("ascii") == ("ascii",)
    assert normalize_encodings("UTF-16LE") == ("utf16le",)
    assert normalize_encodings("wide") == ("utf16le",)
    assert normalize_encodings("ascii+utf16le") == ("ascii", "utf16le")
    assert normalize_encodings("ascii, utf-8 | utf_16_be") == ("ascii", "utf8", "utf16be")
    assert normalize_encodings(["utf16le", "ascii", "utf16le"]) == ("utf16le", "ascii")
    for bad in ("", "+", "ebcdic", 5, ["ascii", 3], ("x",)):
        with pytest.raises(ParseError):
            normalize_encodings(bad)
    with pytest.raises(ParseError):
        normalize_encodings(["ascii", "utf8", "utf16le", "utf16be"] * 3 + ["nope"])
    assert normalize_encodings(["ascii"] * 16) == ("ascii",)
    with pytest.raises(ParseError) as info:
        normalize_encodings(["ascii"] * 17)
    assert "too many" in str(info.value)
    with pytest.raises(ParseError):
        normalize_encodings("+".join(["ascii"] * 17))
    with pytest.raises(ParseError) as info:
        normalize_encodings("a" * 300)
    assert "too long" in str(info.value)


# --------------------------------------------------------------------------
# plain hex
# --------------------------------------------------------------------------
def test_hex_bytes_with_and_without_spaces():
    expected = (B(0x4D), B(0x5A), B(0x90), B(0x00))
    assert parse_hex("4D 5A 90 00") == expected
    assert parse_hex("4d5a9000") == expected
    assert parse_hex("  4D5A \t 90\n00  ") == expected


def test_hex_wildcards_and_nibble_masks():
    assert parse_hex("?? ?A B? 3?") == (ANY, B(0x0A, 0x0F), B(0xB0, 0xF0), B(0x30, 0xF0))
    assert parse_hex("E8 ? ? ? ?") == (B(0xE8), ANY, ANY, ANY, ANY)  # IDA style lone '?'
    assert parse_hex("4D??5A") == (B(0x4D), ANY, B(0x5A))


@pytest.mark.parametrize(
    "text, position",
    [("4", 0), ("4D 5", 3), ("4D5A9", 4), ("4G", 1), ("4D ZZ", 3), ("???", 2), ("0x4D5A", 0), ("x4D", 0)],
)
def test_hex_errors_have_positions(text, position):
    with pytest.raises(ParseError) as info:
        parse_hex(text)
    assert info.value.position == position


@pytest.mark.parametrize("text", ["{ 4D }", "4D [2] 5A", "( 4D | 5A )", "~00"])
def test_hex_rejects_yara_syntax_with_a_hint(text):
    with pytest.raises(ParseError) as info:
        parse_hex(text)
    assert "YARA" in str(info.value)


@pytest.mark.parametrize("text", ["", "   ", "\n"])
def test_hex_empty(text):
    with pytest.raises(ParseError):
        parse_hex(text)


def test_hex_non_ascii_and_types_and_length():
    with pytest.raises(ParseError) as info:
        parse_hex("4D \xe9")
    assert info.value.position == 3
    with pytest.raises(ParseError):
        parse_hex(b"4D")
    with pytest.raises(ParseError):
        parse_hex("00" * (MAX_PATTERN_CHARS // 2 + 1))
    assert len(parse_hex("00" * (MAX_PATTERN_CHARS // 2))) == MAX_PATTERN_CHARS // 2


def test_hex_matching_known_answers():
    data = bytes.fromhex("00 4D 5A 90 00 4D 5B 90 00 4D 5A 91 00")
    assert offsets(compile_pattern("4D 5A ?? 00", "hex"), data) == [1, 9]
    assert offsets(compile_pattern("4D 5? 90", "hex"), data) == [1, 5]
    assert offsets(compile_pattern("4D ?A", "hex"), data) == [1, 9]
    assert offsets(compile_pattern("?D 5A 9?", "hex"), data) == [1, 9]
    nibble_low = compile_pattern("?A", "hex")
    assert offsets(nibble_low, bytes(range(256))) == list(range(0x0A, 0x100, 0x10))
    nibble_high = compile_pattern("A?", "hex")
    assert offsets(nibble_high, bytes(range(256))) == list(range(0xA0, 0xB0))
    assert offsets(compile_pattern("??", "hex"), b"\n\r\x00") == [0, 1, 2]  # '.' matches newlines too


def test_hex_regex_uses_x_escapes_and_classes():
    pattern = compile_pattern("4D ?? 5? ?A", "hex")
    assert pattern.regex_source == b"\\x4d.[\\x50-\\x5f][\\x0a\\x1a\\x2a\\x3a\\x4a\\x5a\\x6a\\x7a\\x8a\\x9a\\xaa\\xba\\xca\\xda\\xea\\xfa]"
    assert pattern.regex.flags & re.DOTALL
    assert compile_pattern("?? ?? ?? 4D", "hex").regex_source == b".{3}\\x4d"
    assert compile_pattern("4D ??", "hex").regex_source == b"\\x4d."
    # regex metacharacters are always escaped
    special = compile_pattern("2E 2A 5B 5D 5C 28 29 7C 3F 2B 24 5E", "hex")
    assert offsets(special, b"xx.*[]\\()|?+$^") == [2]


def test_hex_pattern_metadata():
    pattern = compile_pattern("4D 5A ?? 00", "hex")
    assert pattern.kind == "hex" and pattern.source == "4D 5A ?? 00"
    assert (pattern.min_length, pattern.max_length, pattern.bounded) == (4, 4, True)
    assert pattern.canonical == "4D 5A ?? 00" and pattern.lookbehind == 0
    assert pattern.elements == (B(0x4D), B(0x5A), ANY, B(0x00))
    assert compile_pattern("4d5a", "hex").canonical == "4D 5A"


# --------------------------------------------------------------------------
# YARA hex strings
# --------------------------------------------------------------------------
def test_yara_wildcard_example():
    pattern = compile_pattern("{ 3C 91 ?? 7E B? 0D }", "yara_hex")
    assert pattern.elements == (B(0x3C), B(0x91), ANY, B(0x7E), B(0xB0, 0xF0), B(0x0D))
    assert offsets(pattern, bytes.fromhex("00 3C 91 99 7E B7 0D 00 3C 91 00 7E C7 0D")) == [1]


def test_yara_jump_example():
    pattern = compile_pattern("{ 6A 1F [4-6] 8E 03 }", "yara_hex")
    assert pattern.elements == (B(0x6A), B(0x1F), Jump(4, 6), B(0x8E), B(0x03))
    assert (pattern.min_length, pattern.max_length) == (8, 10)
    for gap, found in ((3, False), (4, True), (5, True), (6, True), (7, False)):
        data = bytes.fromhex("6A 1F") + b"\x11" * gap + bytes.fromhex("8E 03")
        assert bool(pattern.find_all(data)) is found, gap


@pytest.mark.parametrize("text", ["5C 0B 27 [0-8] D1 44", "5C 0B 27 [23-45] D1 44", "5C 0B 27 [1000-2000] D1 44",
                                  "5C 0B 27 [6] D1 44", "5C 0B 27 [10-] D1 44", "5C 0B 27 [-] D1 44"])
def test_yara_valid_jumps(text):
    pattern = compile_pattern(text, "yara_hex")
    assert isinstance(pattern.elements[3], Jump)


def test_yara_invalid_jump_range():
    with pytest.raises(ParseError) as info:
        compile_pattern("5C 0B 27 [10-7] D1 44", "yara_hex")
    assert "invalid jump range" in str(info.value) and info.value.position == 9


def test_yara_jump_forms():
    jumps = [compile_pattern("01 %s 02" % text, "yara_hex").elements[1] for text in ("[6]", "[10-]", "[-]", "[0-0]", "[ 2 - 4 ]")]
    assert jumps == [Jump(6, 6), Jump(10, None), Jump(0, None), Jump(0, 0), Jump(2, 4)]
    assert compile_pattern("01 [3] 02", "yara_hex").regex_source == b"\\x01.{3}\\x02"
    assert compile_pattern("01 [2-4] 02", "yara_hex").regex_source == b"\\x01.{2,4}?\\x02"
    assert compile_pattern("01 [2-] 02", "yara_hex").regex_source == b"\\x01.{2,}?\\x02"
    assert compile_pattern("01 [-] 02", "yara_hex").regex_source == b"\\x01.*?\\x02"
    assert compile_pattern("01 [0-0] 02", "yara_hex").regex_source == b"\\x01\\x02"
    unbounded = compile_pattern("01 [2-] 02", "yara_hex")
    assert (unbounded.min_length, unbounded.max_length, unbounded.bounded) == (4, None, False)


def test_yara_jumps_are_non_greedy():
    pattern = compile_pattern("01 [0-4] 02", "yara_hex")
    match = pattern.find_all(bytes.fromhex("01 02 02 02"))[0]
    assert (match.offset, match.length) == (0, 2)
    # a lazy jump does not swallow the next occurrence
    data = bytes.fromhex("01 AA 02 01 BB 02")
    assert [(m.offset, m.length) for m in pattern.find_all(data)] == [(0, 3), (3, 3)]


def test_yara_alternation_examples():
    pattern = compile_pattern("{ 6A 1F ( 8E 03 | C5 ) 72 }", "yara_hex")
    assert pattern.elements[2] == Alternation(((B(0x8E), B(0x03)), (B(0xC5),)))
    assert offsets(pattern, bytes.fromhex("6A 1F 8E 03 72 6A 1F C5 72 6A 1F C6 72")) == [0, 5]
    three = compile_pattern("{ 6A 1F ( 8E 03 | C5 | 72 ?? 2B ) 72 }", "yara_hex")
    data = bytes.fromhex("6A 1F 72 00 2B 72 6A 1F 72 00 2C 72")
    assert offsets(three, data) == [0]


def test_yara_nested_and_single_option_groups():
    pattern = compile_pattern("01 ( 02 ( 03 | 04 ) | 05 ) 06", "yara_hex")
    data = b"\x01\x02\x03\x06\x01\x02\x04\x06\x01\x05\x06\x01\x02\x05\x06"
    assert offsets(pattern, data) == [0, 4, 8]
    assert compile_pattern("( 41 42 ) 43", "yara_hex").elements == (Alternation(((B(0x41), B(0x42)),)), B(0x43))


def test_yara_alternation_of_single_bytes_becomes_a_class():
    pattern = compile_pattern("( 41 | 42 | 4? ) 00", "yara_hex")
    assert pattern.regex_source == b"[\\x40-\\x4f]\\x00"


def test_yara_jumps_inside_alternations():
    pattern = compile_pattern("01 ( 02 [1-2] 03 | 04 ) 05", "yara_hex")
    assert offsets(pattern, bytes.fromhex("01 02 FF 03 05 01 04 05")) == [0, 5]
    with pytest.raises(ParseError) as info:
        compile_pattern("01 ( 02 [10-] 03 | 04 ) 05", "yara_hex")
    assert "unbounded" in str(info.value)
    with pytest.raises(ParseError) as info:
        compile_pattern("01 ( 02 [0-201] 03 | 04 ) 05", "yara_hex")
    assert "200" in str(info.value)
    assert compile_pattern("01 ( 02 [200] 03 | 04 ) 05", "yara_hex").max_length == 204


def test_yara_not_operator():
    """The ``~`` operator of YARA 4.3 and later: ``~00`` matches any byte except 00, ``~?0`` negates a nibble."""
    pattern = compile_pattern("{ 6A 1F ~00 8E 03 }", "yara_hex")
    assert pattern.elements[2] == B(0x00, 0xFF, True)
    assert offsets(pattern, bytes.fromhex("6A 1F 00 8E 03 6A 1F 01 8E 03")) == [5]
    assert compile_pattern("~00", "yara_hex").regex_source == b"[^\\x00]"
    nibble = compile_pattern("{ 6A 1F ~?0 8E 03 }", "yara_hex")
    assert offsets(nibble, bytes.fromhex("6A 1F 10 8E 03 6A 1F 11 8E 03")) == [5]
    assert compile_pattern("~4?", "yara_hex").regex_source == b"[^\\x40-\\x4f]"


def test_yara_comments_and_braces():
    text = "{ 4D 5A // MZ\n  /* any byte */ ?? 00 }"
    assert compile_pattern(text, "yara_hex").elements == (B(0x4D), B(0x5A), ANY, B(0x00))
    assert compile_pattern("4D5A", "yara_hex").elements == (B(0x4D), B(0x5A))
    assert compile_pattern("  {4D5A}  ", "yara_hex").elements == (B(0x4D), B(0x5A))


@pytest.mark.parametrize(
    "text, message",
    [
        ("", "empty hex string"),
        ("{ }", "empty hex string"),
        ("{ 4D", "missing closing"),
        ("4D }", "unexpected '}'"),
        ("{ 4D } 5A", "unexpected '5'"),
        ("[2] 4D", "cannot start with a jump"),
        ("4D [2]", "cannot end with a jump"),
        ("4D ( [2] 5A ) 00", "cannot start with a jump"),
        ("4D ( 5A [2] ) 00", "cannot end with a jump"),
        ("4D [0] 5A", "invalid jump length [0]"),
        ("4D [] 5A", "empty jump"),
        ("4D [-5] 5A", "write [0-5]"),
        ("4D [5 5A", "invalid character in jump"),
        ("4D [5", "unterminated jump"),
        ("4D [5-", "unterminated jump"),
        ("4D [5-6 5A", "invalid character in jump"),
        ("4D [x] 5A", "invalid character in jump"),
        ("4D [123456789] 5A", "too large"),
        ("4D [%d] 5A" % (MAX_JUMP + 1), "exceeds the maximum"),
        ("4D ( 5A", "unterminated alternation"),
        ("4D ( 5A | ) 00", "empty alternative"),
        ("4D ( | 5A ) 00", "empty alternative"),
        ("4D () 00", "empty alternative"),
        ("{ 4D ( 5A } )", "inside an alternation"),
        ("4D | 5A", "unexpected '|'"),
        ("4D ) 5A", "unexpected ')'"),
        ("4D ~?? 5A", "~??"),
        ("4D ~ 5A", "after '~'"),
        ("4D ~", "after '~'"),
        ("4D 5", "two digits"),
        ("4D G0", "invalid character 'G'"),
        ("4D /* open", "unterminated comment"),
        ("? ?", "two digits"),
        ("4D \xe9", "ASCII"),
    ],
)
def test_yara_errors(text, message):
    with pytest.raises(ParseError) as info:
        compile_pattern(text, "yara_hex")
    assert message in str(info.value), str(info.value)


def test_yara_nesting_limit():
    ok = "01 " + "( " * MAX_NESTING + "02" + " )" * MAX_NESTING + " 03"
    assert compile_pattern(ok, "yara_hex").elements[1].depth == MAX_NESTING
    deep = "01 " + "( " * (MAX_NESTING + 1) + "02" + " )" * (MAX_NESTING + 1) + " 03"
    with pytest.raises(ParseError) as info:
        compile_pattern(deep, "yara_hex")
    assert "nested deeper" in str(info.value)
    with pytest.raises(ParseError):
        compile_pattern("(" * 8000, "yara_hex")  # never a RecursionError


def test_span_limit():
    jump = "[%d]" % MAX_JUMP
    fits = "01 " + " ".join([jump] * 15) + " 02"
    assert compile_pattern(fits, "yara_hex").max_length == 15 * MAX_JUMP + 2
    with pytest.raises(ParseError) as info:
        compile_pattern("01 " + " ".join([jump] * 16) + " 02", "yara_hex")
    assert "span" in str(info.value)
    with pytest.raises(ParseError):
        compile_pattern("01 " + " ".join(["[%d-]" % MAX_JUMP] * 17) + " 02", "yara_hex")
    with pytest.raises(ParseError):
        pattern_from_elements("hex", "", ())
    with pytest.raises(ParseError):
        pattern_from_elements("hex", "", (Jump(0, 0),))
    assert MAX_SPAN == 1 << 24


@pytest.mark.parametrize(
    "text",
    [
        "4D 5A ?? 00",
        "{ 3C 91 ?? 7E B? 0D }",
        "6A 1F [4-6] 8E 03",
        "6A 1F ( 8E 03 | C5 | 72 ?? 2B ) 72",
        "01 ( 02 ( 03 | ~04 ) [1-3] 05 | ?6 ) [-] 07 [9-] 08 [0-0] 09 [12] 0A",
        "~00 ~?1 ~2?",
    ],
)
def test_yara_canonical_round_trip(text):
    elements = parse_yara_hex(text)
    canonical = format_elements(elements)
    assert parse_yara_hex(canonical) == elements
    assert parse_yara_hex("{" + canonical + "}") == elements
    assert compile_pattern(canonical, "yara_hex").regex_source == compile_pattern(text, "yara_hex").regex_source


def test_hex_canonical_round_trip():
    for text in ("4d 5a ?? 0?", "E8 ? ? ? ?", "?F"):
        elements = parse_hex(text)
        assert parse_hex(format_elements(elements)) == elements
        assert parse_yara_hex(format_elements(elements)) == elements  # hex is a subset of YARA hex


def test_hex_and_yara_reject_ignore_case():
    for kind in ("hex", "yara_hex"):
        with pytest.raises(ParseError):
            compile_pattern("4D", kind, ignore_case=True)


# --------------------------------------------------------------------------
# strings
# --------------------------------------------------------------------------
def test_string_encodings_known_answers():
    cases = {
        "ascii": b"Hello",
        "utf8": b"Hello",
        "utf16le": b"H\x00e\x00l\x00l\x00o\x00",
        "utf16be": b"\x00H\x00e\x00l\x00l\x00o",
    }
    for encoding, encoded in cases.items():
        pattern = compile_pattern("Hello", "string", encoding=encoding)
        assert pattern.min_length == pattern.max_length == len(encoded)
        data = b"..." + encoded + b".."
        assert offsets(pattern, data) == [3], encoding


@pytest.mark.parametrize(
    "text, encoded",
    [
        ("A\xe9\u0416.", "41 C3 A9 D0 96 2E"),  # one- and two-byte sequences
        ("\u3042\u30a2\u4e2d", "E3 81 82 E3 82 A2 E4 B8 AD"),  # three-byte sequences
        ("\U00012345z", "F0 92 8D 85 7A"),  # a four-byte sequence
    ],
)
def test_utf8_known_answers(text, encoded):
    data = bytes.fromhex(encoded)
    pattern = compile_pattern(text, "string", encoding="utf8")
    assert pattern.elements == tuple(B(value) for value in data)
    assert offsets(pattern, b"\x00" + data) == [1]


@pytest.mark.parametrize(
    "char, be",
    [("\U00010000", "D8 00 DC 00"), ("\U0010FFFF", "DB FF DF FF"), ("\U00012345", "D8 08 DF 45")],
)
def test_utf16_surrogate_pairs(char, be):
    big = bytes.fromhex(be)
    little = bytes([big[1], big[0], big[3], big[2]])
    assert compile_pattern(char, "string", encoding="utf16be").elements == tuple(B(v) for v in big)
    assert compile_pattern(char, "string", encoding="utf16le").elements == tuple(B(v) for v in little)


def test_string_ignore_case():
    pattern = compile_pattern("MiXeD", "string", ignore_case=True)
    assert pattern.regex_source == b"[\\x4d\\x6d][\\x49\\x69][\\x58\\x78][\\x45\\x65][\\x44\\x64]"
    assert offsets(pattern, b"mixed MIXED MiXeD mixes") == [0, 6, 12]
    wide = compile_pattern("ab", "string", encoding="utf16le", ignore_case=True)
    assert wide.regex_source == b"[\\x41\\x61]\\x00[\\x42\\x62]\\x00"
    assert offsets(wide, "xAbx".encode("utf-16-le")) == [2]
    # punctuation and digits have no case variants
    assert compile_pattern("1-2", "string", ignore_case=True).regex_source == b"\\x31\\x2d\\x32"


def test_string_ignore_case_beyond_ascii():
    pattern = compile_pattern("\xe9t\xe9", "string", encoding="utf8", ignore_case=True)
    assert offsets(pattern, "\xc9T\xc9 \xe9t\xe9".encode("utf-8")) == [0, 6]
    # variants of different byte lengths become an alternation
    kelvin = compile_pattern("\u212a", "string", encoding="utf8", ignore_case=True)
    assert offsets(kelvin, "k \u212a".encode("utf-8")) == [0, 2]
    assert (kelvin.min_length, kelvin.max_length) == (1, 3)
    # case variants that the encoding cannot represent are skipped
    assert compile_pattern("i", "string", encoding="ascii", ignore_case=True).regex_source == b"[\\x49\\x69]"


def test_string_multiple_encodings():
    pattern = compile_pattern("Hi", "string", encoding="ascii+utf16le")
    assert len(pattern.elements) == 1 and isinstance(pattern.elements[0], Alternation)
    data = b"Hi.." + "Hi".encode("utf-16-le")
    assert offsets(pattern, data) == [0, 4]
    assert (pattern.min_length, pattern.max_length) == (2, 4)
    same = compile_pattern("Hi", "string", encoding="ascii+utf8")
    assert same.elements == (B(0x48), B(0x69))  # identical encodings collapse
    assert same.canonical == '"Hi" (ascii+utf8)'


def test_string_labels_and_errors():
    pattern = compile_pattern("a\tb", "string", encoding="utf16be", ignore_case=True)
    assert pattern.canonical == '"a\\tb" (utf16be, ignore case)'
    with pytest.raises(ParseError) as info:
        compile_pattern("ab\xe9", "string", encoding="ascii")
    assert info.value.position == 2
    with pytest.raises(ParseError):
        compile_pattern("", "string")
    with pytest.raises(ParseError):
        compile_pattern("\ud800", "string", encoding="utf16le")  # lone surrogate
    with pytest.raises(ParseError):
        compile_pattern("x", "string", encoding="latin99")
    with pytest.raises(ParseError):
        string_elements(5)
    with pytest.raises(ParseError):
        string_elements("x" * (MAX_PATTERN_CHARS + 1))


def test_string_metacharacters_are_literal():
    pattern = compile_pattern("a.b*(c)", "string")
    assert offsets(pattern, b"axb a.b*(c)") == [4]


# --------------------------------------------------------------------------
# regular expressions
# --------------------------------------------------------------------------
def test_regex_basics():
    pattern = compile_pattern(r"MZ.{2}\x00", "regex")
    assert pattern.kind == "regex" and pattern.elements is None
    assert (pattern.min_length, pattern.max_length) == (5, 5)
    assert pattern.lookbehind == REGEX_LOOKBEHIND
    assert pattern.regex.flags & re.DOTALL and not pattern.regex.flags & re.IGNORECASE
    assert offsets(pattern, b"xMZ\n\n\x00MZab\x01") == [1]


def test_only_regexes_look_around_their_matches():
    assert compile_pattern(r"AB(?=CD)", "regex").lookahead == REGEX_LOOKAHEAD
    for text, kind in (("4D 5A", "hex"), ("{ 4D [1-2] ( 5A | 90 ) }", "yara_hex"), ("MZ", "string")):
        pattern = compile_pattern(text, kind)
        assert (pattern.lookbehind, pattern.lookahead) == (0, 0), kind


def test_regex_dos_header_known_answer():
    header = bytearray(0x40)
    header[0:2] = b"MZ"
    header[0x3C:0x40] = (0x40).to_bytes(4, "little")
    image = bytes(header) + b"PE\x00\x00" + b"\x4c\x01"
    pattern = compile_pattern(r"MZ.{58}\x40\x00\x00\x00PE\x00\x00", "regex")
    assert offsets(pattern, b"junk" + image) == [4]


def test_regex_ignore_case_is_ascii_only():
    pattern = compile_pattern("mz", "regex", ignore_case=True)
    assert pattern.regex.flags & re.IGNORECASE
    assert offsets(pattern, b"MZ mz Mz \xcd\xda") == [0, 3, 6]


def test_regex_width_and_unbounded():
    assert compile_pattern("ab+", "regex").max_length is None
    assert compile_pattern("ab+", "regex").min_length == 2
    assert compile_pattern("a{2,5}", "regex").max_length == 5
    assert compile_pattern("(?<=x)ab", "regex").max_length == 2
    assert compile_pattern("a{%d}" % (MAX_SPAN + 1), "regex").max_length is None


@pytest.mark.parametrize("text", ["a*", "(MZ)?", "x|", "(?=MZ)", r"\b", "^", "(?:)"])
def test_regex_that_can_match_empty_is_rejected(text):
    with pytest.raises(ParseError) as info:
        compile_pattern(text, "regex")
    assert "empty string" in str(info.value)


@pytest.mark.parametrize(
    "text",
    ["(", "a)", "[a", "a{2,1}", "\\", "*a", "(?P<x>a)(?P<x>b)", "a{4294967296}", "(?i", "\\" + "u00e9"],
)
def test_invalid_regexes(text):
    with pytest.raises(ParseError):
        compile_pattern(text, "regex")


def test_regex_error_reports_position():
    with pytest.raises(ParseError) as info:
        compile_pattern("ab(cd", "regex")
    assert info.value.position == 2


def test_regex_text_limits():
    with pytest.raises(ParseError) as info:
        compile_pattern("caf\xe9\u20ac", "regex")
    assert info.value.position == 4
    assert offsets(compile_pattern("caf\xe9", "regex"), b"caf\xe9") == [0]  # U+00E9 is byte E9
    with pytest.raises(ParseError):
        compile_pattern("", "regex")
    ok = "(" * MAX_REGEX_NESTING + "a" + ")" * MAX_REGEX_NESTING
    assert compile_pattern(ok, "regex").min_length == 1
    deep = "(" * (MAX_REGEX_NESTING + 1) + "a" + ")" * (MAX_REGEX_NESTING + 1)
    with pytest.raises(ParseError) as info:
        compile_pattern(deep, "regex")
    assert "nested deeper" in str(info.value)
    # escaped and bracketed parentheses do not count as nesting
    assert compile_pattern("\\(" * 100 + "[(]" * 100 + "[](]" + "[^]]", "regex").min_length == 202


def test_regex_width_unknown_falls_back(monkeypatch):
    import deep_search.core.pattern as pattern_module

    monkeypatch.setattr(pattern_module.re, "_parser", None, raising=False)
    monkeypatch.setattr(pattern_module.re, "sre_parse", None, raising=False)
    pattern = compile_pattern("ab", "regex")
    assert (pattern.min_length, pattern.max_length) == (1, None)


def test_regex_width_parser_failure_falls_back(monkeypatch):
    import deep_search.core.pattern as pattern_module

    class Broken:
        @staticmethod
        def parse(source, flags):
            raise RuntimeError("private API changed")

    monkeypatch.setattr(pattern_module.re, "_parser", Broken, raising=False)
    assert compile_pattern("ab", "regex").max_length is None

    class Odd:
        class _Parsed:
            @staticmethod
            def getwidth():
                return (5, 2)

        @classmethod
        def parse(cls, source, flags):
            return cls._Parsed()

    monkeypatch.setattr(pattern_module.re, "_parser", Odd, raising=False)
    assert compile_pattern("ab", "regex").max_length is None


# --------------------------------------------------------------------------
# compile_pattern argument checking
# --------------------------------------------------------------------------
def test_compile_pattern_argument_errors():
    with pytest.raises(ParseError):
        compile_pattern(b"4D", "hex")
    with pytest.raises(ParseError):
        compile_pattern(None, "hex")
    with pytest.raises(ParseError):
        compile_pattern("4D", "bogus")
    with pytest.raises(ParseError):
        compile_pattern("4D", "hex", overlapping=1)
    with pytest.raises(ParseError):
        compile_pattern("4D", "regex", ignore_case="yes")
    with pytest.raises(ParseError):
        compile_pattern("x" * (MAX_PATTERN_CHARS + 1), "regex")
    pattern = compile_pattern("4D", "hex", overlapping=True)
    assert pattern.overlapping is True
    assert compile_pattern("4D", "hex", encoding="utf16le").elements == (B(0x4D),)  # encoding only for strings


def test_parse_functions_check_types_and_length():
    with pytest.raises(ParseError):
        parse_yara_hex(None)
    with pytest.raises(ParseError):
        parse_yara_hex("00" * (MAX_PATTERN_CHARS // 2 + 1))
