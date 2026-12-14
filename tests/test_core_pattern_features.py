"""Hex input formats and bit masks, text encodings, Unicode case classes, string variants, values, regex extras."""

from __future__ import annotations

import base64
import random
import sys
import tracemalloc

import pytest

import deep_search.core.matcher as matcher_module
import deep_search.core.pattern as pattern_module
from deep_search.core.elements import Alternation, ByteMatch, format_elements, length_bounds
from deep_search.core.errors import CompileCancelled, DeepSearchError, ParseError
from deep_search.core.matcher import Match
from deep_search.core.pattern import (
    MAX_VARIANT_BYTES,
    _base64_forms,
    _case_variants,
    check_pattern,
    codec_name,
    compile_pattern,
    hidden_by_line_comment,
    normalize_encodings,
    parse_hex,
    parse_value,
    parse_xor_keys,
    string_elements,
    value_bytes,
)

B = ByteMatch
ANY = ByteMatch(0, 0)


def offsets(pattern, data):
    return [match.offset for match in pattern.find_all(data)]


# --------------------------------------------------------------------------
# hex input formats
# --------------------------------------------------------------------------
@pytest.mark.parametrize(
    "text",
    [
        "4D 5A 90",
        "\\x4D\\x5A\\x90",
        '"\\x4d\\x5a\\x90"',
        "0x4D, 0x5A, 0x90",
        "{0x4D,0x5A,0x90}"[1:-1],
        "4D-5A-90",
        "4D,5A,90",
        "'4D' '5A' '90'",
        "0x4d 0X5A 0x90",
    ],
)
def test_hex_accepts_common_pasted_forms(text):
    assert parse_hex(text) == (B(0x4D), B(0x5A), B(0x90))


def test_hex_prefixed_single_digit_and_wildcards():
    assert parse_hex("0x5, 0xA") == (B(0x05), B(0x0A))
    assert parse_hex("\\x48\\x??\\x4?") == (B(0x48), ANY, B(0x40, 0xF0))
    assert parse_hex("0x?? 0x4?") == (ANY, B(0x40, 0xF0))
    assert parse_hex("4D \\x5A 0x90 5?") == (B(0x4D), B(0x5A), B(0x90), B(0x50, 0xF0))


def test_hex_bit_patterns_and_masked_bytes():
    rex = parse_hex("b0100????")
    assert rex == (B(0x40, 0xF0),)
    w_bit = parse_hex("b0100 1???".replace(" ", ""))[0]
    assert w_bit == B(0x48, 0xF8)
    assert w_bit.accepted() == tuple(range(0x48, 0x50))
    modrm = parse_hex("8B b??000???")[1]
    assert modrm.mask == 0x38 and modrm.value == 0 and len(modrm.accepted()) == 32
    assert parse_hex("48&F8") == (B(0x48, 0xF8),)
    assert parse_hex("4F&F0")[0] == B(0x40, 0xF0)  # bits outside the mask are dropped
    assert parse_hex("B01000101") == (B(0x45),)  # a 'B' bit pattern (nine characters)
    pattern = compile_pattern("b0100???? 8B", "hex")
    assert offsets(pattern, b"\x48\x8b\x4c\x8b\x50\x8b") == [0, 2]


def test_arbitrary_masks_round_trip_through_canonical_text():
    elements = parse_hex("b01?01??1 48&F8 4?")
    text = format_elements(elements)
    assert text == "b01?01??1 b01001??? 4?"
    assert parse_hex(text) == elements
    assert ByteMatch(0x40, 0xF8, True).to_text() == "~b01000???"


def test_code_style_masks():
    assert parse_hex("\\x48\\x8B\\x05\\x11\\x22 xxx??") == (B(0x48), B(0x8B), B(0x05), ANY, ANY)
    assert parse_hex("48 8B 05 11 22 XX?X?") == (B(0x48), B(0x8B), ANY, B(0x11), ANY)
    assert parse_hex("E8 ?? 11 x?x") == (B(0xE8), ANY, B(0x11))  # a wildcard stays a wildcard


@pytest.mark.parametrize(
    "text, position, message",
    [
        ("48 8B xx?", 6, "the mask has 3 characters but the pattern has 2 bytes"),
        ("48 xx 8B", 3, "must be the last part"),
        ("0x4D5A", 0, "one byte per 0x"),
        ("0x", 0, "one or two hex digits"),
        ("0xG1", 2, "invalid character"),
        ("\\x4", 0, "two hex digits"),
        ("\\x4G", 0, "two hex digits"),
        ("\\x41y", 4, "expected \\x"),
        ("4&F8", 0, "masked byte"),
        ("48&F", 0, "masked byte"),
        ("4G&F8", 0, "masked byte"),
        ("b0100???2", 8, None),
    ],
)
def test_hex_format_errors(text, position, message):
    with pytest.raises(ParseError) as info:
        parse_hex(text)
    assert info.value.position == position
    if message:
        assert message in str(info.value)


def test_mask_token_needs_bytes_before_it():
    with pytest.raises(ParseError) as info:
        parse_hex("xx??")
    assert "invalid character 'x'" in str(info.value)


def test_yara_kind_stays_strict():
    for text in ("\\x4D", "0x4D", "b0100????", "48&F8", "4D-5A"):
        with pytest.raises(ParseError):
            compile_pattern(text, "yara_hex")


# --------------------------------------------------------------------------
# encodings
# --------------------------------------------------------------------------
def test_new_named_encodings():
    assert normalize_encodings("utf-32le+UTF32BE+latin-1+windows-1252") == ("utf32le", "utf32be", "latin1", "cp1252")
    assert normalize_encodings("ISO-8859-1") == ("latin1",)
    assert codec_name("utf32le") == "utf-32-le" and codec_name("cp932") == "cp932"


def test_any_stateless_python_codec_is_accepted():
    assert normalize_encodings("cp932+euc_jp+gbk+big5+cp037") == ("cp932", "euc_jp", "gbk", "big5", "cp037")
    assert normalize_encodings("latin9") == ("iso8859-15",)
    assert normalize_encodings("iso8859-1") == ("latin1",)  # a codec alias that has a name of its own


@pytest.mark.parametrize("name", ["utf-16", "utf_32", "utf-8-sig", "utf-7", "iso2022_jp", "idna"])
def test_codecs_with_byte_order_marks_or_state_are_rejected(name):
    with pytest.raises(ParseError) as info:
        normalize_encodings(name)
    assert "byte order mark" in str(info.value)


@pytest.mark.parametrize("name", ["base64", "zlib", "rot13", "hex"])
def test_binary_codecs_are_rejected(name):
    with pytest.raises(ParseError) as info:
        normalize_encodings(name)
    assert "not a text encoding" in str(info.value)


@pytest.mark.parametrize("name", ["../etc", "a b", "x" * 41, "nope_codec", "-cp932"])
def test_invalid_codec_names(name):
    with pytest.raises(ParseError):
        normalize_encodings([name])


def test_legacy_code_pages_find_their_text():
    sjis = compile_pattern("\u30c6\u30b9\u30c8", "string", encoding="cp932")  # katakana TESUTO
    data = b"..." + "\u30c6\u30b9\u30c8".encode("cp932") + b".."
    assert offsets(sjis, data) == [3]
    latin = compile_pattern("caf\xe9", "string", encoding="latin1")
    assert offsets(latin, b"un caf\xe9 noir") == [3]
    ebcdic = compile_pattern("HELLO", "string", encoding="cp037")
    assert offsets(ebcdic, b"\x00" + "HELLO".encode("cp037")) == [1]
    wide32 = compile_pattern("Hi", "string", encoding="utf32le+utf32be")
    assert offsets(wide32, "Hi".encode("utf-32-le") + "Hi".encode("utf-32-be")) == [0, 8]


def test_text_a_codec_cannot_encode_char_by_char_is_rejected(monkeypatch):
    import deep_search.core.pattern as pattern_module

    monkeypatch.setattr(pattern_module, "_concatenative", lambda codec, sample: codec != "cp1252")
    with pytest.raises(ParseError) as info:
        string_elements("abc", "cp1252")
    assert "keeps state" in str(info.value)


def test_concatenative_check():
    from deep_search.core.pattern import _concatenative

    assert _concatenative("utf-8", "abc\xe9")
    assert not _concatenative("utf-16", "ab")
    assert _concatenative("ascii", "\xe9")  # unencodable characters are reported later, per character


def test_characters_that_encode_to_nothing_are_rejected(monkeypatch):
    import deep_search.core.pattern as pattern_module

    class Empty(str):
        def encode(self, *args):
            return b""

    with pytest.raises(ParseError) as info:
        pattern_module._encode_char(Empty("a"), "ascii", "ascii", 3)
    assert info.value.position == 3 and "encodes to nothing" in str(info.value)


# --------------------------------------------------------------------------
# Unicode case classes
# --------------------------------------------------------------------------
def test_case_classes_are_complete():
    assert set(_case_variants("k")) == {"k", "K", "\u212a"}
    assert set(_case_variants("\u212a")) == {"k", "K", "\u212a"}
    assert set(_case_variants("s")) == {"s", "S", "\u017f"}
    assert set(_case_variants("\u03a3")) == {"\u03a3", "\u03c3", "\u03c2"}
    assert _case_variants("\u03c2")[0] == "\u03c2"  # the character itself comes first
    assert _case_variants("1") == ("1",)
    assert set(_case_variants("\xb5")) == {"\xb5", "\u039c", "\u03bc"}


def test_ignore_case_finds_final_sigma_and_kelvin():
    sigma = compile_pattern("\u03a3", "string", encoding="utf8", ignore_case=True)
    assert offsets(sigma, "\u03c2 \u03c3 \u03a3".encode("utf-8")) == [0, 3, 6]
    kelvin = compile_pattern("k", "string", encoding="utf8", ignore_case=True)
    assert offsets(kelvin, "K \u212a k".encode("utf-8")) == [0, 2, 6]
    long_s = compile_pattern("s", "string", encoding="utf16le", ignore_case=True)
    assert offsets(long_s, "S\u017fs".encode("utf-16-le")) == [0, 2, 4]


# --------------------------------------------------------------------------
# string variants
# --------------------------------------------------------------------------
def test_null_terminated_strings():
    pattern = compile_pattern("ab", "string", encoding="ascii+utf16le", null_terminated=True)
    data = b"ab.ab\x00" + "ab\0".encode("utf-16-le")
    assert offsets(pattern, data) == [3, 6]
    assert pattern.canonical == '"ab" (ascii+utf16le, NUL-terminated)'
    assert [pattern.variant_of(match) for match in pattern.find_all(data)] == ["ascii", "utf16le"]


def test_xor_variants_find_every_key_and_name_it():
    plain = b"secret"
    data = b"\x00" * 3 + bytes(c ^ 0x5A for c in plain) + b"\x11" + bytes(c ^ 0x01 for c in plain) + plain
    pattern = compile_pattern("secret", "string", variant="xor", xor_keys="1-255")
    found = pattern.find_all(data)
    assert [match.offset for match in found] == [3, 10]  # key 0 (plain text) is not in 1-255
    assert [pattern.variant_of(match) for match in found] == ["xor 0x5a", "xor 0x01"]
    with_plain = compile_pattern("secret", "string", variant="xor", xor_keys=(0, 255))
    assert [with_plain.variant_of(m) for m in with_plain.find_all(data)] == ["xor 0x5a", "xor 0x01", "xor 0x00"]
    assert pattern.canonical == '"secret" (ascii, xor 0x01-0xff)'
    one = compile_pattern("secret", "string", variant="xor", xor_keys="0x5a")
    assert one.canonical == '"secret" (ascii, xor 0x5a)' and offsets(one, data) == [3]


def test_xor_with_ignore_case_and_several_encodings():
    data = bytes(c ^ 0x20 for c in b"SeCrEt") + bytes(c ^ 0x07 for c in "secret".encode("utf-16-le"))
    pattern = compile_pattern("secret", "string", encoding="ascii+utf16le", ignore_case=True, variant="xor",
                              xor_keys="0x07-0x20")
    found = pattern.find_all(data)
    labels = [pattern.variant_of(match) for match in found]
    assert found[0].offset == 0 and labels[0].endswith("ascii")
    assert "xor 0x07 utf16le" in labels


def test_xor_of_masked_and_negated_elements():
    from deep_search.core.pattern import _xor_element

    masked = _xor_element(ByteMatch(0x40, 0xF0, True), 0x0F)
    assert masked == ByteMatch(0x40, 0xF0, True)  # the key's low nibble is outside the mask
    assert _xor_element(ByteMatch(0x40, 0xF0), 0xFF) == ByteMatch(0xB0, 0xF0)


def test_base64_forms_match_python_base64_at_every_alignment():
    text = b"http://evil.example/"
    for prefix in (b"", b"x", b"xy", b"xyz"):
        encoded = base64.b64encode(prefix + text)
        assert any(form in encoded for form in _base64_forms(text)), prefix
    # one byte at the middle alignment shares every base64 character with its neighbours
    assert _base64_forms(b"a") == [b"Y", b"h"]
    assert _base64_forms(b"abc") == [b"YWJj", b"FiY", b"hYm"]


def test_base64_variant_search():
    secret = "powershell -nop"
    blob = b"junk" + base64.b64encode(b"xy" + secret.encode()) + b"junk"
    pattern = compile_pattern(secret, "string", variant="base64")
    found = pattern.find_all(blob)
    assert len(found) == 1 and pattern.variant_of(found[0]) == "base64"
    wide = compile_pattern(secret, "string", variant="base64wide")
    wide_blob = base64.b64encode(secret.encode()).decode().encode("utf-16-le")
    assert [wide.variant_of(m) for m in wide.find_all(wide_blob)] == ["base64 wide"]
    assert wide.canonical == '"powershell -nop" (ascii, base64 and base64 wide)'
    both = compile_pattern("ab", "string", encoding="ascii+utf16le", variant="base64", null_terminated=True)
    assert {v.label for v in both.variants} == {"base64 ascii", "base64 utf16le"}
    with pytest.raises(ParseError) as info:
        compile_pattern(secret, "string", variant="base64", ignore_case=True)
    assert "base64" in str(info.value)


def test_variant_limits_and_errors():
    with pytest.raises(ParseError) as info:
        compile_pattern("x" * (MAX_VARIANT_BYTES // 255 + 1), "string", variant="xor", xor_keys=(1, 255))
    assert "too many variants" in str(info.value)
    with pytest.raises(ParseError):
        compile_pattern("x", "string", variant="rot13")
    with pytest.raises(ParseError):
        compile_pattern("4D", "hex", variant="xor")
    with pytest.raises(ParseError):
        compile_pattern("4D", "hex", null_terminated=True)
    with pytest.raises(ParseError):
        compile_pattern("x", "string", null_terminated=1)


def traced_peak(function):
    """``(peak bytes allocated while function() ran, the ParseError it raised or None)``."""
    started = not tracemalloc.is_tracing()
    if started:
        tracemalloc.start()
    else:
        tracemalloc.reset_peak()
    baseline = tracemalloc.get_traced_memory()[0]
    try:
        try:
            function()
        except ParseError as exc:
            error = exc
        else:
            error = None
        peak = tracemalloc.get_traced_memory()[1] - baseline
    finally:
        if started:
            tracemalloc.stop()
    return peak, error


def test_too_many_xor_forms_are_rejected_before_they_are_built():
    # 16384 characters in three encodings and 255 keys: 20.9 million elements were built before the check
    peak, error = traced_peak(lambda: compile_pattern("x" * 16384, "string", encoding="ascii+utf16le+utf16be",
                                                      variant="xor", xor_keys=(1, 255)))
    assert error is not None and "too many variants" in str(error)
    assert peak < 32 << 20, peak


def test_too_many_base64_forms_are_rejected_before_they_are_built():
    peak, error = traced_peak(lambda: compile_pattern("x" * 16384, "string",
                                                      encoding="utf32le+utf32be+utf16le+utf16be",
                                                      variant="base64wide"))
    assert error is not None and "too many variants" in str(error)
    assert peak < 32 << 20, peak


def test_the_variant_limit_boundary_is_unchanged(monkeypatch):
    longest = MAX_VARIANT_BYTES // 255
    peak, error = traced_peak(lambda: check_pattern("x" * longest, "string", variant="xor", xor_keys=(1, 255)))
    assert error is None and peak < 32 << 20  # accepted, and checked without building the 255 forms
    for check in (check_pattern, compile_pattern):
        with pytest.raises(ParseError) as info:
            check("x" * (longest + 1), "string", variant="xor", xor_keys=(1, 255))
        assert "too many variants" in str(info.value)
    # the same boundary through a full compile, with a smaller limit
    monkeypatch.setattr(pattern_module, "MAX_VARIANT_BYTES", 255 * 4)
    assert len(compile_pattern("x" * 4, "string", variant="xor", xor_keys=(1, 255)).variants) == 255
    with pytest.raises(ParseError):
        compile_pattern("x" * 5, "string", variant="xor", xor_keys=(1, 255))
    monkeypatch.setattr(pattern_module, "MAX_VARIANT_BYTES", 9)
    compile_pattern("abc", "string", encoding="ascii+utf16le")  # 3 + 6 bytes: exactly the limit
    with pytest.raises(ParseError):
        compile_pattern("abcd", "string", encoding="ascii+utf16le")  # 4 + 8 bytes


def test_the_size_check_agrees_with_the_built_forms(monkeypatch):
    rng = random.Random(29)
    names = ["ascii", "utf8", "utf16le", "utf16be", "utf32le", "latin1", "cp1252"]
    checked = rejected = 0
    for _ in range(300):
        text = "".join(rng.choice("abcXYZ09 -") for _ in range(rng.randint(1, 10)))
        encodings = "+".join(rng.sample(names, rng.randint(1, 4)))
        variant = rng.choice(["plain", "xor", "base64", "base64wide"])
        low = rng.randint(0, 255)
        keys = (low, min(255, low + rng.randint(0, 20)))
        ignore_case = variant in ("plain", "xor") and rng.random() < 0.3
        nul = rng.random() < 0.3
        options = dict(encoding=encodings, ignore_case=ignore_case, variant=variant, xor_keys=keys, null_terminated=nul)
        monkeypatch.setattr(pattern_module, "MAX_VARIANT_BYTES", 1 << 40)
        forms = pattern_module._string_variants(text, normalize_encodings(encodings), ignore_case, variant, keys, nul)
        total = sum(length_bounds(items)[0] for _label, items in forms)
        limit = rng.randint(1, 2 * total)
        monkeypatch.setattr(pattern_module, "MAX_VARIANT_BYTES", limit)
        for check in (check_pattern, compile_pattern):
            try:
                check(text, "string", **options)
            except ParseError as exc:
                assert "too many variants" in str(exc) and total > limit, (text, options, total, limit)
                rejected += 1
            else:
                assert total <= limit, (text, options, total, limit)
            checked += 1
    assert checked == 600 and 100 < rejected < 500


def test_check_pattern_rejects_what_compile_pattern_rejects(monkeypatch):
    monkeypatch.setattr(pattern_module, "MAX_VARIANT_BYTES", 600)
    rng = random.Random(31)
    texts = ["abc", "\u20ac", "\u30c6\u30b9\u30c8", "k\u212a", "\U0001f600x", "", "x" * 40, "Stra\u00dfe", "a\0b"]
    encodings = ["ascii", "latin1", "cp932", "utf16le+ascii", "utf8+utf32be", "cp037", "nope_codec", "utf-16",
                 "base64", "", 5, ["ascii", "utf8"]]
    variants = ["plain", "xor", "base64", "base64wide", "rot13"]
    keys = [(1, 255), (0, 0), "0x10-0x20", "9-1", (1,), "300", (3, 3)]
    outcomes = set()
    for _ in range(1500):
        text = rng.choice(texts)
        options = dict(encoding=rng.choice(encodings), ignore_case=rng.random() < 0.3, variant=rng.choice(variants),
                       xor_keys=rng.choice(keys), null_terminated=rng.random() < 0.3)
        try:
            compile_pattern(text, "string", **options)
        except ParseError as exc:
            with pytest.raises(ParseError) as info:
                check_pattern(text, "string", **options)
            assert str(info.value) == str(exc), (text, options)
            outcomes.add(str(exc).split(" ")[0])
        else:
            check_pattern(text, "string", **options)
            outcomes.add("accepted")
    assert "accepted" in outcomes and len(outcomes) > 5


def test_check_pattern_compiles_the_other_kinds():
    check_pattern("4D 5A", "hex")
    check_pattern("{ 4D [2-4] 5A }", "yara")
    check_pattern("0x401000", "value", width=8, endian="both")
    for text, kind, options in (("4G", "hex", {}), ("(", "regex", {}), ("1", "value", {"width": 3}),
                                ("4D", "hex", {"variant": "xor"}), ("4D", "glob", {}), (5, "hex", {}),
                                ("x", "string", {"ignore_case": 1}), ("x" * 20000, "string", {})):
        with pytest.raises(ParseError):
            check_pattern(text, kind, **options)


@pytest.mark.parametrize("keys, expected", [("1-255", (1, 255)), (" 0x20 ", (0x20, 0x20)), ("0x01 - 0x7f", (1, 0x7F)),
                                            ((0, 255), (0, 255)), ([3, 4], (3, 4)), ("0", (0, 0))])
def test_parse_xor_keys(keys, expected):
    assert parse_xor_keys(keys) == expected


@pytest.mark.parametrize("keys", ["", "a-b", "5-1", "0-256", "-1", (1,), (1, 2.0), None, "1" * 50, (True, 2)])
def test_parse_xor_keys_rejects(keys):
    with pytest.raises(ParseError):
        parse_xor_keys(keys)


def test_variant_of_without_variants_or_with_truncated_matches():
    plain = compile_pattern("ab", "string")
    assert plain.variant_of(Match(0, 2, b"ab")) == ""
    xor = compile_pattern("ab", "string", variant="xor", xor_keys="1-2")
    assert xor.variant_of(Match(0, 2, b"")) == ""
    assert xor.variant_of(Match(0, 2, b"zz")) == ""  # not one of the forms
    assert xor.variant_of(Match(0, 9000, bytes([ord("a") ^ 1]))) == "xor 0x01"  # truncated: the first byte decides
    two = compile_pattern("ab", "string", encoding="ascii+utf16le", variant="xor", xor_keys="1-1")
    assert two.variant_of(Match(0, 9000, b"\x60")) == ""  # truncated and ambiguous


# --------------------------------------------------------------------------
# integer values
# --------------------------------------------------------------------------
@pytest.mark.parametrize(
    "text, value",
    [("0x401000", 0x401000), ("4198400", 4198400), ("-1", -1), ("+7", 7), ("0b1010", 10), ("0o17", 15),
     ("0X1F", 31), ("1_000", 1000), ("  42 ", 42), ("010", 10), ("-0x10", -16)],
)
def test_parse_value(text, value):
    assert parse_value(text) == value


@pytest.mark.parametrize("text", ["", "-", "0x", "12a", "0xZ", "0b12", "1.5", "x" * 81, None])
def test_parse_value_rejects(text):
    with pytest.raises(ParseError):
        parse_value(text)


def test_value_bytes():
    assert value_bytes(0x401000, 4, "little") == [("little endian", b"\x00\x10\x40\x00")]
    assert value_bytes(0x401000, 4, "big") == [("big endian", b"\x00\x40\x10\x00")]
    assert value_bytes(-1, 2, "both") == [("little endian", b"\xff\xff")]  # identical forms collapse
    assert value_bytes(0x1234, 2, "both") == [("little endian", b"\x34\x12"), ("big endian", b"\x12\x34")]
    assert value_bytes(-128, 1, "little") == [("little endian", b"\x80")]
    for value, width in ((256, 1), (-129, 1), (1 << 64, 8)):
        with pytest.raises(ParseError):
            value_bytes(value, width, "little")
    with pytest.raises(ParseError):
        value_bytes(1, 3, "little")
    with pytest.raises(ParseError):
        value_bytes(1, 4, "middle")


def test_value_patterns():
    pattern = compile_pattern("0x401000", "value", width=4, endian="little")
    data = b"\x00\x10\x40\x00" + b"\x00\x40\x10\x00" + (0x401000).to_bytes(8, "little")
    assert offsets(pattern, data) == [0, 8]
    assert pattern.canonical == "0x401000 (32-bit, little endian): 00 10 40 00"
    both = compile_pattern("0x401000", "value", width=4, endian="both")
    found = both.find_all(data)
    assert [m.offset for m in found] == [0, 4, 8]
    assert [both.variant_of(m) for m in found] == ["little endian", "big endian", "little endian"]
    assert both.canonical == "0x401000 (32-bit, little and big endian): 00 10 40 00 / 00 40 10 00"
    pointer = compile_pattern("0x401000", "value", width=8)
    assert offsets(pointer, data) == [8] and (pointer.min_length, pointer.max_length) == (8, 8)
    negative = compile_pattern("-2", "value", width=2, endian="big")
    assert negative.canonical.startswith("-0x2 (16-bit, big endian): FF FE")
    same = compile_pattern("0", "value", width=2, endian="both")
    assert same.canonical == "0x0 (16-bit, little and big endian): 00 00"
    for kwargs in ({"width": "4"}, {"width": True}, {"endian": 1}, {"width": 16}):
        with pytest.raises(ParseError):
            compile_pattern("1", "value", **kwargs)
    with pytest.raises(ParseError):
        compile_pattern("1", "value", ignore_case=True)


def test_value_kind_aliases():
    for alias in ("value", "integer", "int", "constant"):
        assert compile_pattern("1", alias, width=1).kind == "value"


# --------------------------------------------------------------------------
# regular expression extras
# --------------------------------------------------------------------------
def test_regex_anchor_detection():
    def anchors(text):
        pattern = compile_pattern(text, "regex")
        return pattern.start_anchored, pattern.end_anchored

    assert anchors("^MZ") == (True, False)
    assert anchors(r"\AMZ") == (True, False)
    assert anchors("MZ$") == (False, True)
    assert anchors(r"MZ\Z") == (False, True)
    assert anchors("^(?:MZ|PE)$") == (True, True)
    assert anchors("(^MZ|^PE)") == (True, False)
    assert anchors("(?:^MZ|PE)") == (False, False)
    assert anchors("(?m)^MZ") == (False, False)
    assert anchors("(?m:^MZ)") == (False, False)
    assert anchors("MZ") == (False, False)
    assert anchors("(?:^)?MZ") == (False, False)
    if sys.version_info >= (3, 11):  # atomic groups are new in Python 3.11
        assert anchors("(?>^MZ)") == (True, False)


def test_regex_anchor_detection_failures_fall_back(monkeypatch):
    import re

    import deep_search.core.pattern as pattern_module

    monkeypatch.setattr(pattern_module, "_parser_module", lambda: None)
    assert compile_pattern("^MZ", "regex").start_anchored is False

    class Broken:
        AT = SUBPATTERN = BRANCH = object()

        @staticmethod
        def parse(source, flags):
            raise RuntimeError("private API changed")

    monkeypatch.setattr(pattern_module, "_parser_module", lambda: Broken)
    assert compile_pattern("^MZ", "regex").start_anchored is False
    monkeypatch.setattr(pattern_module, "_parser_module", lambda: getattr(re, "_parser", None) or re.sre_parse)
    assert pattern_module._edge_anchor(Broken, object(), True) is False  # not iterable
    assert pattern_module._edge_anchor(Broken, [], True) is False


def test_regex_capture_groups():
    pattern = compile_pattern(r"v(?P<major>\d+)\.(\d+)(x)?", "regex")
    assert pattern.group_names == ("major", None, None)
    found = pattern.find_all(b"..v12.5..")
    assert found[0].groups == ((1, 3), (4, 5), None)
    assert compile_pattern("MZ", "regex").group_names == ()
    many = compile_pattern("".join("(%s)" % chr(65 + i) for i in range(20)), "regex")
    assert len(many.group_names) == 16 and len(many.find_all(bytes(range(65, 85)))[0].groups) == 16


# --------------------------------------------------------------------------
# YARA line comments in one-line patterns
# --------------------------------------------------------------------------
@pytest.mark.parametrize(
    "text, hidden",
    [
        ("4D 5A // MZ 90 00", "MZ 90 00"),
        ("{ 4D 5A // header 90 00 }", "header 90 00 }"),
        ("4D 5A // just a comment", None),
        ("4D 5A // ab", "ab"),
        ("4D 5A // MZ\n90 00", None),
        ("4D 5A /* // 90 */ 00", None),
        ("4D 5A /* x */ // 90", "90"),
        ("4D 5A", None),
        (5, None),
    ],
)
def test_hidden_by_line_comment(text, hidden):
    assert hidden_by_line_comment(text) == hidden


def test_string_elements_keeps_its_signature():
    assert string_elements("ab") == (B(0x61), B(0x62))
    assert string_elements("a", "ascii", null_terminated=True) == (B(0x61), B(0x00))
    both = string_elements("a", "ascii+utf16le")
    assert isinstance(both[0], Alternation)


# --------------------------------------------------------------------------
# compile cost of long XOR + ignore case strings
# --------------------------------------------------------------------------
def test_ignore_case_forms_count_against_the_variant_limit():
    # "A" with ignore case is a choice of two bytes: 3 elements for 1 byte, which take about as long to compile as
    # 5 literal bytes.  The byte total alone let "Ab" * 4000 with XOR keys 1-255 through, and compiling it took
    # minutes with no way to cancel; counting 3 per byte still let "Ab" * 1370 through (25 s on Python 3.10).
    keys = dict(variant="xor", xor_keys=(1, 255), ignore_case=True)
    assert pattern_module._compile_cost(string_elements("A", ignore_case=True), 1) == 5
    longest = pattern_module.MAX_VARIANT_COST // (5 * 255)
    check_pattern("A" * longest, "string", **keys)
    for check in (check_pattern, compile_pattern):
        for text in ("A" * (longest + 1), "Ab" * 1370, "Ab" * 4000):
            with pytest.raises(ParseError) as info:
                check(text, "string", **keys)
            assert "too many variants" in str(info.value)
    # without ignore case elements and bytes are equal, so the byte limit decides as before
    check_pattern("x" * (MAX_VARIANT_BYTES // 255), "string", variant="xor", xor_keys=(1, 255))


def test_variant_regexes_are_compiled_only_when_a_match_needs_them():
    pattern = compile_pattern("secret", "string", variant="xor", xor_keys=(1, 255))
    assert len(pattern.variants) == 255
    assert not any("regex" in vars(variant) for variant in pattern.variants)  # nothing compiled up front
    found = pattern.find_all(b"..." + bytes(byte ^ 0x5A for byte in b"secret") + b"...")
    assert [pattern.variant_of(match) for match in found] == ["xor 0x5a"]
    assert [variant.label for variant in pattern.variants if "regex" in vars(variant)] == ["xor 0x5a"]


def test_byte_classes_are_built_once_per_distinct_byte_set(monkeypatch):
    matcher_module._byte_class.cache_clear()
    calls = []
    original = matcher_module._class_body

    def counting(values):
        calls.append(1)
        return original(values)

    monkeypatch.setattr(matcher_module, "_class_body", counting)
    pattern = compile_pattern("Ab" * 20, "string", variant="xor", xor_keys=(1, 255), ignore_case=True)
    assert len(pattern.variants) == 255
    # 40 characters x 255 keys case classes, but only 128 distinct byte pairs {x, x ^ 0x20}
    assert len(calls) <= 2 * 256, len(calls)
    matcher_module._byte_class.cache_clear()


def test_compiling_a_text_string_can_be_cancelled():
    keys = dict(variant="xor", xor_keys=(1, 255), ignore_case=True)
    with pytest.raises(CompileCancelled) as info:
        compile_pattern("secret", "string", cancelled=lambda: True, **keys)
    assert isinstance(info.value, DeepSearchError) and not isinstance(info.value, ParseError)
    calls = []

    def after(count):
        def cancelled():
            calls.append(1)
            return len(calls) > count
        return cancelled

    # polled while the 255 XOR forms are built: it stops at the first poll that asks it to
    with pytest.raises(CompileCancelled):
        compile_pattern("secret", "string", cancelled=after(10), **keys)
    assert len(calls) == 11
    with pytest.raises(CompileCancelled):  # a callback that fails stops it too
        compile_pattern("secret", "string", cancelled=lambda: 1 / 0, **keys)
    # not cancelled: the pattern is the one compiled without a callback
    calls.clear()
    polled = compile_pattern("secret", "string", cancelled=after(1 << 30), **keys)
    plain = compile_pattern("secret", "string", **keys)
    assert len(calls) > 255
    assert polled.regex.pattern == plain.regex.pattern and polled.canonical == plain.canonical
    assert [variant.label for variant in polled.variants] == [variant.label for variant in plain.variants]
    # the other kinds compile in a bounded, short time and do not poll
    assert compile_pattern("4D 5A", "hex", cancelled=lambda: 1 / 0).min_length == 2
