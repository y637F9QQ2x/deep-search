"""Whole-word and regular-expression IL text matching, and the new query fields."""

from __future__ import annotations

import json

import pytest

from deep_search.core.errors import ParseError
from deep_search.core.query import (
    IL_LEVELS,
    SCOPES,
    SearchQuery,
    forget,
    history_from_json,
    history_to_json,
)
from deep_search.core.text_search import collapse_text, compile_line_regex, line_matcher, search_il_text

LINES = [
    (0x10, "mov     eax, dword [rsp + 0x10]"),
    (0x14, "mov     eax_1, 0x5a4d"),
    (0x18, "call    CryptAcquireContextA"),
    (0x1C, "reax = 1"),
    (0x20, "call    malloc"),
    (0x24, "x = calloc(0x10)"),
]


def found(query, mode, case_sensitive=False):
    return [address for address, _text in search_il_text(LINES, query, case_sensitive, mode=mode)]


# --------------------------------------------------------------------------
# match modes
# --------------------------------------------------------------------------
def test_substring_mode_is_the_default():
    assert found("eax", "substring") == [0x10, 0x14, 0x1C]
    assert [a for a, _t in search_il_text(LINES, "eax")] == [0x10, 0x14, 0x1C]


def test_whole_word_mode():
    assert found("eax", "word") == [0x10]
    assert found("EAX", "word") == [0x10]
    assert found("EAX", "word", case_sensitive=True) == []
    assert found("mov eax", "word") == [0x10]
    assert found("[rsp+0x10]", "word") == [0x10]  # punctuation at the edges needs no word boundary
    assert found("+0x10", "word") == [0x10]
    assert found("Crypt", "word") == []
    assert found("0x10", "word") == [0x10, 0x24]


def test_regex_mode():
    assert found(r"call.*(malloc|calloc)", "regex") == [0x20]
    assert found(r"\bcalloc\(", "regex") == [0x24]
    assert found(r"\[rsp \+ 0x[0-9a-f]+\]", "regex") == [0x10]  # spaces are kept as shown
    assert found(r"mov eax,", "regex") == [0x10]  # runs of spaces are collapsed
    assert found(r"crypt", "regex") == [0x18]
    assert found(r"crypt", "regex", case_sensitive=True) == []
    assert found(r"^call", "regex") == [0x18, 0x20]


@pytest.mark.parametrize("query", ["a*", "", "   ", "(x)?", "^"])
def test_regexes_that_match_every_line_are_rejected(query):
    with pytest.raises(ParseError):
        line_matcher(query, mode="regex")


@pytest.mark.parametrize("query", ["(", "[a-", "a{2,1}", "(" * 70 + "a" + ")" * 70])
def test_invalid_regexes_are_reported(query):
    with pytest.raises(ParseError) as info:
        line_matcher(query, mode="regex")
    assert "regular expression" in str(info.value)


def test_regex_compilation_failures_become_parse_errors(monkeypatch):
    import deep_search.core.text_search as module

    def explode(*args):
        raise RecursionError("too deep")

    monkeypatch.setattr(module.re, "compile", explode)
    with pytest.raises(ParseError) as info:
        compile_line_regex("a", True)
    assert "rejected" in str(info.value)


def test_regex_error_position():
    with pytest.raises(ParseError) as info:
        line_matcher("ab(", mode="regex")
    assert info.value.position == 2


def test_line_matcher_argument_checks():
    with pytest.raises(ParseError):
        line_matcher(5)
    with pytest.raises(ParseError):
        line_matcher("x" * 5000)
    with pytest.raises(ParseError):
        line_matcher("x", case_sensitive="yes")
    with pytest.raises(ParseError):
        line_matcher("x", mode="glob")
    with pytest.raises(ParseError):
        line_matcher(" ", mode="word")
    assert line_matcher(r"\(", mode="regex")("f(x)")


def test_collapse_text():
    assert collapse_text("  a \t b\n") == "a b"


# --------------------------------------------------------------------------
# new query fields
# --------------------------------------------------------------------------
def test_il_query_fields_and_defaults():
    query = SearchQuery("il", "eax", match_mode="word", il_scope="function", il_range=[0x400010, 0x400011],
                        function_filter="  check  ", il_level="pseudo_c")
    assert (query.match_mode, query.il_scope, query.il_range, query.function_filter) == (
        "word", "function", (0x400010, 0x400011), "check")
    assert query.label() == "pseudo_c word 'eax' (case-sensitive)"
    assert query.scope_text() == "in the function at 0x400010 named *check*"
    assert query.history_label() == "pseudo_c word 'eax' (case-sensitive) in the function at 0x400010 named *check*"
    regex = SearchQuery("il", "call.*malloc", match_mode="regex", ignore_case=True, il_scope="selection",
                        il_range=(0x10, 0x20))
    assert regex.label() == "hlil regex /call.*malloc/"
    assert regex.scope_text() == "in functions overlapping 0x10-0x20"
    assert set(IL_LEVELS) >= {"pseudo_c", "llil_ssa", "mlil_ssa", "hlil_ssa"}


@pytest.mark.parametrize(
    "kwargs",
    [
        {"match_mode": "fuzzy"},
        {"il_scope": "everything"},
        {"il_scope": "function"},
        {"il_scope": "selection", "il_range": (5, 5)},
        {"il_scope": "all", "il_range": (1, 2)},
        {"function_filter": 5},
        {"function_filter": "x" * 300},
    ],
)
def test_invalid_il_queries(kwargs):
    with pytest.raises(ParseError):
        SearchQuery("il", "x", **kwargs)


def test_byte_queries_reset_il_fields_and_vice_versa():
    query = SearchQuery("hex", "4D", match_mode="regex", il_scope="function", il_range=(1, 2), function_filter="f",
                        variant="xor", xor_keys="1-2", null_terminated=True, width=8, endian="big")
    assert query == SearchQuery("hex", "4D")
    string = SearchQuery("string", "x", variant="base64", xor_keys="1-2")
    assert string.xor_keys == (1, 255)  # only an XOR search keeps its keys
    xor = SearchQuery("string", "x", variant="xor", xor_keys="0x10-0x20")
    assert xor.xor_keys == (0x10, 0x20)


def test_string_and_value_query_labels():
    assert SearchQuery("string", "pw", variant="xor", xor_keys="1-255").label() == 'string "pw" (ascii, xor 0x01-0xff)'
    assert SearchQuery("string", "pw", variant="xor", xor_keys="7").label() == 'string "pw" (ascii, xor 0x07)'
    assert SearchQuery("string", "pw", variant="base64").label() == 'string "pw" (ascii, base64)'
    assert SearchQuery("string", "pw", variant="base64wide", null_terminated=True).label() == (
        'string "pw" (ascii, NUL-terminated, base64 and base64 wide)')
    assert SearchQuery("value", " 0x401000 ").label() == "value 0x401000 (32-bit LE)"
    assert SearchQuery("value", "1", width=8, endian="big").label() == "value 1 (64-bit BE)"
    assert SearchQuery("value", "1", width=2, endian="both").label() == "value 1 (16-bit LE+BE)"


@pytest.mark.parametrize("kwargs", [{"width": 3}, {"width": "4"}, {"endian": "middle"}, {"width": True}])
def test_invalid_value_queries(kwargs):
    with pytest.raises(ParseError):
        SearchQuery("value", "1", **kwargs)


@pytest.mark.parametrize("kwargs", [{"variant": "rot13"}, {"variant": "xor", "xor_keys": "300"},
                                    {"null_terminated": "yes"}])
def test_invalid_string_queries(kwargs):
    with pytest.raises(ParseError):
        SearchQuery("string", "x", **kwargs)


def test_compile_passes_the_new_options():
    assert SearchQuery("value", "0x10", width=2, endian="big").compile().regex_source == b"\\x00\\x10"
    assert len(SearchQuery("string", "ab", variant="xor", xor_keys="1-3").compile().variants) == 3


def test_check_validates_byte_and_il_queries():
    SearchQuery("hex", "4D").check()
    SearchQuery("il", "a+", match_mode="regex").check()
    with pytest.raises(ParseError):
        SearchQuery("hex", "4G").check()
    with pytest.raises(ParseError):
        SearchQuery("il", "a*", match_mode="regex").check()


def test_scope_text_of_byte_searches():
    assert SearchQuery("hex", "4D").scope_text() == ""
    assert SearchQuery("hex", "4D", scope="executable", overlapping=True).scope_text() == (
        "in executable segments [overlapping]")
    assert SearchQuery("hex", "4D", scope="raw").scope_text() == "in raw file"
    assert SearchQuery("hex", "4D", scope="selection", selection=(0x10, 0x20)).history_label() == "hex 4D in 0x10-0x20"
    assert "raw" in SCOPES


def test_history_label_keeps_the_scope_when_truncated():
    query = SearchQuery("string", "x" * 300, scope="data")
    label = query.history_label(80)
    assert len(label) == 80 and label.endswith("in non-executable segments")
    tiny = SearchQuery("string", "x" * 300, scope="selection", selection=(1, 2)).history_label(10)
    assert len(tiny) == 10


def test_new_fields_round_trip_and_old_entries_still_load():
    queries = [
        SearchQuery("il", "a", match_mode="regex", il_scope="selection", il_range=(1, 9), function_filter="f",
                    il_level="hlil_ssa"),
        SearchQuery("string", "x", encoding="cp932+utf16be", variant="xor", xor_keys=(3, 9), null_terminated=True),
        SearchQuery("value", "-1", width=8, endian="both", scope="raw"),
    ]
    for query in queries:
        data = query.to_dict()
        assert json.loads(json.dumps(data)) == data
        assert SearchQuery.from_dict(data) == query
    assert history_from_json(history_to_json(queries)) == queries
    old = '{"version": 1, "queries": [{"kind": "hex", "text": "4D", "encoding": "ascii", "ignore_case": false,' \
          ' "overlapping": false, "scope": "segments", "il_level": "hlil", "selection": null}]}'
    assert history_from_json(old) == [SearchQuery("hex", "4D")]


@pytest.mark.parametrize(
    "data",
    [
        {"kind": "value", "text": "1", "width": "4"},
        {"kind": "value", "text": "1", "width": True},
        {"kind": "il", "text": "a", "il_scope": "selection", "il_range": "1-2"},
        {"kind": "string", "text": "a", "variant": "xor", "xor_keys": "1-2"},
        {"kind": "il", "text": "a", "match_mode": 1},
    ],
)
def test_from_dict_rejects_wrong_types_of_new_fields(data):
    with pytest.raises(ParseError):
        SearchQuery.from_dict(data)


def test_forget():
    a, b = SearchQuery("hex", "01"), SearchQuery("hex", "02")
    assert forget([a, b, "junk"], a) == [b]
    assert forget([], a) == []
