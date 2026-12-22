from __future__ import annotations

import json

import pytest

import deep_search.core.query as query_module
from deep_search.core.errors import NewerFormatError, ParseError
from deep_search.core.pattern import MAX_PATTERN_CHARS
from deep_search.core.query import (
    FORMAT_VERSION,
    MAX_HIGHLIGHTS,
    MAX_HISTORY,
    ADDRESS_LIMIT,
    MAX_JSON_INT_DIGITS,
    MAX_STATE_JSON,
    MAX_STORED_JSON,
    SearchQuery,
    StoredState,
    dump_json,
    highlights_from_json,
    highlights_to_json,
    history_from_json,
    history_to_json,
    load_json,
    remember,
    state_from_json,
    state_to_json,
)
from deep_search.core.text_search import MAX_QUERY_CHARS


# --------------------------------------------------------------------------
# SearchQuery
# --------------------------------------------------------------------------
def test_defaults_and_normalization():
    query = SearchQuery("YARA", "4D 5A")
    assert query.kind == "yara_hex" and query.scope == "segments" and query.il_level == "hlil"
    assert query.is_byte_search
    string = SearchQuery("text", "abc", encoding="Wide+ASCII", ignore_case=True)
    assert string.kind == "string" and string.encoding == "utf16le+ascii"


def test_irrelevant_options_are_reset():
    assert SearchQuery("hex", "4D", encoding="utf16le", ignore_case=True, il_level="llil") == SearchQuery("hex", "4D")
    assert SearchQuery("regex", "a", encoding="bogus").encoding == "ascii"
    il = SearchQuery("il", "call", overlapping=True, scope="selection", selection=(1, 2), encoding="x", il_level="mlil")
    assert (il.overlapping, il.scope, il.selection, il.encoding, il.il_level) == (False, "segments", None, "ascii", "mlil")
    assert not il.is_byte_search


@pytest.mark.parametrize(
    "kwargs",
    [
        {"kind": "glob", "text": "x"},
        {"kind": 5, "text": "x"},
        {"kind": "hex", "text": ""},
        {"kind": "hex", "text": None},
        {"kind": "hex", "text": "4D", "scope": "everywhere"},
        {"kind": "hex", "text": "4D", "scope": None},
        {"kind": "hex", "text": "4D", "overlapping": "no"},
        {"kind": "regex", "text": "a", "ignore_case": 1},
        {"kind": "string", "text": "a", "encoding": "ebcdic"},
        {"kind": "string", "text": "a", "encoding": None},
        {"kind": "il", "text": "a", "il_level": "pseudo"},
        {"kind": "hex", "text": "4D", "scope": "selection"},
        {"kind": "hex", "text": "4D", "scope": "selection", "selection": (5, 5)},
        {"kind": "hex", "text": "4D", "scope": "selection", "selection": (5, 2)},
        {"kind": "hex", "text": "4D", "scope": "selection", "selection": (-1, 2)},
        {"kind": "hex", "text": "4D", "scope": "selection", "selection": (1, 2, 3)},
        {"kind": "hex", "text": "4D", "scope": "selection", "selection": (1, 1 << 64)},
        {"kind": "hex", "text": "4D", "scope": "selection", "selection": "1-2"},
        {"kind": "hex", "text": "4D", "scope": "segments", "selection": (1, 2)},
        {"kind": "hex", "text": "x" * (MAX_PATTERN_CHARS + 1)},
        {"kind": "il", "text": "x" * (MAX_QUERY_CHARS + 1)},
    ],
)
def test_invalid_queries(kwargs):
    with pytest.raises(ParseError):
        SearchQuery(**kwargs)


def test_selection_queries():
    query = SearchQuery("hex", "4D", scope="selection", selection=[0x1000, 0x1010])
    assert query.selection == (0x1000, 0x1010)


def test_compile():
    assert SearchQuery("hex", "4D 5A").compile().regex_source == b"\\x4d\\x5a"
    string = SearchQuery("string", "ab", encoding="utf16le", ignore_case=True, overlapping=True).compile()
    assert string.overlapping and string.min_length == 4
    with pytest.raises(ParseError):
        SearchQuery("il", "call").compile()
    with pytest.raises(ParseError):
        SearchQuery("hex", "4G").compile()


@pytest.mark.parametrize(
    "query, label",
    [
        (SearchQuery("hex", "4D  5A\n?? 00"), "hex 4D 5A ?? 00"),
        (SearchQuery("yara_hex", "{ 4D [2] 5A }"), "YARA hex { 4D [2] 5A }"),
        (SearchQuery("regex", "MZ\\x00", ignore_case=True), "regex /MZ\\x00/i"),
        (SearchQuery("regex", "a\nb"), "regex /a\\nb/"),
        (SearchQuery("string", "Hi", encoding="ascii+utf16le", ignore_case=True), 'string "Hi" (ascii+utf16le, ignore case)'),
        (SearchQuery("il", "call  eax", il_level="llil", ignore_case=True), "llil text 'call eax'"),
        (SearchQuery("il", "x", il_level="disassembly"), "disassembly text 'x' (case-sensitive)"),
    ],
)
def test_labels(query, label):
    assert query.label() == label


def test_label_is_truncated():
    query = SearchQuery("string", "A" * 500)
    assert len(query.label()) == 120 and query.label().endswith("...")
    assert len(query.label(20)) == 20
    assert query.label(2) == "st"


def test_dict_round_trip():
    queries = [
        SearchQuery("hex", "4D 5A"),
        SearchQuery("string", "abc", encoding="utf16be", ignore_case=True, overlapping=True, scope="data"),
        SearchQuery("regex", "a+", scope="selection", selection=(0x10, 0x20)),
        SearchQuery("il", "call", il_level="mlil", ignore_case=True),
    ]
    for query in queries:
        data = query.to_dict()
        assert json.loads(json.dumps(data)) == data
        assert SearchQuery.from_dict(data) == query


def test_from_dict_validation():
    assert SearchQuery.from_dict({"kind": "hex", "text": "4D", "future_key": 1}) == SearchQuery("hex", "4D")
    for bad in (
        None,
        [],
        {"text": "4D"},
        {"kind": "hex"},
        {"kind": "hex", "text": 4},
        {"kind": "hex", "text": "4D", "overlapping": "true"},
        {"kind": "hex", "text": "4D", "scope": "selection", "selection": "0-1"},
        {"kind": "hex", "text": "4D", "scope": "selection", "selection": [1]},
    ):
        with pytest.raises(ParseError):
            SearchQuery.from_dict(bad)


# --------------------------------------------------------------------------
# history
# --------------------------------------------------------------------------
def test_remember_moves_to_front_and_caps():
    a, b, c = SearchQuery("hex", "01"), SearchQuery("hex", "02"), SearchQuery("hex", "03")
    assert remember([], a) == [a]
    assert remember([a, b], c) == [c, a, b]
    assert remember([a, b, c], b) == [b, a, c]
    assert remember([a, b, c], c, limit=2) == [c, a]
    assert remember([a, b], c, limit=0) == []
    assert remember([a, "junk", b], c) == [c, a, b]
    assert len(remember([SearchQuery("hex", "%02X" % i) for i in range(80)], a, limit=1000)) == MAX_HISTORY
    assert remember([a], b, limit="x") == [b, a]
    with pytest.raises(TypeError):
        remember([], "4D")


def test_history_round_trip_and_format():
    history = [SearchQuery("hex", "4D"), SearchQuery("il", "call"), SearchQuery("string", "x", encoding="utf8")]
    text = history_to_json(history)
    assert history_from_json(text) == history
    assert history_from_json(text.encode("utf-8")) == history
    assert history_to_json(history) == text  # deterministic
    payload = json.loads(text)
    assert payload["version"] == 1 and len(payload["queries"]) == 3
    assert history_from_json(history_to_json([])) == []
    with pytest.raises(TypeError):
        history_to_json(["4D"])
    long = [SearchQuery("hex", "%02X" % (i % 256)) for i in range(MAX_HISTORY + 10)]
    assert len(json.loads(history_to_json(long))["queries"]) == MAX_HISTORY


def test_history_drops_invalid_and_duplicate_entries():
    text = dump_json({
        "version": 1,
        "queries": [
            {"kind": "hex", "text": "4D"},
            {"kind": "hex", "text": "4D"},
            {"kind": "nope", "text": "x"},
            "garbage",
            {"kind": "string", "text": "a", "ignore_case": "yes"},
            {"kind": "regex", "text": "a+"},
        ],
    })
    assert history_from_json(text) == [SearchQuery("hex", "4D"), SearchQuery("regex", "a+")]
    many = dump_json({"version": 1, "queries": [{"kind": "hex", "text": "%04X" % i} for i in range(200)]})
    assert len(history_from_json(many)) == MAX_HISTORY


@pytest.mark.parametrize(
    "text",
    [
        "",
        "not json",
        "[]",
        "{}",
        '{"version": 2, "queries": []}',
        '{"version": 1}',
        '{"version": 1, "queries": {}}',
        '{"version": true, "queries": []}',
        b"\xff\xfe",
        None,
        12,
        "[" * 100000,
        '{"version": 1, "queries": [1e400, NaN]}',
        '{"version": 1, "queries": [%s]}' % ("9" * (MAX_JSON_INT_DIGITS + 1)),
    ],
)
def test_invalid_history_documents(text):
    with pytest.raises(ParseError):
        history_from_json(text)


@pytest.mark.parametrize("parse, key", [(history_from_json, "queries"), (highlights_from_json, "highlights")])
def test_documents_of_a_newer_version_are_told_apart(parse, key):
    newer = dump_json({"version": FORMAT_VERSION + 1, key: []})
    with pytest.raises(NewerFormatError) as info:
        parse(newer)
    assert isinstance(info.value, ParseError) and "newer Deep Search" in str(info.value)
    for older_or_corrupt in (dump_json({"version": 0, key: []}), dump_json({"version": True, key: []}),
                             dump_json({"version": "2", key: []}), "{corrupt", "[]"):
        with pytest.raises(ParseError) as info:
            parse(older_or_corrupt)
        assert not isinstance(info.value, NewerFormatError), older_or_corrupt


def test_validate_checks_without_compiling(monkeypatch):
    def never(*args, **kwargs):
        raise AssertionError("validate() must not compile a text string")

    monkeypatch.setattr(query_module, "compile_pattern", never)
    SearchQuery("string", "x" * 8000, variant="xor", xor_keys=(1, 255)).validate()
    SearchQuery("il", "call").validate()
    with pytest.raises(ParseError):
        SearchQuery("string", "x" * 9000, variant="xor", xor_keys=(1, 255)).validate()
    with pytest.raises(ParseError):
        SearchQuery("string", "x", variant="base64", ignore_case=True).validate()
    with pytest.raises(ParseError):
        SearchQuery("il", "(", match_mode="regex").validate()
    with pytest.raises(ParseError):
        SearchQuery("hex", "4G").validate()  # other kinds are compiled by check_pattern itself


def test_size_limit(monkeypatch):
    monkeypatch.setattr(query_module, "MAX_STORED_JSON", 64)
    with pytest.raises(ParseError):
        load_json("[" + "1," * 40 + "1]")
    with pytest.raises(ParseError):
        load_json(b"[" + b"1," * 40 + b"1]")
    assert MAX_STORED_JSON == 1 << 22


def test_load_json_accepts_ordinary_values():
    assert load_json('{"a": [1, -2, 3.5, "x", null, true]}') == {"a": [1, -2, 3.5, "x", None, True]}
    assert load_json(bytearray(b"[1]")) == [1]
    assert load_json("-" + "9" * MAX_JSON_INT_DIGITS) == -int("9" * MAX_JSON_INT_DIGITS)


# --------------------------------------------------------------------------
# highlight records
# --------------------------------------------------------------------------
def test_highlight_round_trip():
    records = [(0x401000, 0x401010), (0x401000, 0x401004), (0x402000, 0x402000), (0x401000, 0x401004)]
    text = highlights_to_json(records)
    assert highlights_from_json(text) == [(0x401000, 0x401004), (0x401000, 0x401010), (0x402000, 0x402000)]
    assert highlights_to_json(reversed(records)) == text
    assert highlights_from_json(highlights_to_json([])) == []
    assert highlights_from_json(highlights_to_json([[1, 2]])) == [(1, 2)]


def test_highlight_serialization_validation():
    for bad in ([(1,)], ["ab"], [(1, -2)], [(True, 2)], [(1, 1 << 64)], [(1.5, 2)]):
        with pytest.raises((TypeError, ValueError)):
            highlights_to_json(bad)


def test_highlight_parsing_drops_malformed_entries():
    text = dump_json({"version": 1, "highlights": [[1, 2], [3], "x", [4, -5], [True, 1], [6, 7], [6, 7], [1 << 64, 1]]})
    assert highlights_from_json(text) == [(1, 2), (6, 7)]
    for bad in ("{}", '{"version": 1}', '{"version": 1, "highlights": 5}', "[]", "x"):
        with pytest.raises(ParseError):
            highlights_from_json(bad)


def test_highlight_count_is_capped(monkeypatch):
    monkeypatch.setattr(query_module, "MAX_HIGHLIGHTS", 5)
    text = dump_json({"version": 1, "highlights": [[i, i] for i in range(20)]})
    assert len(highlights_from_json(text)) == 5
    assert len(json.loads(highlights_to_json((i, i) for i in range(20)))["highlights"]) == 5
    assert MAX_HIGHLIGHTS == 100_000


# --------------------------------------------------------------------------
# the state document (history and highlight records under one key)
# --------------------------------------------------------------------------
def test_state_round_trip_and_format():
    history = [SearchQuery("hex", "4D"), SearchQuery("il", "call")]
    text = state_to_json(history, [(3, 4), (1, 2), (1, 2)])
    assert state_from_json(text) == StoredState(tuple(history), ((1, 2), (3, 4)))
    assert state_from_json(text.encode("utf-8")) == state_from_json(text)
    assert state_to_json(history, [(1, 2), (3, 4)]) == text  # deterministic
    payload = json.loads(text)
    assert payload["version"] == FORMAT_VERSION and set(payload) == {"version", "queries", "highlights"}
    assert state_from_json(state_to_json([], [])) == StoredState()
    with pytest.raises(TypeError):
        state_to_json(["4D"], [])
    with pytest.raises(ValueError):
        state_to_json([], [(1, -2)])


def test_state_reads_the_lists_of_the_separate_documents_of_earlier_versions():
    history = [SearchQuery("hex", "4D")]
    assert state_from_json(history_to_json(history)) == StoredState(tuple(history), ())
    assert state_from_json(highlights_to_json([(1, 2)])) == StoredState((), ((1, 2),))


def test_state_tolerates_missing_and_malformed_parts():
    assert state_from_json('{"version": 1}') == StoredState()
    assert state_from_json('{"version": 1, "queries": {}, "highlights": "x"}') == StoredState()
    text = dump_json({"version": 1, "queries": [{"kind": "hex"}, {"kind": "hex", "text": "01"}, "x"],
                      "highlights": [[1], [2, 3], [-1, 2], [2, 3]]})
    assert state_from_json(text) == StoredState((SearchQuery("hex", "01"),), ((2, 3),))
    many = dump_json({"version": 1, "queries": [{"kind": "hex", "text": "%04X" % i} for i in range(200)]})
    assert len(state_from_json(many).history) == MAX_HISTORY


@pytest.mark.parametrize("text", ["", "{corrupt", "[]", "{}", '{"version": 0}', '{"version": true}',
                                  '{"version": "1"}', b"\xff", None, 12, "[" * 100000])
def test_invalid_state_documents(text):
    with pytest.raises(ParseError) as info:
        state_from_json(text)
    assert not isinstance(info.value, NewerFormatError)


def test_state_of_a_newer_version_is_told_apart():
    with pytest.raises(NewerFormatError) as info:
        state_from_json(dump_json({"version": FORMAT_VERSION + 1, "queries": [], "highlights": []}))
    assert isinstance(info.value, ParseError) and "newer Deep Search" in str(info.value)


def test_a_full_state_fits_its_size_cap():
    """The longest history (MAX_HISTORY texts of 4-byte characters, 12 JSON bytes each) and MAX_HIGHLIGHTS
    records of 20-digit addresses still read back: merging the two documents into one loses nothing."""
    history = [SearchQuery("string", "\U0001F600" * (MAX_PATTERN_CHARS - 2) + "%02d" % index)
               for index in range(MAX_HISTORY)]
    records = [(ADDRESS_LIMIT - 1 - index, ADDRESS_LIMIT - 1) for index in range(MAX_HIGHLIGHTS)]
    text = state_to_json(history, records)
    assert MAX_STORED_JSON < len(text) <= MAX_STATE_JSON
    state = state_from_json(text)
    assert state.history == tuple(history) and len(state.highlights) == MAX_HIGHLIGHTS
    assert MAX_STATE_JSON == 1 << 24


def test_unreadable_state_entries_are_counted_and_kept():
    from deep_search.core.query import StoredState, dump_json, state_from_json, state_to_json

    good = SearchQuery("hex", "4D").to_dict()
    other_python = {"kind": "string", "text": "x", "encoding": "no-such-codec-here"}  # a codec this Python lacks
    huge = {"kind": "string", "text": "x" * (query_module.MAX_KEPT_ENTRY_JSON + 1), "encoding": "no-such-codec"}
    document = dump_json({"version": 1, "queries": [good, other_python, "junk", huge],
                          "highlights": [[16, 17], "junk", [1, -1], [18, 19]]})
    state = state_from_json(document)
    assert state.history == (SearchQuery("hex", "4D"),) and state.highlights == ((16, 17), (18, 19))
    assert state.dropped_queries == 3 and state.dropped_highlights == 2 and state.dropped == 5
    assert state.unread_queries == (other_python,)  # objects of a bounded size are kept, nothing else
    assert state == StoredState((SearchQuery("hex", "4D"),), ((16, 17), (18, 19)))  # bookkeeping is not compared
    # written back after the history, so a version that can read it gets it again
    again = json.loads(state_to_json(state.history, state.highlights, state.unread_queries))
    assert again["queries"] == [good, other_python]
    assert state_from_json(dump_json(again)).unread_queries == (other_python,)
    full = [SearchQuery("hex", "%02X" % value) for value in range(query_module.MAX_HISTORY)]
    assert len(json.loads(state_to_json(full, (), [other_python]))["queries"]) == query_module.MAX_HISTORY
    clean = state_from_json(state_to_json(state.history, state.highlights))
    assert clean.dropped == 0 and clean.unread_queries == ()


def test_legacy_documents_report_unreadable_entries():
    from deep_search.core.query import dump_json, highlights_from_json, history_from_json

    bad = {"kind": "string", "text": "x", "encoding": "no-such-codec-here"}
    rejected = []
    assert history_from_json(dump_json({"version": 1, "queries": [bad, SearchQuery("hex", "4D").to_dict()]}),
                             rejected) == [SearchQuery("hex", "4D")]
    assert rejected == [bad]
    rejected = []
    assert highlights_from_json(dump_json({"version": 1, "highlights": [[1, 2], [3]]}), rejected) == [(1, 2)]
    assert rejected == [[3]]
    assert history_from_json(dump_json({"version": 1, "queries": [bad]})) == []  # without a list to fill
