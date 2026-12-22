"""Text that Binary Ninja's form API cannot encode never reaches it."""

from __future__ import annotations

import json
import random

import pytest

from deep_search.core.errors import ParseError
from deep_search.core.query import SearchQuery, dump_json, state_from_json, state_to_json
from deep_search.core.textutil import has_lone_surrogate, latin1_label, utf8_safe


def test_latin1_label_escapes_only_characters_above_latin1():
    assert latin1_label("hex 4D 5A") == "hex 4D 5A"
    assert latin1_label("caf\u00e9 \u00ff") == "caf\u00e9 \u00ff"  # Latin-1 is kept as it is
    assert latin1_label("\u30d1\u30b9") == "\\u30d1\\u30b9"
    assert latin1_label("\u03a3") == "\\u03a3"
    assert latin1_label("\U0001f600") == "\\U0001f600"
    assert latin1_label("\ud800") == "\\ud800"
    assert latin1_label("") == ""


def test_lone_surrogates_are_found_and_escaped_for_utf8():
    assert not has_lone_surrogate("abc \u30d1 \U0001f600")
    assert has_lone_surrogate("a\udc80") and has_lone_surrogate("\ud800")
    assert utf8_safe("\u30d1\u30b9") == "\u30d1\u30b9"  # valid text is untouched
    assert utf8_safe("a\udc80b") == "a\\udc80b"
    assert utf8_safe("\ud800\udfff") == "\\ud800\\udfff"


def test_helpers_always_produce_encodable_text():
    rng = random.Random(0xD5)
    for _ in range(2000):
        text = "".join(chr(rng.choice([rng.randint(0, 0xFF), rng.randint(0, 0xFFFF), rng.randint(0, 0x10FFFF)]))
                       for _ in range(rng.randint(0, 20)))
        latin1_label(text).encode("charmap")
        utf8_safe(text).encode("utf-8")
        assert utf8_safe(text) == text or has_lone_surrogate(text)


@pytest.mark.parametrize("values", [
    {"kind": "string", "text": "pass\udc80word"},
    {"kind": "il", "text": "\ud800"},
    {"kind": "il", "text": "call", "function_filter": "main\udfff"},
])
def test_queries_with_a_lone_surrogate_are_rejected(values):
    with pytest.raises(ParseError):
        SearchQuery(**values)


def test_non_latin1_queries_are_still_valid():
    query = SearchQuery("string", "\u30d1\u30b9\u30ef\u30fc\u30c9", encoding="cp932")
    assert query.text == "\u30d1\u30b9\u30ef\u30fc\u30c9"
    assert "\u30d1" in query.history_label()  # the label keeps the text; the plugin escapes it for choice lists
    latin1_label(query.history_label()).encode("charmap")


def test_a_stored_entry_with_a_lone_surrogate_is_kept_unread_not_dropped():
    good = SearchQuery("hex", "4D").to_dict()
    broken = {"kind": "string", "text": "pass\udc80word", "encoding": "utf8"}
    document = dump_json({"version": 1, "queries": [good, broken], "highlights": []})
    state = state_from_json(document)
    assert state.history == (SearchQuery("hex", "4D"),)
    assert state.unread_queries == (broken,) and state.dropped_queries == 1
    again = json.loads(state_to_json(state.history, state.highlights, state.unread_queries))
    assert again["queries"] == [good, broken]  # written back unchanged for a later version
