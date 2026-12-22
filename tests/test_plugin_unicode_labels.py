"""Choice labels and pre-filled text the real form API can encode.

Binary Ninja encodes choice labels with ``charmap`` (Latin-1) and pre-filled
text as UTF-8; the stand-in API does the same, so these tests fail with
UnicodeEncodeError when unencodable text reaches a form.
"""

from __future__ import annotations

import pytest

import binaryninja
from deep_search import bn_adapter, plugin
from deep_search.core.query import SearchQuery

YES = binaryninja.MessageBoxButtonResult.YesButton
JAPANESE = "\u30d1\u30b9\u30ef\u30fc\u30c9"


@pytest.fixture
def settings():
    plugin._register_settings()
    return binaryninja.Settings()


def answer(*responses):
    binaryninja.FORM_RESPONSES.extend(responses)


def test_the_stand_in_api_encodes_choices_like_binary_ninja():
    with pytest.raises(UnicodeEncodeError):
        binaryninja.get_form_input([binaryninja.ChoiceField("Search", [JAPANESE], 0)], "t")
    with pytest.raises(UnicodeEncodeError):
        binaryninja.get_choice_input("p", "t", ["\u03a3"])
    with pytest.raises(UnicodeEncodeError):
        binaryninja.get_form_input([binaryninja.TextLineField("Text", "a\udc80")], "t")


def test_search_history_with_a_remembered_non_latin1_text_search(sample_view):
    query = SearchQuery("string", JAPANESE, encoding="cp932")
    bn_adapter.add_to_history(sample_view, query, 5)
    bn_adapter.add_to_history(sample_view, SearchQuery("hex", "4D 5A"), 5)
    answer({"Search": 1, "Action": 1}, None)
    plugin.cmd_history(sample_view)
    choices = binaryninja.FORMS[-2][1][0].choices
    assert choices[0] == "hex 4D 5A"
    assert "\\u30d1\\u30b9\\u30ef\\u30fc\\u30c9" in choices[1] and JAPANESE not in choices[1]
    # "Change it" opens the form with the text itself (pre-filled text is UTF-8, not Latin-1)
    pattern = [field for field in binaryninja.FORMS[-1][1] if getattr(field, "prompt", "") == plugin.PATTERN_PROMPT]
    assert [field.default for field in pattern] == [JAPANESE]
    answer({"Search": 1})
    assert plugin.cmd_history(sample_view).query == SearchQuery("string", JAPANESE, encoding="cp932")


def test_clear_offers_tag_groups_with_non_latin1_names(sample_view, settings):
    plugin.execute_byte_search(sample_view, SearchQuery("hex", "4D 5A"), show=False)
    sample_view.write(0x400020, "\u03a3\u03b9\u03b3\u03bc\u03b1".encode("utf-8"))
    plugin.execute_byte_search(sample_view, SearchQuery("string", "\u03a3\u03b9\u03b3\u03bc\u03b1", encoding="utf8"),
                               show=False)
    binaryninja.CHOICE_RESPONSES.append(2)
    binaryninja.MESSAGE_RESPONSES.append(YES)
    task = plugin.cmd_clear(sample_view)
    choices = binaryninja.CHOICES[-1][2]
    assert len(choices) == 3 and all(choice.encode("charmap") for choice in choices)
    assert any("\\u03a3" in choice for choice in choices)
    assert task.removed == 1
    assert [data for _a, _t, data in sample_view.all_tags()] == ["hex 4D 5A (2 bytes)"] * 2


def test_il_form_with_a_non_latin1_function_name(sample_view):
    sample_view.offset = 0x400045
    function = bn_adapter.functions_containing(sample_view, 0x400045)[0]
    function.name = "\u95a2\u6570"
    answer({"Text": "push", "Search in": 1})
    form = plugin.ask_il_query(None, sample_view)
    assert form.query.il_scope == "function"
    scope = [field for field in binaryninja.FORMS[-1][1] if getattr(field, "prompt", "") == "Search in"][0]
    assert scope.choices == ["All functions", "The current function (\\u95a2\\u6570)"]


def test_pre_filled_text_with_a_lone_surrogate_is_escaped():
    answer(None)
    assert plugin.ask_byte_query("string", None, None, None, text="pass\udc80word") is None
    pattern = [field for field in binaryninja.FORMS[-1][1] if getattr(field, "prompt", "") == plugin.PATTERN_PROMPT]
    assert [field.default for field in pattern] == ["pass\\udc80word"]
