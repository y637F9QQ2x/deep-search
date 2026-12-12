"""Usability fixes: scope labels, slow-regex warnings, history feedback, IL scopes, form conflicts, wrap-around."""

from __future__ import annotations

import binaryninja
from deep_search import bn_adapter, plugin
from deep_search.core.query import SearchQuery

OTHER = "Other encodings (Python codec names, e.g. cp932+utf16be)"
VARIANT = "Search the text"
XOR = "XOR keys (e.g. 1-255 or 0x20)"
DATA_ONLY = binaryninja.SegmentFlag.SegmentReadable


def answer(*responses):
    binaryninja.FORM_RESPONSES.extend(responses)


def last_message():
    return binaryninja.MESSAGES[-1][1]


def summary_notes(outcome_view):
    _title, _markdown, text = outcome_view.reports[-1]
    return text


# --------------------------------------------------------------------------
# scope label
# --------------------------------------------------------------------------
def test_whole_view_label_says_what_it_searches():
    label = dict(plugin.SCOPE_CHOICES)["view"]
    assert "including gaps" not in label and "every segment" in label


# --------------------------------------------------------------------------
# slow regular expressions
# --------------------------------------------------------------------------
def test_regex_hint_recommends_bounded_repeats():
    assert "{8,256}" in plugin.HINTS["regex"]


def test_a_slow_regex_is_warned_about_in_the_report(sample_view):
    sample_view.write(0x401200, b"printable text\x00")
    outcome = plugin.execute_byte_search(sample_view, SearchQuery("regex", r"[\x20-\x7e]{8,}\x00"))
    assert [hit.address for hit in outcome.hits] == [0x401010, 0x401200, 0x402100]
    markdown = summary_notes(sample_view)
    assert "unbounded repeat" in markdown and "{8,256}" in markdown
    plugin.execute_byte_search(sample_view, SearchQuery("regex", r"[\x20-\x7e]{8,256}\x00"))
    assert "unbounded repeat" not in summary_notes(sample_view)
    plugin.execute_byte_search(sample_view, SearchQuery("regex", r"[\x20-\x7e]{8,}", overlapping=True))
    assert "unbounded repeat" in summary_notes(sample_view)


# --------------------------------------------------------------------------
# history feedback
# --------------------------------------------------------------------------
def test_removing_a_search_from_the_history_says_so(sample_view):
    first, second = SearchQuery("hex", "4D 5A"), SearchQuery("hex", "90", scope="data")
    bn_adapter.add_to_history(sample_view, first, 5)
    bn_adapter.add_to_history(sample_view, second, 5)
    answer({"Search": 0, "Action": 2})
    assert plugin.cmd_history(sample_view) is None
    assert last_message() == "Removed hex 90 in non-executable segments from the search history (1 search left)."
    assert bn_adapter.load_history(sample_view) == [first]
    answer({"Search": 0, "Action": 2})
    plugin.cmd_history(sample_view)
    assert last_message() == "Removed hex 4D 5A from the search history (0 searches left)."
    assert binaryninja.MESSAGES[-1][3] == binaryninja.MessageBoxIcon.InformationIcon


def test_history_changes_that_cannot_be_stored_are_reported(sample_view, monkeypatch):
    bn_adapter.add_to_history(sample_view, SearchQuery("hex", "4D 5A"), 5)
    monkeypatch.setattr(bn_adapter, "remove_from_history", lambda bv, query=None: False)
    answer({"Search": 0, "Action": 2})
    plugin.cmd_history(sample_view)
    assert last_message().startswith("Could not remove hex 4D 5A from the search history")
    assert binaryninja.MESSAGES[-1][3] == binaryninja.MessageBoxIcon.ErrorIcon
    answer({"Search": 0, "Action": 3})
    binaryninja.MESSAGE_RESPONSES.append(binaryninja.MessageBoxButtonResult.YesButton)
    plugin.cmd_history(sample_view)
    assert last_message().startswith("Could not clear the search history")


# --------------------------------------------------------------------------
# IL scope of a changed search
# --------------------------------------------------------------------------
HELPER_SEARCH = SearchQuery("il", "push", il_level="disassembly", il_scope="function", il_range=(0x400045, 0x400046))


def test_changing_a_function_search_keeps_its_function(sample_view):
    sample_view.offset = 0x400012  # in check_mz, not in helper
    answer({})
    task = plugin._edit_and_run(sample_view, HELPER_SEARCH)
    assert task.query == HELPER_SEARCH  # was widened to all functions
    fields = binaryninja.FORMS[-1][1]
    scope_field = next(field for field in fields if getattr(field, "prompt", None) == "Search in")
    assert scope_field.choices == ["All functions", "The current function (check_mz)",
                                   "The function at 0x400045 (helper)"]
    assert scope_field.default == 2
    # the current function can still be chosen instead
    answer({"Search in": 1})
    assert plugin._edit_and_run(sample_view, HELPER_SEARCH).query.il_range == (0x400012, 0x400013)


def test_changing_a_function_search_outside_any_function(sample_view):
    sample_view.offset = 0x401000
    answer({})
    assert plugin._edit_and_run(sample_view, HELPER_SEARCH).query == HELPER_SEARCH
    fields = binaryninja.FORMS[-1][1]
    scope_field = next(field for field in fields if getattr(field, "prompt", None) == "Search in")
    assert scope_field.choices == ["All functions", "The function at 0x400045 (helper)"]


def test_the_il_form_remembers_the_search_in_choice(sample_view):
    # IL Text... after a search of one function starts with "The current function" again
    sample_view.offset = 0x400012
    answer({})
    form = plugin.ask_il_query(HELPER_SEARCH, sample_view)
    assert form.query.il_scope == "function" and form.query.il_range == (0x400012, 0x400013)
    # in the same function there is only one function choice, and it is preselected
    sample_view.offset = 0x400048
    answer({})
    form = plugin.ask_il_query(HELPER_SEARCH, sample_view, keep_function=True)
    assert form.query.il_range == (0x400048, 0x400049)
    assert binaryninja.FORMS[-1][1][4].choices == ["All functions", "The current function (helper)"]
    # after a search of all functions the default stays "All functions"
    answer({})
    everything = SearchQuery("il", "push", il_level="disassembly")
    assert plugin.ask_il_query(everything, sample_view).query.il_scope == "all"


# --------------------------------------------------------------------------
# Text String form conflicts
# --------------------------------------------------------------------------
def test_typed_encodings_are_not_ignored_silently():
    answer({"Pattern": "pass", OTHER: "cp932"}, {})
    form = plugin.ask_byte_query("string")
    message = binaryninja.MESSAGES[0][1]
    assert "'Other encodings' was set to 'cp932'" in message and "'Text encoding' is 'ASCII'" in message
    assert "Other: the codec names typed below" in message
    assert form.query == SearchQuery("string", "pass")  # confirmed with a second OK: ASCII as chosen
    # choosing "Other" after the warning searches the typed codec
    answer({"Pattern": "pass", OTHER: "cp932"},
           {"Text encoding": plugin._index(plugin.ENCODING_CHOICES, "other")})
    assert plugin.ask_byte_query("string").query.encoding == "cp932"


def test_typed_xor_keys_are_not_ignored_silently():
    answer({"Pattern": "pass", XOR: "0x20"}, {VARIANT: 1})
    form = plugin.ask_byte_query("string")
    assert "'XOR keys' was set to '0x20'" in binaryninja.MESSAGES[0][1]
    assert form.query == SearchQuery("string", "pass", variant="xor", xor_keys=(0x20, 0x20))


def test_the_text_string_form_compiles_nothing_and_the_search_compiles_once(sample_view, monkeypatch):
    # compiling 8000 characters with XOR keys 1-255 (2 million elements) on the UI thread froze it for seconds
    import deep_search.core.pattern as pattern_module
    import deep_search.core.query as query_module

    real = pattern_module.compile_pattern
    calls = []

    def counting(text, kind, **options):
        calls.append((len(text), kind, options.get("variant")))
        return real("Hello", "string")  # any small pattern: the real compile of this text takes seconds

    monkeypatch.setattr(pattern_module, "compile_pattern", counting)
    monkeypatch.setattr(query_module, "compile_pattern", counting)
    answer({"Pattern": "x" * 8000, VARIANT: 1, XOR: "1-255"})
    form = plugin.ask_byte_query("string")
    assert form.query == SearchQuery("string", "x" * 8000, variant="xor", xor_keys=(1, 255))
    assert calls == []
    task = plugin.start_search(sample_view, form.query)
    assert task.error is None and calls == [(8000, "string", "xor")]
    assert [hit.address for hit in task.outcome.hits] == [0x401010]


def test_text_string_problems_reopen_the_form_with_the_problem_marked():
    answer({"Pattern": "caf\u00e9"},
           {"Pattern": "x", "Text encoding": plugin._index(plugin.ENCODING_CHOICES, "other"), OTHER: "nope_codec"},
           {"Pattern": "x", "Text encoding": 0, "Ignore case": True, VARIANT: 2},
           {"Pattern": "x" * 9000, "Ignore case": False, VARIANT: 1},
           {"Pattern": "ok", VARIANT: 0})
    form = plugin.ask_byte_query("string")
    assert form.query == SearchQuery("string", "ok")
    texts = [text for _title, text, _buttons, _icon in binaryninja.MESSAGES]
    assert len(texts) == 4 and len(binaryninja.FORMS) == 5
    assert texts[0].startswith("Invalid text string: character") and "cannot be encoded as ascii" in texts[0]
    assert texts[0].endswith("At character 4: caf>>\u00e9")
    assert "unknown encoding 'nope_codec'" in texts[1]
    assert "ignore case cannot be combined with base64" in texts[2]
    assert "too many variants" in texts[3]
    assert binaryninja.FORMS[4][1][1].default == "x" * 9000  # each form shows what was typed


def test_values_carried_over_from_the_last_search_are_no_conflict():
    template = SearchQuery("string", "pass", encoding="cp932", variant="xor", xor_keys=(1, 3))
    answer({"Text encoding": 0, VARIANT: 0})
    form = plugin.ask_byte_query("string", template)
    assert form.query == SearchQuery("string", "pass")
    assert binaryninja.MESSAGES == []
    assert plugin._string_conflict("hex", "ascii", "cp932", "", "plain", "1", "2") == ""


# --------------------------------------------------------------------------
# Find Next / Previous wrap around
# --------------------------------------------------------------------------
def test_find_wrapping(sample_view):
    query = SearchQuery("hex", "4D 5A")
    assert bn_adapter.find_wrapping(sample_view, query, 0x400000, True) == (0x400013, False)
    assert bn_adapter.find_wrapping(sample_view, query, 0x401100, True) == (0x400013, True)
    assert bn_adapter.find_wrapping(sample_view, query, 0x400013, False) == (0x401100, True)
    assert bn_adapter.find_wrapping(sample_view, query, 0x402000, False) == (0x401100, False)
    # the only match is the one at the cursor: wrapping comes back to it
    single = SearchQuery("hex", "4D 5A 90")
    assert bn_adapter.find_wrapping(sample_view, single, 0x401100, True) == (0x401100, True)
    assert bn_adapter.find_wrapping(sample_view, single, 0x401100, False) == (0x401100, True)
    assert bn_adapter.find_wrapping(sample_view, SearchQuery("hex", "DE AD"), 0x400000, True) == (None, False)
    # cancelled: no second search
    assert bn_adapter.find_wrapping(sample_view, query, 0x401100, True, cancelled=lambda: True) == (None, False)


def test_find_wrapping_in_an_empty_scope():
    bv = binaryninja.BinaryView(b"MZ" * 8, start=0x1000)
    bv.add_segment(0x1000, 0x10, DATA_ONLY)
    query = SearchQuery("hex", "4D 5A", scope="executable")
    assert bn_adapter.find_wrapping(bv, query, 0x1000, True) == (None, False)
    assert bn_adapter.find_wrapping(bv, SearchQuery("hex", "4D 5A"), 0x100E, True) == (0x1000, True)
