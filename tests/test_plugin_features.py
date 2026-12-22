"""Plugin features: new form fields, error marking, new commands, history actions, saving, clearing, messages."""

from __future__ import annotations

import csv
import dataclasses
import gc
import io
import json
import threading
from types import SimpleNamespace

import pytest

import binaryninja
from deep_search import bn_adapter, plugin
from deep_search.core.errors import ParseError
from deep_search.core.query import SearchQuery

SAVE = "Save results to (optional)"
YES = binaryninja.MessageBoxButtonResult.YesButton
NO = binaryninja.MessageBoxButtonResult.NoButton
OTHER = "Other encodings (Python codec names, e.g. cp932+utf16be)"
VARIANT = "Search the text"
XOR = "XOR keys (e.g. 1-255 or 0x20)"
NUL = "Only where a NUL terminator follows"
SIZE = "Size and byte order"
FILTER = "Only functions whose name contains (optional)"


@pytest.fixture
def settings():
    plugin._register_settings()
    return binaryninja.Settings()


def answer(*responses):
    binaryninja.FORM_RESPONSES.extend(responses)


def last_message():
    return binaryninja.MESSAGES[-1][1]


def prompts(fields):
    return [getattr(field, "prompt", None) for field in fields]


# --------------------------------------------------------------------------
# byte forms
# --------------------------------------------------------------------------
def test_string_form_offers_encodings_variants_and_nul():
    answer({"Pattern": "pass", "Text encoding": plugin._index(plugin.ENCODING_CHOICES, "other"),
            OTHER: "cp932 + utf16be", VARIANT: 1, XOR: "0x10-0x20", NUL: True})
    form = plugin.ask_byte_query("string")
    assert form.query == SearchQuery("string", "pass", encoding="cp932+utf16be", variant="xor", xor_keys=(0x10, 0x20),
                                     null_terminated=True)
    fields = binaryninja.FORMS[-1][1]
    assert prompts(fields)[1:] == ["Pattern", "Text encoding", OTHER, "Ignore case", VARIANT, XOR, NUL, "Search in",
                                   "Report overlapping matches", SAVE]
    # the stored codec list comes back as "Other" with the names filled in
    answer({})
    again = plugin.ask_byte_query("string", form.query)
    assert again.query == form.query
    fields = binaryninja.FORMS[-1][1]
    assert fields[2].default == plugin._index(plugin.ENCODING_CHOICES, "other") and fields[3].default == "cp932+utf16be"
    assert fields[6].default == "16-32"


def test_string_form_errors():
    answer({"Pattern": "x", "Text encoding": plugin._index(plugin.ENCODING_CHOICES, "other")},
           {"Pattern": "x", "Text encoding": 0, VARIANT: 1, XOR: "0-300"}, {"Pattern": "x", VARIANT: 0})
    assert plugin.ask_byte_query("string").query == SearchQuery("string", "x")
    assert "type the encoding names" in binaryninja.MESSAGES[0][1]
    assert "XOR keys" in binaryninja.MESSAGES[1][1]


def test_value_form_defaults_to_the_pointer_size(sample_view):
    answer({"Pattern": "0x401000"})
    form = plugin.ask_byte_query("value", bv=sample_view)
    assert form.query == SearchQuery("value", "0x401000", width=4, endian="little")
    sample_view.arch = binaryninja.Architecture("x86_64", 8)
    sample_view.endianness = binaryninja.Endianness.BigEndian
    answer({"Pattern": "1"})
    assert plugin.ask_byte_query("value", bv=sample_view).query == SearchQuery("value", "1", width=8, endian="big")
    answer({"Pattern": "1", SIZE: plugin._index(plugin.VALUE_CHOICES, "2:both")})
    previous = plugin.ask_byte_query("value", bv=sample_view).query
    assert (previous.width, previous.endian) == (2, "both")
    answer({})
    assert plugin.ask_byte_query("value", previous, bv=sample_view).query == previous  # the template wins
    answer({})
    byte = plugin.ask_byte_query("value", SearchQuery("value", "1", width=1, endian="big"), bv=sample_view).query
    assert (byte.width, byte.endian) == (1, "little")  # one byte has no byte order
    assert plugin._arch_value_choice(SimpleNamespace()) == "4:little"
    assert plugin._arch_value_choice(SimpleNamespace(arch=SimpleNamespace(address_size=16))) == "4:little"


def test_yara_form_uses_a_multi_line_field(monkeypatch):
    answer({"Pattern": "4D 5A // MZ\n90 00"})
    form = plugin.ask_byte_query("yara_hex")
    assert form.query.compile().canonical == "4D 5A 90 00"
    assert isinstance(binaryninja.FORMS[-1][1][1], binaryninja.MultilineTextField)
    answer({"Pattern": "4D"})
    plugin.ask_byte_query("hex")
    assert type(binaryninja.FORMS[-1][1][1]) is binaryninja.TextLineField
    monkeypatch.delattr(binaryninja, "MultilineTextField")
    answer({"Pattern": "4D"})
    plugin.ask_byte_query("yara_hex")
    assert type(binaryninja.FORMS[-1][1][1]) is binaryninja.TextLineField


def test_errors_mark_the_problem_in_the_pattern():
    answer({"Pattern": "4D 5A G0 00"}, None)
    assert plugin.ask_byte_query("hex") is None
    text = binaryninja.MESSAGES[0][1]
    assert text.startswith("Invalid hex pattern: invalid character 'G' in hex pattern")
    assert text.endswith("At character 7: 4D 5A >>G0 00")
    assert "(at offset" not in text
    unknown = plugin.error_text("x", "abc", ParseError("bad"))
    assert unknown == "Invalid x: bad"
    beyond = plugin.error_text("x", "abc", ParseError("bad", 10))
    assert beyond == "Invalid x: bad"


def test_the_last_attempt_says_the_form_will_close(monkeypatch):
    monkeypatch.setattr(plugin, "MAX_FORM_ATTEMPTS", 2)
    answer({"Pattern": "4G"}, {"Pattern": "4G"})
    assert plugin.ask_byte_query("hex") is None
    assert "closes after" not in binaryninja.MESSAGES[0][1]
    assert "(The form closes after 2 invalid attempts.)" in binaryninja.MESSAGES[1][1]


def test_raw_file_scope_choice():
    answer({"Pattern": "4D", "Search in": plugin._index(plugin.SCOPE_CHOICES, "raw")})
    assert plugin.ask_byte_query("hex").query.scope == "raw"


def test_selected_bytes_prefill_and_note():
    answer({})
    form = plugin.ask_byte_query("hex", None, None, None, text="4D 5A", note="Bytes of 0x10-0x12.")
    assert form.query == SearchQuery("hex", "4D 5A")
    fields = binaryninja.FORMS[-1][1]
    assert fields[1] == "Bytes of 0x10-0x12." and fields[2].default == "4D 5A"


# --------------------------------------------------------------------------
# IL form
# --------------------------------------------------------------------------
def test_il_form_offers_the_current_function(sample_view):
    sample_view.offset = 0x400045
    answer({"Text": "push", "Search in": 1, "Match": 1, FILTER: " help "})
    form = plugin.ask_il_query(None, sample_view)
    assert form.query == SearchQuery("il", "push", ignore_case=True, match_mode="word", il_scope="function",
                                     il_range=(0x400045, 0x400046), function_filter="help")
    fields = binaryninja.FORMS[-1][1]
    assert fields[4].choices == ["All functions", "The current function (helper)"]
    # outside any function there is nothing to choose
    sample_view.offset = 0x401000
    answer({"Text": "x"})
    plugin.ask_il_query(None, sample_view)
    assert "Search in" not in prompts(binaryninja.FORMS[-1][1])


def test_il_form_for_a_selection_and_regex_errors(sample_view):
    answer({"Text": "(", "Match": 2}, {"Text": "call.*", "Match": 2})
    form = plugin.ask_il_query(None, sample_view, (0x400000, 0x400050))
    assert form.query == SearchQuery("il", "call.*", ignore_case=True, match_mode="regex", il_scope="selection",
                                     il_range=(0x400000, 0x400050))
    title, fields = binaryninja.FORMS[-1]
    assert title == "Deep Search: IL Text in 0x400000-0x400050" and "0x400000-0x400050" in fields[0]
    assert binaryninja.MESSAGES[0][1].startswith("Invalid search text: invalid regular expression")
    assert binaryninja.MESSAGES[0][1].endswith("At character 1: >>(")


def test_il_form_choices():
    assert [key for key, _label in plugin.IL_CHOICES][:2] == ["hlil", "pseudo_c"]
    assert plugin.HINTS["il"] == "Text to find in each line; extra spaces and spaces around punctuation are ignored"
    assert plugin._current_function(None) == (None, "")
    assert plugin._current_function(SimpleNamespace()) == (None, "")


# --------------------------------------------------------------------------
# running searches
# --------------------------------------------------------------------------
def test_report_title_names_the_search(sample_view):
    assert plugin.report_title(sample_view) == "Deep Search: sample.exe"
    long = SearchQuery("string", "x" * 100)
    assert plugin.report_title(sample_view, long) == "Deep Search: %s - sample.exe" % long.label(40)


def test_byte_report_notes(sample_view, settings):
    plugin.execute_byte_search(sample_view, SearchQuery("hex", "4D 5A"))
    outcome = plugin.execute_byte_search(sample_view, SearchQuery("hex", "4D 5A"))
    markdown = sample_view.reports[-1][1]
    assert "Added 0 tag\\(s\\) of type 'Deep Search'; 2 match\\(es\\) were already tagged" in markdown
    assert len(outcome.hits) == 2
    plugin.execute_byte_search(sample_view, SearchQuery("yara_hex", "4D 5A // MZ 90 00"))
    assert "this part is not searched: 'MZ 90 00'" in sample_view.reports[-1][1]
    plugin.execute_byte_search(sample_view, SearchQuery("yara_hex", "48 [-] 64"))
    assert "setting deep\\_search.unboundedOverlapKiB" in sample_view.reports[-1][1]  # Markdown-escaped
    assert "setting deep_search.unboundedOverlapKiB" in sample_view.reports[-1][2]


def test_references_follow_their_setting(sample_view, settings):
    sample_view.add_code_ref(0x400043, 0x401010)
    plugin.execute_byte_search(sample_view, SearchQuery("string", "Hello World"))
    assert "Referenced by" in sample_view.reports[-1][1]
    settings.set_bool(plugin.KEY_FIND_REFS, False)
    plugin.execute_byte_search(sample_view, SearchQuery("string", "Hello World"))
    assert "Referenced by" not in sample_view.reports[-1][1]


def test_raw_file_search_tags_only_mapped_matches(settings):
    bv = binaryninja.BinaryView(b"\x00" * 0x100, start=0x1000)
    bv.add_segment(0x1000, 0x100, binaryninja.SegmentFlag.SegmentReadable, data_offset=0x200)
    bv.set_raw(b"MZ" + b"\x00" * 0x20E + b"MZ" + b"\x00" * 0x10)
    outcome = plugin.execute_byte_search(bv, SearchQuery("hex", "4D 5A", scope="raw"))
    assert [hit.address for hit in outcome.hits] == [None, 0x1010]
    assert bv.all_tags() == [(0x1010, "Deep Search", "hex 4D 5A (2 bytes)")]
    assert "| 1 | 0x0 | not mapped |" in bv.reports[-1][1]


def test_progress_messages_while_describing_hits(sample_view, monkeypatch):
    monkeypatch.setattr(bn_adapter, "STATUS_INTERVAL", 2)
    task = plugin.start_search(sample_view, SearchQuery("hex", "00"))
    assert any("resolving locations" in text for text in task.progress_history)
    assert any("tagging" in text for text in task.progress_history)


def test_failed_searches_show_a_message(sample_view, monkeypatch):
    def explode(*args, **kwargs):
        raise RuntimeError("analysis database closed")

    monkeypatch.setattr(bn_adapter, "run_byte_search", explode)
    task = plugin.start_search(sample_view, SearchQuery("hex", "4D"))
    assert task.error == "RuntimeError: analysis database closed"
    title, text, _buttons, icon = binaryninja.MESSAGES[-1]
    assert text == "The search failed: RuntimeError: analysis database closed\n\nSee the log for details."
    assert icon == binaryninja.MessageBoxIcon.ErrorIcon


def test_il_search_export_contains_counts(sample_view, tmp_path):
    path = tmp_path / "il.json"
    plugin.execute_il_search(sample_view, SearchQuery("il", "push", il_level="disassembly"), str(path), show=False)
    payload = json.loads(path.read_text(encoding="utf-8"))
    assert payload["query"]["kind"] == "il" and payload["search"]["functions"] == 2


def test_byte_search_export_contains_query_and_scan(sample_view, tmp_path):
    path = tmp_path / "hits.json"
    plugin.execute_byte_search(sample_view, SearchQuery("hex", "4D 5A"), str(path), show=False)
    payload = json.loads(path.read_text(encoding="utf-8"))
    assert SearchQuery.from_dict(payload["query"]) == SearchQuery("hex", "4D 5A")
    assert payload["scan"]["unreadable"] == [[0x402800, 0x402900]] and payload["scan"]["exact"] is True


# --------------------------------------------------------------------------
# commands
# --------------------------------------------------------------------------
def test_value_and_selected_bytes_commands(sample_view):
    answer({"Pattern": "0x401010"})
    task = plugin.cmd_value(sample_view)
    assert [hit.address for hit in task.outcome.hits] == [0x400044]
    sample_view.add_relocation(0x400044, 0x400048)
    answer({})
    task = plugin.cmd_selected_bytes(sample_view, 0x400043, 6)
    assert task.query == SearchQuery("hex", "68 ?? ?? ?? ?? E8")
    fields = binaryninja.FORMS[-1][1]
    assert fields[1] == "Bytes of 0x400043-0x400049. 4 relocated byte(s) were turned into ?? wildcards."
    assert plugin.cmd_selected_bytes(sample_view, 0x400043, 0) is None
    assert plugin.cmd_selected_bytes(sample_view, 0x402800, 4) is None
    assert "could not be read" in last_message()
    assert plugin.cmd_selected_bytes(sample_view, 0x400043, 6) is None  # the form was cancelled


def test_il_selection_command(sample_view):
    answer({"Text": "push", "Listing": plugin._index(plugin.IL_CHOICES, "disassembly")})
    task = plugin.cmd_il_selection(sample_view, 0x400040, 0x10)
    assert task.query.il_scope == "selection" and {hit.function for hit in task.outcome.hits} == {"helper"}
    assert plugin.cmd_il_selection(sample_view, 0x400040, 0) is None
    assert plugin.cmd_il_selection(sample_view, 0x400040, 0x10) is None


def test_find_next_and_previous_commands(sample_view):
    assert plugin.cmd_next(sample_view, 0x400000) is None
    assert "Run a byte search first" in last_message()
    assert plugin.cmd_next(None, 0x400000) is None
    plugin.execute_byte_search(sample_view, SearchQuery("hex", "4D 5A"), show=False)
    task = plugin.cmd_next(sample_view, 0x400000)
    assert task.found == 0x400013 and sample_view.offset == 0x400013
    task = plugin.cmd_previous(sample_view, 0x402000)
    assert task.found == 0x401100 and sample_view.offset == 0x401100
    assert not task.wrapped
    # past the last match Find Next starts over at the start of the scope, and Find Previous at its end
    before = len(binaryninja.MESSAGES)
    task = plugin.cmd_next(sample_view, 0x401100)
    assert task.found == 0x400013 and task.wrapped and sample_view.offset == 0x400013
    assert "wrapped around to the start of the search scope" in binaryninja.LOG[-2][1]
    task = plugin.cmd_previous(sample_view, 0x400013)
    assert task.found == 0x401100 and task.wrapped and sample_view.offset == 0x401100
    assert "wrapped around to the end of the search scope" in binaryninja.LOG[-2][1]
    assert len(binaryninja.MESSAGES) == before  # wrapping does not interrupt with a message box
    # a search without any match says so once
    plugin.execute_byte_search(sample_view, SearchQuery("hex", "DE AD BE EF"), show=False)
    task = plugin.cmd_next(sample_view, 0x400000)
    assert task.found is None and not task.wrapped
    assert last_message() == "No match of hex DE AD BE EF anywhere in its search scope."


def test_find_uses_the_kept_query_when_history_is_off(sample_view, settings):
    settings.set_integer(plugin.KEY_HISTORY_SIZE, 0)
    plugin.execute_byte_search(sample_view, SearchQuery("hex", "4D 5A"), show=False)
    assert bn_adapter.load_history(sample_view) == []
    assert plugin.cmd_next(sample_view, 0x400000).found == 0x400013


def test_find_refuses_raw_searches_and_reports_failures(sample_view, monkeypatch):
    plugin.execute_byte_search(sample_view, SearchQuery("hex", "4D 5A", scope="view"), show=False)
    kept = plugin.last_results(sample_view)
    # the most recent search of this session is a raw file search
    plugin._keep_results(sample_view, dataclasses.replace(kept, query=SearchQuery("hex", "4D", scope="raw")))
    assert plugin.cmd_next(sample_view, 0) is None
    assert "raw file offsets" in last_message()
    plugin._keep_results(sample_view, kept)

    def parse_error(*args, **kwargs):
        raise ParseError("bad scope")

    monkeypatch.setattr(bn_adapter, "find_adjacent", parse_error)
    task = plugin.cmd_next(sample_view, 0)
    assert task.found is None and last_message() == "bad scope"

    def explode(*args, **kwargs):
        raise RuntimeError("view closed")

    monkeypatch.setattr(bn_adapter, "find_adjacent", explode)
    task = plugin.cmd_next(sample_view, 0)
    assert task.error == "RuntimeError: view closed" and "The search failed" in last_message()


def test_find_refuses_a_raw_search_from_the_stored_history(sample_view):
    bn_adapter.add_to_history(sample_view, SearchQuery("hex", "4D", scope="raw"), 5)
    plugin._RESULTS.clear()  # nothing ran in this session: the stored history is used
    assert plugin.cmd_next(sample_view, 0) is None
    assert "raw file offsets" in last_message()


def test_repeat_and_find_use_the_newest_search_when_history_is_off(sample_view, settings):
    older, newer = SearchQuery("hex", "4D 5A 90"), SearchQuery("hex", "4D 5A")
    plugin.execute_byte_search(sample_view, older, show=False)
    assert bn_adapter.load_history(sample_view) == [older]
    settings.set_integer(plugin.KEY_HISTORY_SIZE, 0)
    plugin.execute_byte_search(sample_view, newer, show=False)
    assert bn_adapter.load_history(sample_view) == [older]  # the stored history is stale now
    assert plugin.cmd_repeat(sample_view).query == newer
    task = plugin.cmd_next(sample_view, 0x400000)
    assert task.query == newer and task.found == 0x400013  # the older search would find only 0x401100
    answer({})
    assert plugin.cmd_hex(sample_view).query == newer  # the form starts from the newest search too
    # with nothing in this session the stored history is used
    plugin._RESULTS.clear()
    assert plugin.cmd_repeat(sample_view).query == older


def test_search_problems_are_not_reported_as_crashes(sample_view):
    task = plugin.start_search(sample_view, SearchQuery("hex", "4D", scope="raw"))  # the view has no raw file
    assert task.error.startswith("ParseError")
    assert last_message() == "The search could not run: this view has no raw file view to search"


def test_find_progress_names_the_search(sample_view):
    task = plugin.FindTask(sample_view, SearchQuery("hex", "4D 5A"), 0, True)
    assert task.progress == "Deep Search: finding the next match of hex 4D 5A..."


def test_cancelled_find_stays_quiet(sample_view):
    task = plugin.FindTask(sample_view, SearchQuery("hex", "4D 5A"), 0x400000, True)
    task.cancelled = True
    before = len(binaryninja.MESSAGES)
    task.start()
    assert task.found is None and len(binaryninja.MESSAGES) == before


def test_history_actions(sample_view):
    a, b = SearchQuery("hex", "4D 5A", scope="executable"), SearchQuery("il", "push", il_level="disassembly")
    bn_adapter.add_to_history(sample_view, a, 5)
    bn_adapter.add_to_history(sample_view, b, 5)
    answer({"Search": 1, "Action": 1}, {"Pattern": "4D"})
    task = plugin.cmd_history(sample_view)
    assert task.query == SearchQuery("hex", "4D", scope="executable")
    assert binaryninja.FORMS[-2][1][0].choices == ["disassembly text 'push' (case-sensitive)",
                                                    "hex 4D 5A in executable segments"]
    assert binaryninja.FORMS[-1][1][1].default == "4D 5A"  # "Change it" opens the form filled with the search
    history = bn_adapter.load_history(sample_view)
    answer({"Search": history.index(b), "Action": 1}, {})
    assert plugin.cmd_history(sample_view).query == b
    answer({"Search": 0, "Action": 2})
    removed = bn_adapter.load_history(sample_view)[0]
    assert plugin.cmd_history(sample_view) is None
    assert removed not in bn_adapter.load_history(sample_view)
    answer({"Search": 0, "Action": 3})
    binaryninja.MESSAGE_RESPONSES.append(NO)
    assert plugin.cmd_history(sample_view) is None and bn_adapter.load_history(sample_view)
    answer({"Search": 0, "Action": 3})
    binaryninja.MESSAGE_RESPONSES.append(YES)
    assert plugin.cmd_history(sample_view) is None and bn_adapter.load_history(sample_view) == []
    assert last_message() == "The search history is empty now."


def test_history_labels_tell_scopes_apart(sample_view):
    for query in (SearchQuery("hex", "4D"), SearchQuery("hex", "4D", scope="data"),
                  SearchQuery("hex", "4D", scope="selection", selection=(0x10, 0x20))):
        bn_adapter.add_to_history(sample_view, query, 5)
    answer(None)
    plugin.cmd_history(sample_view)
    assert binaryninja.FORMS[-1][1][0].choices == ["hex 4D in 0x10-0x20", "hex 4D in non-executable segments",
                                                    "hex 4D"]


def test_edit_and_run_keeps_selections(sample_view):
    selection = SearchQuery("hex", "4D 5A", scope="selection", selection=(0x401000, 0x401200))
    answer({})
    assert plugin._edit_and_run(sample_view, selection).query == selection
    il = SearchQuery("il", "push", il_scope="selection", il_range=(0x400040, 0x400050), il_level="disassembly")
    answer({})
    assert plugin._edit_and_run(sample_view, il).query == il
    assert plugin._edit_and_run(sample_view, il) is None  # cancelled


def test_history_off_messages(sample_view, settings):
    settings.set_integer(plugin.KEY_HISTORY_SIZE, 0)
    assert plugin.cmd_repeat(sample_view) is None
    assert last_message() == "Search history is turned off (setting deep_search.historySize is 0)."
    assert plugin.cmd_history(sample_view) is None
    assert last_message() == "Search history is turned off (setting deep_search.historySize is 0)."


def test_save_last_results(sample_view, tmp_path):
    assert plugin.cmd_save(sample_view) is None
    assert last_message() == "There are no results to save yet; run a search first."
    plugin.execute_byte_search(sample_view, SearchQuery("hex", "00"), show=False)
    binaryninja.SAVE_FILENAME = None
    assert plugin.cmd_save(sample_view) is None  # the dialog was cancelled
    prompt, ext, default = binaryninja.SAVE_PROMPTS[-1]
    assert prompt == "Save the results of hex 00" and ext == plugin.EXPORT_FILTER
    assert default == "deep-search-results.csv"
    path = tmp_path / "all.csv"
    binaryninja.SAVE_FILENAME = str(path)
    task = plugin.cmd_save(sample_view)  # the file is written by a background task
    assert isinstance(task, plugin.ExportTask) and task.finished and task.error is None
    text = task.text
    rows = list(csv.reader(io.StringIO(path.read_text(encoding="utf-8"))))
    assert len(rows) == 1 + 10000 and text.startswith("Saved 10000 result(s) as CSV")
    assert last_message() == text + "."
    plugin.execute_il_search(sample_view, SearchQuery("il", "push", il_level="disassembly"), show=False)
    json_path = tmp_path / "il.json"
    binaryninja.SAVE_FILENAME = str(json_path).encode("utf-8")
    plugin.cmd_save(sample_view)
    assert len(json.loads(json_path.read_text(encoding="utf-8"))["matches"]) == 2
    binaryninja.SAVE_FILENAME = str(tmp_path)  # a directory
    assert plugin.cmd_save(sample_view).text.startswith("Could not save")
    assert binaryninja.MESSAGES[-1][3] == binaryninja.MessageBoxIcon.ErrorIcon


def test_results_are_kept_for_a_few_views(monkeypatch):
    monkeypatch.setattr(plugin, "MAX_REMEMBERED_VIEWS", 2)
    views = [binaryninja.BinaryView(b"MZ") for _ in range(3)]
    for view in views:
        plugin.execute_byte_search(view, SearchQuery("hex", "4D"), show=False)
    assert plugin.last_results(views[0]) is None and plugin.last_results(views[2]) is not None

    class Unhashable:
        __hash__ = None

    assert plugin._view_key(Unhashable())[0] == "id"


def test_clear_one_search_or_everything(sample_view, settings):
    plugin.execute_byte_search(sample_view, SearchQuery("hex", "4D 5A"), show=False)
    plugin.execute_byte_search(sample_view, SearchQuery("string", "Hello"), show=False)
    binaryninja.CHOICE_RESPONSES.append(None)
    assert plugin.cmd_clear(sample_view) == (0, 0)  # the choice was cancelled
    prompt, title, choices = binaryninja.CHOICES[-1]
    assert choices == ["Everything: 3 tag(s) and 0 highlighted instruction(s)", "Only the 2 tag(s) of hex 4D 5A",
                       'Only the 1 tag(s) of string "Hello" (ascii)']
    binaryninja.CHOICE_RESPONSES.append(1)
    binaryninja.MESSAGE_RESPONSES.append(NO)
    assert plugin.cmd_clear(sample_view) == (0, 0)  # not confirmed
    assert binaryninja.MESSAGES[-1][1] == "Remove the 2 tag(s) of hex 4D 5A?\n\nUndo restores them."
    binaryninja.CHOICE_RESPONSES.append(1)
    binaryninja.MESSAGE_RESPONSES.append(YES)
    task = plugin.cmd_clear(sample_view)
    assert (task.removed, task.cleared) == (2, 0)
    assert last_message() == "Removed 2 tag(s) and cleared 0 highlight(s)."
    assert [data for _a, _t, data in sample_view.all_tags()] == ['string "Hello" (ascii) (5 bytes)']


def test_clear_when_tags_cannot_be_listed(sample_view, monkeypatch):
    plugin.execute_byte_search(sample_view, SearchQuery("hex", "4D 5A"), show=False)
    monkeypatch.setattr(bn_adapter, "plugin_tags", lambda bv: None)
    binaryninja.MESSAGE_RESPONSES.append(YES)
    task = plugin.cmd_clear(sample_view)
    assert (task.removed, task.cleared) == (-1, 0)
    assert "Remove all tag(s) of type 'Deep Search'" in binaryninja.MESSAGES[-2][1]
    assert "Undo" not in binaryninja.MESSAGES[-2][1]  # removing the whole tag type may not be undoable
    assert last_message() == "Removed the tag type with all its tags and cleared 0 highlight(s)."
    assert plugin.cmd_clear(sample_view) == (0, 0)
    assert last_message() == "There are no Deep Search tags or highlights to clear."


class CancelAfter(plugin.ClearTask):
    """A ClearTask whose Cancel button is pressed after ``polls`` looks at it."""

    def __init__(self, bv, label=None, polls=1):
        self.limit = polls
        self.seen = 0
        plugin.ClearTask.__init__(self, bv, label)

    @property
    def cancelled(self):
        self.seen += 1
        return self.seen > self.limit

    @cancelled.setter
    def cancelled(self, value):
        pass


def test_a_cancelled_clear_keeps_what_it_did_not_reach(sample_view, monkeypatch):
    monkeypatch.setattr(bn_adapter, "CANCEL_CHECK_INTERVAL", 1)
    records = bn_adapter.apply_highlights(sample_view, [0x400010, 0x400015, 0x400017])
    bn_adapter.remember_highlights(sample_view, records)
    task = CancelAfter(sample_view, polls=1)  # cancelled after the first highlight
    task.start()
    assert (task.removed, task.cleared, task.stopped) == (0, 1, True) and task.error is None
    assert bn_adapter.load_highlight_records(sample_view) == records[1:]
    assert sorted(sample_view.functions[0].highlights) == [0x400015, 0x400017]
    assert sample_view.undo_log == ["begin", "commit"]
    assert last_message() == "Removed 0 tag(s) and cleared 1 highlight(s) (cancelled)."
    # Clear Tags and Highlights again finds the rest
    binaryninja.MESSAGE_RESPONSES.append(YES)
    task = plugin.cmd_clear(sample_view)
    assert (task.removed, task.cleared, task.stopped) == (0, 2, False)
    assert bn_adapter.load_highlight_records(sample_view) == []


def test_clear_reports_tags_it_could_not_remove(sample_view, monkeypatch):
    plugin.execute_byte_search(sample_view, SearchQuery("hex", "4D 5A"), show=False)
    listed = bn_adapter.plugin_tags(sample_view)
    ghost = (0x401200, binaryninja.Tag(sample_view.get_tag_type(bn_adapter.TAG_TYPE_NAME), "hex 4D 5A (2 bytes)"))
    monkeypatch.setattr(bn_adapter, "plugin_tags", lambda bv: listed + [ghost])
    binaryninja.MESSAGE_RESPONSES.append(YES)
    task = plugin.cmd_clear(sample_view)
    assert (task.removed, task.failed) == (2, 1)
    assert last_message() == "Removed 2 tag(s) and cleared 0 highlight(s). 1 tag(s) could not be removed."


def test_clear_and_save_failures_are_reported(sample_view, monkeypatch, tmp_path):
    plugin.execute_byte_search(sample_view, SearchQuery("hex", "4D 5A"), show=False)

    def explode(*args, **kwargs):
        raise MemoryError("too many results")

    monkeypatch.setattr(bn_adapter, "clear_plugin_annotations", explode)
    binaryninja.MESSAGE_RESPONSES.append(YES)
    task = plugin.cmd_clear(sample_view)
    assert task.error == "MemoryError: too many results"
    assert last_message().startswith("The removal of tags and highlights failed: MemoryError")
    monkeypatch.setattr(plugin, "render_export", explode)
    binaryninja.SAVE_FILENAME = str(tmp_path / "x.csv")
    task = plugin.cmd_save(sample_view)
    assert task.error == "MemoryError: too many results" and task.text is None
    assert last_message().startswith("The saving of the results failed: MemoryError")


def test_a_cancelled_search_adds_no_tags_or_highlights(sample_view, settings):
    settings.set_bool(plugin.KEY_HIGHLIGHT, True)
    polls = []

    def cancelled():
        polls.append(1)
        return len(polls) > 1  # the scan is told to stop after its first poll

    outcome = plugin.execute_byte_search(sample_view, SearchQuery("hex", "00"), cancelled=cancelled)
    assert outcome.result.cancelled and outcome.hits
    assert sample_view.all_tags() == [] and sample_view.functions[0].highlights == {}
    assert plugin.CANCELLED_ANNOTATION_NOTE in sample_view.reports[-1][2]
    assert bn_adapter.load_highlight_records(sample_view) == []
    il = plugin.execute_il_search(sample_view, SearchQuery("il", "e", il_level="disassembly"), cancelled=lambda: True)
    assert il.cancelled and sample_view.all_tags() == []


def test_annotating_stops_when_the_search_is_cancelled(sample_view, monkeypatch):
    monkeypatch.setattr(bn_adapter, "CANCEL_CHECK_INTERVAL", 4)
    polls = []

    def cancelled():
        polls.append(1)
        return len(polls) > 2  # polled at items 0, 4 and 8 of the highlights

    items = [(address, "t") for address in range(0x400010, 0x40001D)]
    config = plugin.Config(tag_results=False, highlight=True)
    notes = plugin._annotate(sample_view, items, config, cancelled=cancelled)
    stored = bn_adapter.load_highlight_records(sample_view)
    assert stored == [(0x400010, 0x400010), (0x400010, 0x400015), (0x400010, 0x400017)]
    assert sorted(sample_view.functions[0].highlights) == [start for _function, start in stored]
    assert notes[0] == "Highlighted 3 instruction(s)." and "cancelled" in notes[-1]
    assert sample_view.undo_log == ["begin", "commit"]


def test_confirm_treats_failures_as_no(monkeypatch):
    def broken(*args):
        raise RuntimeError("no UI")

    monkeypatch.setattr(binaryninja, "show_message_box", broken)
    assert plugin._confirm("?") is False


def test_legacy_zero_max_tags_still_disables_tagging(settings):
    settings.set_integer(plugin.KEY_MAX_TAGS, 0)
    assert plugin.load_config().max_tags == 0
    assert dict(plugin.SETTINGS)[plugin.KEY_MAX_TAGS]["minValue"] == 1
    assert "clear 'Tag results'" in dict(plugin.SETTINGS)[plugin.KEY_MAX_TAGS]["description"]
    assert plugin.load_config().find_refs is True


# --------------------------------------------------------------------------
# highlight records, history edits during a clear, results of closed views
# --------------------------------------------------------------------------
CYAN = binaryninja.HighlightStandardColor.CyanHighlightColor


def test_no_highlight_is_applied_that_cannot_be_recorded(sample_view, settings, monkeypatch):
    import deep_search.core.query as query_module

    monkeypatch.setattr(query_module, "MAX_HIGHLIGHTS", 2)
    monkeypatch.setattr(bn_adapter, "MAX_HIGHLIGHTS", 2)
    settings.set_bool(plugin.KEY_TAG_RESULTS, False)
    settings.set_bool(plugin.KEY_HIGHLIGHT, True)
    assert bn_adapter.remember_highlights(sample_view, [(1, 2), (3, 4)])  # the record list is full
    plugin.execute_byte_search(sample_view, SearchQuery("hex", "4D 5A"))
    records = bn_adapter.load_highlight_records(sample_view)
    ours = [(function.start, address) for function in sample_view.functions
            for address, color in function.highlights.items() if getattr(color, "color", color) == CYAN]
    # every highlight the search set is recorded, so Clear Tags and Highlights can remove it
    assert all(record in records for record in ours), (ours, records)
    assert ours == [] and records == [(1, 2), (3, 4)]
    markdown = sample_view.reports[-1][1]
    assert "Highlighted 0 instruction" in markdown and "limit of 2 recorded highlighted" in markdown


def test_highlights_stop_at_the_remaining_record_budget(sample_view, settings, monkeypatch):
    import deep_search.core.query as query_module

    monkeypatch.setattr(query_module, "MAX_HIGHLIGHTS", 2)
    monkeypatch.setattr(bn_adapter, "MAX_HIGHLIGHTS", 2)
    settings.set_bool(plugin.KEY_TAG_RESULTS, False)
    settings.set_bool(plugin.KEY_HIGHLIGHT, True)
    assert bn_adapter.remember_highlights(sample_view, [(1, 2)])
    plugin.execute_byte_search(sample_view, SearchQuery("hex", "4D 5A"))
    assert bn_adapter.load_highlight_records(sample_view) == [(1, 2), (0x400010, 0x400010)]
    assert sample_view.functions[0].get_instr_highlight(0x400010).color == CYAN


def _hold_metadata_lock():
    held, release = threading.Event(), threading.Event()

    def hold():
        with bn_adapter._METADATA_LOCK:
            held.set()
            release.wait(30)

    holder = threading.Thread(target=hold, daemon=True)
    holder.start()
    assert held.wait(5)
    return holder, release


def test_history_edits_do_not_wait_for_a_running_clear(sample_view, monkeypatch):
    monkeypatch.setattr(bn_adapter, "UI_LOCK_TIMEOUT", 0.05)
    query = SearchQuery("hex", "4D 5A")
    bn_adapter.add_to_history(sample_view, query, 5)
    holder, release = _hold_metadata_lock()  # a background clear holds the state lock for a long time
    try:
        for action in (2, 3):  # remove it, clear the whole history (confirmed)
            answer({"Search": 0, "Action": action})
            if action == 3:
                binaryninja.MESSAGE_RESPONSES.append(YES)
            worker = threading.Thread(target=plugin.cmd_history, args=(sample_view,), daemon=True)
            worker.start()
            worker.join(10)
            assert not worker.is_alive(), "the main thread waited for the clear"
            assert last_message() == plugin.HISTORY_BUSY_MESSAGE
            assert bn_adapter.load_history(sample_view) == [query]
    finally:
        release.set()
        holder.join(5)
    with bn_adapter.state_lock(0.05) as locked:
        assert locked and bn_adapter.remove_from_history(sample_view, query) is True
    assert bn_adapter.load_history(sample_view) == []


def test_results_of_a_closed_view_are_released(sample_view):
    plugin.execute_byte_search(sample_view, SearchQuery("hex", "4D 5A"), show=False)
    key = plugin._view_key(sample_view)
    assert plugin.last_results(sample_view) is not None and key in plugin._RESULTS
    plugin.execute_byte_search(sample_view, SearchQuery("hex", "4D"), show=False)  # watched once per view
    # Binary Ninja drops the view's session data store when it frees the view
    sample_view._session_data = type(sample_view._session_data)()
    gc.collect()
    assert key not in plugin._RESULTS


def test_results_are_kept_when_the_session_store_cannot_be_watched(sample_view):
    sample_view._session_data = {}  # a plain dict cannot be weakly referenced
    plugin.execute_byte_search(sample_view, SearchQuery("hex", "4D 5A"), show=False)
    assert plugin.last_results(sample_view) is not None


def test_highlights_stop_at_the_budget_when_an_address_lies_in_several_functions(sample_view, settings, monkeypatch):
    import deep_search.core.query as query_module

    # a second function shares check_mz's first instruction (0x400010), so one match is two instructions
    shared = [(bytes.fromhex("66 81 39 4D 5A"), "cmp     word [ecx], 0x5a4d")]
    other = sample_view.add_function(0x400800, [(0x400010, shared)], name="overlapping")
    check_mz = sample_view.functions[0]
    assert {function.start for function in sample_view.get_functions_containing(0x400013)} == {0x400010, 0x400800}
    records, limited = bn_adapter.highlight_instructions(sample_view, [0x400013], limit=1)
    assert len(records) == 1 and limited
    assert len(check_mz.highlights) + len(other.highlights) == 1  # the second instruction is not highlighted
    assert bn_adapter.apply_highlights(sample_view, [0x400013], limit=1) == [(0x400800, 0x400010)]
    bn_adapter.clear_highlights(sample_view, records + [(0x400800, 0x400010)])
    # through a search: one record left, so exactly one instruction is highlighted, and it is recorded
    monkeypatch.setattr(query_module, "MAX_HIGHLIGHTS", 2)
    monkeypatch.setattr(bn_adapter, "MAX_HIGHLIGHTS", 2)
    settings.set_bool(plugin.KEY_TAG_RESULTS, False)
    settings.set_bool(plugin.KEY_HIGHLIGHT, True)
    assert bn_adapter.remember_highlights(sample_view, [(1, 2)])
    plugin.execute_byte_search(sample_view, SearchQuery("hex", "4D 5A"))
    ours = [(function.start, address) for function in sample_view.functions
            for address, color in function.highlights.items() if getattr(color, "color", color) == CYAN]
    records = bn_adapter.load_highlight_records(sample_view)
    assert len(ours) == 1 and records == sorted([(1, 2)] + ours)
    markdown = sample_view.reports[-1][1]
    assert "Highlighted 1 instruction" in markdown and "limit of 2 recorded highlighted" in markdown


def test_the_highlight_limit_note_appears_only_when_the_limit_left_something_out(sample_view, settings, monkeypatch):
    import deep_search.core.query as query_module

    monkeypatch.setattr(query_module, "MAX_HIGHLIGHTS", 2)
    monkeypatch.setattr(bn_adapter, "MAX_HIGHLIGHTS", 2)
    settings.set_bool(plugin.KEY_TAG_RESULTS, False)
    settings.set_bool(plugin.KEY_HIGHLIGHT, True)
    # exactly as many new highlights as records left: nothing was cut
    assert bn_adapter.remember_highlights(sample_view, [(1, 2)])
    plugin.execute_byte_search(sample_view, SearchQuery("hex", "4D 5A"))
    markdown = sample_view.reports[-1][1]
    assert "Highlighted 1 instruction" in markdown and "recorded highlighted" not in markdown
    # the record list is full, but every match is highlighted already: nothing was cut either
    assert len(bn_adapter.load_highlight_records(sample_view)) == 2
    plugin.execute_byte_search(sample_view, SearchQuery("hex", "4D 5A"))
    markdown = sample_view.reports[-1][1]
    assert "Highlighted 0 instruction" in markdown and "recorded highlighted" not in markdown


def test_a_search_cancelled_while_its_text_string_compiles_is_reported_as_cancelled(sample_view):
    query = SearchQuery("string", "Hello World", variant="xor", xor_keys=(1, 255), ignore_case=True)
    outcome = plugin.execute_byte_search(sample_view, query, cancelled=lambda: True)
    assert outcome.result.cancelled and outcome.hits == [] and outcome.result.bytes_scanned == 0
    assert outcome.pattern.group_names == () and sample_view.reports
    assert bn_adapter.load_history(sample_view) == [query]
    # not cancelled, the same search finds the text (XOR key 0 is not searched, so XOR it first)
    data = bytes(byte ^ 0x20 for byte in b"Hello World")
    sample_view.write(0x402200, data)
    found = plugin.execute_byte_search(sample_view, query, cancelled=lambda: False, show=False)
    assert 0x402200 in [hit.address for hit in found.hits]
    assert bn_adapter.find_adjacent(sample_view, query, 0x400000, True, cancelled=lambda: True) is None
    assert bn_adapter.find_adjacent(sample_view, query, 0x400000, True, cancelled=lambda: False) is not None


def test_clear_lists_tags_and_highlights_in_a_background_task(sample_view, settings, monkeypatch):
    settings.set_bool(plugin.KEY_HIGHLIGHT, True)
    plugin.execute_byte_search(sample_view, SearchQuery("hex", "4D 5A"), show=False)
    plugin.execute_byte_search(sample_view, SearchQuery("string", "Hello"), show=False)
    running = []
    listed = []
    original_run, original_tags, original_records = (plugin.ClearListTask.run, bn_adapter.plugin_tags,
                                                     bn_adapter.load_highlight_records)

    def run(self):
        running.append(self)
        try:
            original_run(self)
        finally:
            running.remove(self)

    def plugin_tags(bv):
        listed.append(("tags", bool(running)))
        return original_tags(bv)

    def load_highlight_records(bv):
        listed.append(("records", bool(running)))
        return original_records(bv)

    monkeypatch.setattr(plugin.ClearListTask, "run", run)
    monkeypatch.setattr(bn_adapter, "plugin_tags", plugin_tags)
    monkeypatch.setattr(bn_adapter, "load_highlight_records", load_highlight_records)
    binaryninja.CHOICE_RESPONSES.append(0)
    binaryninja.MESSAGE_RESPONSES.append(YES)
    task = plugin.cmd_clear(sample_view)
    assert isinstance(task, plugin.ClearTask) and (task.removed, task.cleared) == (3, 1)
    # listed once, in the background task (not on the UI thread, and not again by the removal)
    assert listed == [("tags", True), ("records", True)]
    assert binaryninja.MAIN_THREAD_CALLS  # the questions were asked on the main thread
    assert binaryninja.CHOICES[-1][2][0] == "Everything: 3 tag(s) and 1 highlighted instruction(s)"
    assert sample_view.all_tags() == []


def test_a_cancelled_or_failed_clear_listing_asks_nothing(sample_view, monkeypatch):
    plugin.execute_byte_search(sample_view, SearchQuery("hex", "4D 5A"), show=False)
    cancelled = plugin.ClearListTask(sample_view)
    cancelled.cancelled = True
    cancelled.start()
    assert cancelled.outcome == (0, 0) and binaryninja.CHOICES == [] and binaryninja.MESSAGES == []
    assert len(sample_view.all_tags()) == 2

    def explode(bv):
        raise MemoryError("too many tags")

    monkeypatch.setattr(bn_adapter, "plugin_tags", explode)
    assert plugin.cmd_clear(sample_view) == (0, 0)
    assert last_message().startswith("The listing of tags and highlights failed: MemoryError")
    assert len(sample_view.all_tags()) == 2


def test_the_clear_questions_wait_for_the_main_thread(sample_view, monkeypatch):
    plugin.execute_byte_search(sample_view, SearchQuery("hex", "4D 5A"), show=False)
    queued = []
    monkeypatch.setattr(binaryninja, "execute_on_main_thread", queued.append)
    listing = plugin.cmd_clear(sample_view)
    # nothing asked yet: the caller gets the listing task back
    assert isinstance(listing, plugin.ClearListTask) and listing.outcome is None and len(queued) == 1
    assert binaryninja.MESSAGES == []
    binaryninja.MESSAGE_RESPONSES.append(YES)
    queued[0]()
    assert isinstance(listing.outcome, plugin.ClearTask) and listing.outcome.removed == 2


def test_left_out_scan_data_is_logged_as_a_warning_and_noted(sample_view, monkeypatch):
    import deep_search.core.scanner as scanner_module

    monkeypatch.setattr(scanner_module, "MAX_UNREADABLE_SPANS", 0)  # the hole at 0x402800 is not listed
    del binaryninja.LOG[:]
    outcome = plugin.execute_byte_search(sample_view, SearchQuery("hex", "4D 5A"), show=False)
    assert outcome.result.unreadable == [] and outcome.result.unreadable_dropped == 1
    note = outcome.result.warnings[0]
    assert "at least 1 more unreadable span(s) are not listed" in note
    assert ("warn", "Deep Search: " + note) in binaryninja.LOG
    assert note in plugin.last_results(sample_view).summary.notes
    assert plugin.scan_json(outcome.result)["unreadable_truncated"] is True
