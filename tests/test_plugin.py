from __future__ import annotations

import csv
import io
import json
from types import SimpleNamespace

import pytest

import binaryninja
from deep_search import bn_adapter, plugin
from deep_search.core.query import SearchQuery

SAVE = "Save results to (optional)"
CASE = "Ignore case"
REGEX_CASE = "Ignore case (ASCII letters only)"
YES = binaryninja.MessageBoxButtonResult.YesButton
NO = binaryninja.MessageBoxButtonResult.NoButton
CYAN = binaryninja.HighlightStandardColor.CyanHighlightColor


@pytest.fixture
def settings():
    plugin._register_settings()
    return binaryninja.Settings()


def answer(*responses):
    binaryninja.FORM_RESPONSES.extend(responses)


def last_report(bv):
    assert bv.reports, "no report was shown"
    return bv.reports[-1]


# --------------------------------------------------------------------------
# configuration
# --------------------------------------------------------------------------
def test_config_defaults_without_registered_settings():
    assert plugin.load_config() == plugin.Config()


def test_config_reads_and_clamps_settings(settings):
    assert plugin.load_config() == plugin.Config()
    settings.set_integer(plugin.KEY_MAX_RESULTS, 0)
    settings.set_integer(plugin.KEY_MAX_TAGS, 10**9)
    settings.set_bool(plugin.KEY_TAG_RESULTS, False)
    settings.set_bool(plugin.KEY_HIGHLIGHT, True)
    settings.set_integer(plugin.KEY_UNBOUNDED_OVERLAP, 2)
    settings.set_integer(plugin.KEY_HISTORY_SIZE, 500)
    config = plugin.load_config()
    assert config == plugin.Config(max_results=1, tag_results=False, max_tags=plugin.MAX_TAGS_LIMIT, highlight=True,
                                   unbounded_overlap=2048, history_size=50)


def test_config_survives_broken_settings(monkeypatch):
    class Broken:
        def __init__(self, *args):
            raise RuntimeError("settings unavailable")

    monkeypatch.setattr(binaryninja, "Settings", Broken)
    assert plugin.load_config() == plugin.Config()


@pytest.mark.parametrize("value, expected", [(True, 7), ("12", 12), ("x", 7), (None, 7), (10**30, 100), (-5, 1)])
def test_clamp(value, expected):
    assert plugin._clamp(value, 1, 100, 7) == expected


def test_settings_schema(settings):
    for key, properties in plugin.SETTINGS:
        assert settings.contains(key)
        assert properties["ignore"] == ["SettingsProjectScope", "SettingsResourceScope"]
        assert key.startswith(plugin.SETTINGS_GROUP + ".")
    assert binaryninja.Settings._groups == {plugin.SETTINGS_GROUP: plugin.MENU}


# --------------------------------------------------------------------------
# form helpers
# --------------------------------------------------------------------------
def test_field_result_helpers():
    assert plugin._text(SimpleNamespace(result=b"4D\xff")) == "4D\ufffd"
    assert plugin._text(SimpleNamespace(result=None)) == ""
    assert plugin._text(SimpleNamespace()) == ""
    assert plugin._flag(SimpleNamespace(result=1), False) is True
    assert plugin._flag(SimpleNamespace(result=0), True) is False
    assert plugin._flag(SimpleNamespace(result=None), True) is True
    choices = plugin.SCOPE_CHOICES
    assert plugin._choice(choices, SimpleNamespace(result=1), "segments") == "executable"
    assert plugin._choice(choices, SimpleNamespace(result=99), "view") == "view"
    assert plugin._choice(choices, SimpleNamespace(result=True), "view") == "view"
    assert plugin._index(choices, "data") == 2 and plugin._index(choices, "nope") == 0


def test_checkbox_falls_back_to_a_choice(monkeypatch):
    monkeypatch.delattr(binaryninja, "CheckboxField")
    field = plugin._checkbox("Flag", True)
    assert isinstance(field, binaryninja.ChoiceField) and field.default == 1
    field.result = 1
    assert plugin._flag(field, False) is True


# --------------------------------------------------------------------------
# forms
# --------------------------------------------------------------------------
def test_ask_hex_query():
    answer({"Pattern": "4D 5A ?? 00", "Search in": 1, "Report overlapping matches": True, SAVE: " out.csv "})
    form = plugin.ask_byte_query("hex")
    assert form == plugin.FormResult(SearchQuery("hex", "4D 5A ?? 00", scope="executable", overlapping=True), "out.csv")
    title, fields = binaryninja.FORMS[-1]
    assert title == "Deep Search: Hex Pattern"
    assert fields[0] == plugin.HINTS["hex"]
    prompts = [f.prompt for f in fields if hasattr(f, "prompt")]
    assert prompts == ["Pattern", "Search in", "Report overlapping matches", SAVE]


def test_ask_string_query_with_encoding_and_case():
    answer({"Pattern": "Hello", "Text encoding": 4, CASE: True})
    form = plugin.ask_byte_query("string")
    assert form.query == SearchQuery("string", "Hello", encoding="ascii+utf16le", ignore_case=True)
    assert form.export_path == ""


def test_ask_regex_query_prefills_from_previous():
    previous = SearchQuery("regex", "MZ.{2}", ignore_case=True, scope="data")
    answer({})
    form = plugin.ask_byte_query("regex", previous)
    assert form.query == previous
    fields = binaryninja.FORMS[-1][1]
    assert fields[1].default == "MZ.{2}"
    # a previous search of another kind is not used as a template
    answer({"Pattern": "4D"})
    assert plugin.ask_byte_query("hex", previous).query == SearchQuery("hex", "4D")
    assert binaryninja.FORMS[-1][1][1].default == ""


def test_invalid_input_is_reported_and_asked_again():
    answer({"Pattern": "4G"}, {"Pattern": "4D 5A"})
    form = plugin.ask_byte_query("hex")
    assert form.query.text == "4D 5A"
    assert len(binaryninja.FORMS) == 2
    assert binaryninja.FORMS[1][1][1].default == "4G"  # the bad input is shown again
    title, text, _buttons, icon = binaryninja.MESSAGES[0]
    assert title == "Deep Search" and "Invalid hex pattern" in text and icon == binaryninja.MessageBoxIcon.ErrorIcon


def test_form_gives_up_after_repeated_errors():
    answer(*[{"Pattern": "[["}] * plugin.MAX_FORM_ATTEMPTS)
    assert plugin.ask_byte_query("yara_hex") is None
    assert len(binaryninja.MESSAGES) == plugin.MAX_FORM_ATTEMPTS


def test_cancelled_forms_return_none():
    assert plugin.ask_byte_query("hex") is None
    answer(None)
    assert plugin.ask_il_query() is None
    answer(*[{"Text": " "}] * plugin.MAX_FORM_ATTEMPTS)
    assert plugin.ask_il_query() is None
    assert len(binaryninja.MESSAGES) == plugin.MAX_FORM_ATTEMPTS


def test_ask_selection_query():
    answer({"Pattern": "hello", "Text encoding": 1, CASE: True})
    form = plugin.ask_byte_query("string", None, (0x1000, 0x1100))
    assert form.query == SearchQuery("string", "hello", encoding="utf16le", ignore_case=True, scope="selection",
                                     selection=(0x1000, 0x1100))
    title, fields = binaryninja.FORMS[-1]
    assert title == "Deep Search: Search within 0x1000-0x1100"
    assert "searching only 0x1000-0x1100, 256 bytes" in fields[0]
    assert "Search in" not in [getattr(f, "prompt", None) for f in fields]


def test_ask_il_query():
    answer({"Text": "call  eax", "Listing": 3, "Case sensitive": True, SAVE: "il.json"})
    form = plugin.ask_il_query()
    assert form == plugin.FormResult(SearchQuery("il", "call  eax", il_level="llil", ignore_case=False), "il.json")
    answer({"Text": "   "}, {"Text": "x"})
    previous = SearchQuery("il", "old", il_level="mlil", ignore_case=False)
    assert plugin.ask_il_query(previous).query == SearchQuery("il", "x", il_level="mlil", ignore_case=False)
    assert "Invalid search text" in binaryninja.MESSAGES[-1][1]
    assert binaryninja.FORMS[-1][1][1].default == "   "
    answer({"Text": "y"})
    assert plugin.ask_il_query(SearchQuery("il", "old", ignore_case=True)).query.ignore_case is True


# --------------------------------------------------------------------------
# running searches
# --------------------------------------------------------------------------
def test_execute_byte_search_reports_tags_and_remembers(sample_view, settings):
    outcome = plugin.execute_byte_search(sample_view, SearchQuery("hex", "4D 5A"))
    assert [hit.address for hit in outcome.hits] == [0x400013, 0x401100]
    title, markdown, plaintext = last_report(sample_view)
    assert title == "Deep Search: hex 4D 5A - sample.exe"
    assert "* **Matches:** 2 matches" in markdown and "Added 2 tag\\(s\\)" in markdown
    assert "0x400013  len 2      check_mz+0x3 [.text]" in plaintext
    assert "256 byte\\(s\\) could not be read" in markdown
    assert sample_view.all_tags() == [(0x400013, "Deep Search", "hex 4D 5A (2 bytes)"),
                                      (0x401100, "Deep Search", "hex 4D 5A (2 bytes)")]
    assert bn_adapter.load_history(sample_view) == [SearchQuery("hex", "4D 5A")]
    assert any("2 match(es) for hex 4D 5A" in text for level, text in binaryninja.LOG if level == "info")
    assert sample_view.functions[0].highlights == {}


def test_execute_byte_search_with_highlights_and_tag_limit(sample_view, settings):
    settings.set_bool(plugin.KEY_HIGHLIGHT, True)
    settings.set_integer(plugin.KEY_MAX_TAGS, 1)
    plugin.execute_byte_search(sample_view, SearchQuery("hex", "4D 5A"))
    markdown = last_report(sample_view)[1]
    assert "Added 1 tag\\(s\\)" in markdown and "Tagging stopped at the limit of 1 tags" in markdown
    assert "Highlighted 1 instruction\\(s\\)." in markdown
    assert sample_view.functions[0].get_instr_highlight(0x400010).color == CYAN
    assert bn_adapter.load_highlight_records(sample_view) == [(0x400010, 0x400010)]


def test_execute_byte_search_with_highlights_only(sample_view, settings):
    settings.set_bool(plugin.KEY_TAG_RESULTS, False)
    settings.set_bool(plugin.KEY_HIGHLIGHT, True)
    plugin.execute_byte_search(sample_view, SearchQuery("hex", "4D 5A"))
    markdown = last_report(sample_view)[1]
    assert "Added" not in markdown and "Highlighted 1 instruction" in markdown
    assert sample_view.all_tags() == []


def test_zero_max_tags_disables_tagging(sample_view, settings):
    settings.set_integer(plugin.KEY_MAX_TAGS, 0)
    plugin.execute_byte_search(sample_view, SearchQuery("hex", "4D 5A"))
    assert "Added" not in last_report(sample_view)[1]
    assert sample_view.all_tags() == [] and sample_view.undo_log == []


def test_execute_byte_search_without_annotations_or_history(sample_view, settings):
    settings.set_bool(plugin.KEY_TAG_RESULTS, False)
    settings.set_integer(plugin.KEY_HISTORY_SIZE, 0)
    plugin.execute_byte_search(sample_view, SearchQuery("hex", "4D 5A"), show=False)
    assert sample_view.reports == [] and sample_view.all_tags() == []
    assert bn_adapter.load_history(sample_view) == []


def test_annotation_failure_is_reported(sample_view, monkeypatch):
    def explode(*args):
        raise RuntimeError("tagging exploded")

    monkeypatch.setattr(bn_adapter, "apply_tags", explode)
    plugin.execute_byte_search(sample_view, SearchQuery("hex", "4D 5A"))
    assert "Annotating the results failed: tagging exploded" in last_report(sample_view)[1]
    assert sample_view.undo_log[-1] == "revert"
    assert any(level == "error" for level, _text in binaryninja.LOG)


def test_byte_search_exports(sample_view, tmp_path):
    csv_path = tmp_path / "hits.csv"
    plugin.execute_byte_search(sample_view, SearchQuery("hex", "4D 5A"), str(csv_path))
    rows = list(csv.reader(io.StringIO(csv_path.read_text(encoding="utf-8"))))
    assert rows[0][0] == "address" and [row[0] for row in rows[1:]] == ["0x400013", "0x401100"]
    assert b"\r\n" not in csv_path.read_bytes()
    assert "Saved 2 result\\(s\\) as CSV" in last_report(sample_view)[1]
    json_path = tmp_path / "hits.json"
    plugin.execute_byte_search(sample_view, SearchQuery("string", "Hello World", encoding="utf16le"), str(json_path))
    payload = json.loads(json_path.read_text(encoding="utf-8"))
    assert [item["address"] for item in payload["matches"]] == [0x401040]
    assert payload["summary"]["details"]["Query"] == 'string "Hello World" (utf16le)'


def test_export_failure_is_reported(sample_view, tmp_path):
    plugin.execute_byte_search(sample_view, SearchQuery("hex", "4D 5A"), str(tmp_path))  # a directory
    assert "Could not save the results" in last_report(sample_view)[1]


def test_execute_il_search(sample_view, tmp_path, settings):
    settings.set_bool(plugin.KEY_HIGHLIGHT, True)
    path = tmp_path / "il.csv"
    outcome = plugin.execute_il_search(sample_view, SearchQuery("il", "return 1", ignore_case=True), str(path))
    assert [hit.address for hit in outcome.hits] == [0x400017]
    markdown = last_report(sample_view)[1]
    assert "* **Searched:** 1 function, 2 lines \\(1 without text at this level\\)" in markdown
    assert ("| 1 | [0x400017](binaryninja://?expr=0x400017) | [check\\_mz](binaryninja://?expr=0x400010) | "
            "return   1; |") in markdown
    assert "* **Scope:** All functions" in markdown
    assert sample_view.all_tags() == [(0x400017, "Deep Search", "hlil text 'return 1'")]
    assert sample_view.functions[0].get_instr_highlight(0x400017).color == CYAN
    assert path.read_text(encoding="utf-8").splitlines()[1] == "0x400017,check_mz,0x400010,    return   1;"
    assert bn_adapter.load_history(sample_view)[0].kind == "il"


# --------------------------------------------------------------------------
# background task
# --------------------------------------------------------------------------
def test_search_task_runs_and_reports_progress(sample_view):
    task = plugin.start_search(sample_view, SearchQuery("hex", "4D 5A"))
    assert task.started and task.finished and task.error is None
    assert [hit.address for hit in task.outcome.hits] == [0x400013, 0x401100]
    assert any(text.endswith("100%") for text in task.progress_history)
    il_task = plugin.start_search(sample_view, SearchQuery("il", "push", il_level="disassembly", ignore_case=True))
    assert len(il_task.outcome.hits) == 2
    assert "Deep Search: searching function 2 of 2..." in il_task.progress_history


def test_search_task_captures_errors(sample_view, monkeypatch):
    def explode(*args, **kwargs):
        raise RuntimeError("analysis database closed")

    monkeypatch.setattr(bn_adapter, "run_byte_search", explode)
    task = plugin.start_search(sample_view, SearchQuery("hex", "4D"))
    assert task.error == "RuntimeError: analysis database closed" and task.finished
    assert any(level == "error" and "search failed" in text for level, text in binaryninja.LOG)


def test_search_task_cancellation_flag(sample_view):
    task = plugin.SearchTask(sample_view, SearchQuery("hex", "00"))
    task.cancelled = True
    task.start()
    assert task.outcome.result.cancelled and task.outcome.hits == []
    task._byte_progress(0, 0)
    assert task.progress.endswith("100%")


def test_search_task_tolerates_broken_task_attributes(sample_view):
    class Odd(plugin.SearchTask):
        @property
        def cancelled(self):
            raise RuntimeError("gone")

        @cancelled.setter
        def cancelled(self, value):
            pass

    task = Odd(sample_view, SearchQuery("hex", "4D 5A"))
    assert task._is_cancelled() is False


# --------------------------------------------------------------------------
# commands
# --------------------------------------------------------------------------
def test_search_commands(sample_view):
    answer({"Pattern": "4D 5A"})
    task = plugin.cmd_hex(sample_view)
    assert [hit.address for hit in task.outcome.hits] == [0x400013, 0x401100]
    answer({"Pattern": "{ 68 [4] E8 }"})
    assert [hit.address for hit in plugin.cmd_yara(sample_view).outcome.hits] == [0x400043]
    answer({"Pattern": "hel+o", REGEX_CASE: True})
    assert len(plugin.cmd_regex(sample_view).outcome.hits) == 2
    answer({"Pattern": "World", "Text encoding": 1})
    assert [hit.address for hit in plugin.cmd_string(sample_view).outcome.hits] == [0x40104C]
    answer({"Text": "return 1"})
    assert len(plugin.cmd_il(sample_view).outcome.hits) == 1
    assert plugin.cmd_hex(sample_view) is None  # no scripted answer: the form was cancelled


def test_search_command_prefills_the_last_search_of_its_kind(sample_view):
    answer({"Pattern": "4D 5A"}, {"Pattern": "Hello"}, {})
    plugin.cmd_hex(sample_view)
    plugin.cmd_string(sample_view)
    plugin.cmd_hex(sample_view)
    assert binaryninja.FORMS[-1][1][1].default == "4D 5A"


def test_selection_command(sample_view):
    assert plugin.cmd_selection(sample_view, 0x401000, 0) is None
    assert plugin.cmd_selection(None, 0x401000, 5) is None
    binaryninja.CHOICE_RESPONSES.append(0)  # the first pattern type: hex bytes (no earlier search)
    answer({"Pattern": "4D 5A"})
    task = plugin.cmd_selection(sample_view, 0x401000, 0x200)
    assert [hit.address for hit in task.outcome.hits] == [0x401100]
    assert "* **Scope:** Selection 0x401000-0x401200: 1 range, 512 bytes" in last_report(sample_view)[1]
    prompt, title, choices = binaryninja.CHOICES[-1]
    assert title == "Deep Search: Search Within Selection" and "0x401000-0x401200" in prompt
    assert choices[0] == "Hex bytes"
    binaryninja.CHOICE_RESPONSES.append(0)
    assert plugin.cmd_selection(sample_view, 0x401000, 0x200) is None  # the form was cancelled
    assert plugin.cmd_selection(sample_view, 0x401000, 0x200) is None  # the type choice was cancelled


def test_selection_form_starts_from_the_last_byte_search(sample_view):
    plugin.execute_byte_search(sample_view, SearchQuery("regex", "Hel+o"), show=False)
    plugin.execute_il_search(sample_view, SearchQuery("il", "push"), show=False)
    binaryninja.CHOICE_RESPONSES.append(0)  # the last used type is offered first
    answer({})
    task = plugin.cmd_selection(sample_view, 0x401000, 0x100)
    assert binaryninja.CHOICES[-1][2][0] == "Regular expression"
    assert task.query == SearchQuery("regex", "Hel+o", scope="selection", selection=(0x401000, 0x401100))
    assert [hit.address for hit in task.outcome.hits] == [0x401010]


def test_progress_text_failures_are_ignored(sample_view):
    class Stubborn(plugin.SearchTask):
        def __setattr__(self, name, value):
            if name == "progress" and hasattr(self, "query"):
                raise RuntimeError("task already finished")
            object.__setattr__(self, name, value)

    task = Stubborn(sample_view, SearchQuery("hex", "4D"))
    task._byte_progress(1, 2)
    assert task.progress == "Deep Search: searching..."


def test_repeat_and_history_commands(sample_view):
    assert plugin.cmd_repeat(sample_view) is None
    assert "no previous search" in binaryninja.MESSAGES[-1][1]
    assert plugin.cmd_history(sample_view) is None
    plugin.execute_byte_search(sample_view, SearchQuery("hex", "4D 5A"), show=False)
    plugin.execute_il_search(sample_view, SearchQuery("il", "push", il_level="disassembly"), show=False)
    repeated = plugin.cmd_repeat(sample_view)
    assert repeated.query.kind == "il"
    answer({"Search": 1})
    chosen = plugin.cmd_history(sample_view)
    assert chosen.query == SearchQuery("hex", "4D 5A")
    title, fields = binaryninja.FORMS[-1]
    assert title == "Deep Search: Search History" and fields[0].choices[1] == "hex 4D 5A"
    for bad in (7, -1, True):
        answer({"Search": bad})
        assert plugin.cmd_history(sample_view) is None
    assert plugin.cmd_history(sample_view) is None  # the form was cancelled


def test_clear_command(sample_view, settings):
    settings.set_bool(plugin.KEY_HIGHLIGHT, True)
    plugin.execute_byte_search(sample_view, SearchQuery("hex", "4D 5A"), show=False)
    binaryninja.MESSAGE_RESPONSES.append(YES)
    task = plugin.cmd_clear(sample_view)  # the removal runs in a background task
    assert isinstance(task, plugin.ClearTask) and task.finished and task.error is None
    assert (task.removed, task.cleared) == (2, 1)
    question = binaryninja.MESSAGES[-2]
    assert question[2] == binaryninja.MessageBoxButtonSet.YesNoButtonSet
    assert "Remove 2 tag(s) of type 'Deep Search'" in question[1] and "1 instruction(s)" in question[1]
    assert binaryninja.MESSAGES[-1][1] == "Removed 2 tag(s) and cleared 1 highlight(s)."
    assert sample_view.all_tags() == [] and sample_view.functions[0].highlights == {}
    assert plugin.cmd_clear(sample_view) == (0, 0)
    assert binaryninja.MESSAGES[-1][1] == "There are no Deep Search tags or highlights to clear."


def test_validity_callbacks():
    assert plugin._valid_view(object()) and not plugin._valid_view(None)
    assert plugin._valid_range(object(), 0, 1)
    assert not plugin._valid_range(object(), 0, 0) and not plugin._valid_range(None, 0, 1)


def test_message_box_failure_is_tolerated(monkeypatch):
    def broken(*args):
        raise RuntimeError("no UI")

    monkeypatch.setattr(binaryninja, "show_message_box", broken)
    plugin._message("hello", error=True)
    assert binaryninja.LOG[-1] == ("error", "Deep Search: hello")


def test_log_falls_back_when_logger_argument_is_unsupported(monkeypatch):
    seen = []
    monkeypatch.setattr(binaryninja, "log_info", lambda text: seen.append(text))
    plugin._log("info", "one argument only")
    assert seen == ["one argument only"]
    monkeypatch.delattr(binaryninja, "log_debug")
    plugin._log("debug", "ignored")
