from __future__ import annotations

import json
from types import SimpleNamespace

import pytest

import binaryninja
from deep_search import bn_adapter
from deep_search.core.errors import ParseError
from deep_search.core.models import Location
from deep_search.core.query import (
    SearchQuery,
    StoredState,
    highlights_to_json,
    history_to_json,
    state_from_json,
    state_to_json,
)

CYAN = binaryninja.HighlightStandardColor.CyanHighlightColor


def byte_query(text, kind="hex", **kwargs):
    return SearchQuery(kind, text, **kwargs)


# --------------------------------------------------------------------------
# view helpers
# --------------------------------------------------------------------------
def test_view_name(sample_view):
    assert bn_adapter.view_name(sample_view) == "sample.exe"
    assert bn_adapter.view_name(SimpleNamespace()) == "binary view"
    assert bn_adapter.view_name(SimpleNamespace(file=SimpleNamespace(filename=""))) == "binary view"


@pytest.mark.parametrize("filename, name", [("C:\\samples\\a.exe", "a.exe"), ("/tmp/b.bndb", "b.bndb"),
                                            ("C:/x\\y/c.dll", "c.dll"), ("plain.bin", "plain.bin"),
                                            ("C:\\dir\\", "binary view")])
def test_view_name_splits_both_separators_on_every_os(filename, name):
    assert bn_adapter.view_name(SimpleNamespace(file=SimpleNamespace(filename=filename))) == name


def test_segment_ranges(sample_view):
    assert bn_adapter.segment_ranges(sample_view) == [(0x400000, 0x403000)]
    assert bn_adapter.segment_ranges(sample_view, "executable") == [(0x400000, 0x401000)]
    assert bn_adapter.segment_ranges(sample_view, "data") == [(0x401000, 0x403000)]


def test_segment_ranges_skip_unreadable_and_broken_segments():
    bv = binaryninja.BinaryView(b"\x00" * 0x100, start=0)
    bv.add_segment(0x00, 0x10, binaryninja.SegmentFlag.SegmentWritable)  # not readable
    bv.add_segment(0x20, 0x10, binaryninja.SegmentFlag.SegmentReadable)

    class Broken:
        @property
        def start(self):
            raise RuntimeError("segment went away")

    bv._segments.append(Broken())
    assert bn_adapter.segment_ranges(bv) == [(0x20, 0x30)]


def test_scope_ranges(sample_view):
    assert bn_adapter.scope_ranges(sample_view, byte_query("4D")) == ([(0x400000, 0x403000)], [])
    assert bn_adapter.scope_ranges(sample_view, byte_query("4D", scope="executable"))[0] == [(0x400000, 0x401000)]
    assert bn_adapter.scope_ranges(sample_view, byte_query("4D", scope="view"))[0] == [(0x400000, 0x403000)]
    selection = byte_query("4D", scope="selection", selection=(0x401000, 0x401010))
    assert bn_adapter.scope_ranges(sample_view, selection) == ([(0x401000, 0x401010)], [])
    assert bn_adapter.scope_label(selection) == "Selection 0x401000-0x401010"
    assert bn_adapter.scope_label(byte_query("4D", scope="data")) == "Non-executable segments"


def test_view_without_segments_falls_back_to_the_whole_view():
    bv = binaryninja.BinaryView(b"MZ\x90\x00", start=0x1000)
    ranges, notes = bn_adapter.scope_ranges(bv, byte_query("4D"))
    assert ranges == [(0x1000, 0x1004)] and "whole view" in notes[0]
    assert bn_adapter.scope_ranges(bv, byte_query("4D", scope="executable")) == ([], [])
    assert bn_adapter.view_ranges(SimpleNamespace()) == []


def test_reader(sample_view):
    read = bn_adapter.make_reader(sample_view)
    assert read(0x401010, 5) == b"Hello"
    assert read(0x402800, 4) == b""


def test_resolve_location(sample_view):
    assert bn_adapter.resolve_location(sample_view, 0x400013) == Location((".text",), "check_mz", 0x400010)
    assert bn_adapter.resolve_location(sample_view, 0x401100) == Location((".rdata",))
    assert bn_adapter.resolve_location(sample_view, 0x900000) == Location()
    sample_view.add_section(".alias", 0x401000, 0x200)
    assert bn_adapter.resolve_location(sample_view, 0x401100).sections == (".alias", ".rdata")


def test_resolve_location_tolerates_broken_objects():
    class Unnamed:
        start = 0x10

        @property
        def name(self):
            raise RuntimeError("no name")

    view = SimpleNamespace(
        get_sections_at=lambda address: [SimpleNamespace(name=None), SimpleNamespace(name=".x")],
        get_functions_containing=lambda address: [SimpleNamespace(start="bad"), Unnamed()],
    )
    assert bn_adapter.resolve_location(view, 0x12) == Location((".x",), "", 0x10)
    failing = SimpleNamespace()
    assert bn_adapter.resolve_location(failing, 0x12) == Location()


# --------------------------------------------------------------------------
# byte search
# --------------------------------------------------------------------------
def test_run_byte_search(sample_view):
    outcome = bn_adapter.run_byte_search(sample_view, byte_query("4D 5A"))
    assert [hit.address for hit in outcome.hits] == [0x400013, 0x401100]
    assert outcome.hits[0].location == Location((".text",), "check_mz", 0x400010)
    assert outcome.hits[1].location == Location((".rdata",))
    assert outcome.result.unreadable == [(0x402800, 0x402900)]
    assert outcome.scope == "All segments" and outcome.notes == []
    assert outcome.pattern.canonical == "4D 5A"


def test_run_byte_search_scopes_and_kinds(sample_view):
    executable = bn_adapter.run_byte_search(sample_view, byte_query("4D 5A", scope="executable"))
    assert [hit.address for hit in executable.hits] == [0x400013]
    wide = bn_adapter.run_byte_search(sample_view, byte_query("Hello World", "string", encoding="utf16le"))
    assert [hit.address for hit in wide.hits] == [0x401040]
    both = bn_adapter.run_byte_search(
        sample_view, byte_query("hello world", "string", encoding="ascii+utf16le", ignore_case=True)
    )
    assert [hit.address for hit in both.hits] == [0x401010, 0x401040, 0x402100]
    yara = bn_adapter.run_byte_search(sample_view, byte_query("{ 68 [4] E8 }", "yara_hex"))
    assert [(hit.address, hit.match.length) for hit in yara.hits] == [(0x400043, 6)]
    regex = bn_adapter.run_byte_search(sample_view, byte_query(r"Hello\x20W", "regex"))
    assert [hit.address for hit in regex.hits] == [0x401010]
    selected = bn_adapter.run_byte_search(
        sample_view, byte_query("4D 5A", scope="selection", selection=(0x401000, 0x401200))
    )
    assert [hit.address for hit in selected.hits] == [0x401100]


def test_run_byte_search_limits_and_cancellation(sample_view):
    limited = bn_adapter.run_byte_search(sample_view, byte_query("00"), max_results=5)
    assert len(limited.hits) == 5 and limited.result.truncated
    calls = []

    def cancelled():
        calls.append(1)
        return len(calls) > 1

    outcome = bn_adapter.run_byte_search(sample_view, byte_query("00"), max_results=600, chunk_size=0x100,
                                         cancelled=cancelled)
    assert outcome.result.cancelled and not outcome.result.truncated
    assert 0 < len(outcome.hits) < 0x100 and all(hit.address < 0x400100 for hit in outcome.hits)
    # the partial results still have their locations (they are what the report shows)
    assert all(hit.location.sections == (".text",) for hit in outcome.hits)
    with pytest.raises(ParseError):
        bn_adapter.run_byte_search(sample_view, byte_query("4G"))


def test_cancelling_location_resolution_keeps_the_reported_rows(sample_view, monkeypatch):
    monkeypatch.setattr(bn_adapter, "MAX_REPORT_ROWS", 100)
    resolved = []
    scanned = []
    real_resolve, real_scan = bn_adapter.resolve_location, bn_adapter.scan

    def counting_resolve(bv, address):
        resolved.append(address)
        return real_resolve(bv, address)

    def recording_scan(*args, **kwargs):
        result = real_scan(*args, **kwargs)
        scanned.append(result)
        return result

    monkeypatch.setattr(bn_adapter, "resolve_location", counting_resolve)
    monkeypatch.setattr(bn_adapter, "scan", recording_scan)

    def search(cancelled):
        resolved.clear()
        scanned.clear()
        return bn_adapter.run_byte_search(sample_view, byte_query("00"), max_results=600, cancelled=cancelled)

    # the scan is not cancelled; the check at hit 0 passes and the cancel is seen at hit 256
    late = search(lambda: len(resolved) >= 1)
    assert late.result.cancelled and late.result.truncated and len(late.hits) == 600
    assert all(hit.location.sections for hit in late.hits[:256])
    assert all(hit.location == Location() for hit in late.hits[256:])
    # the cancel arrives right after the scan: the first MAX_REPORT_ROWS hits keep their location
    early = search(lambda: bool(scanned))
    assert early.result.cancelled and len(resolved) == 100
    assert all(hit.location.sections for hit in early.hits[:100])
    assert all(hit.location == Location() for hit in early.hits[100:])
    # cancelled before the scan started: nothing is found
    assert search(lambda: True).hits == []


# --------------------------------------------------------------------------
# IL text
# --------------------------------------------------------------------------
def test_function_lines_for_every_level(sample_view):
    check_mz, helper = sample_view.functions
    disassembly = bn_adapter.function_lines(check_mz, "disassembly")
    assert disassembly[0] == (0x400010, "cmp     word [ecx], 0x5a4d") and len(disassembly) == 4
    assert bn_adapter.function_lines(check_mz, "llil")[1] == (0x400017, "eax = 1")
    assert bn_adapter.function_lines(check_mz, "mlil") == [(0x400010, "if ([arg1].w != 0x5a4d) then 1 else 3"),
                                                          (0x400017, "return 1")]
    assert bn_adapter.function_lines(check_mz, "hlil") == [(0x400010, "if (*arg1 == 0x5a4d)"), (0x400017, "    return   1;")]
    assert bn_adapter.function_lines(helper, "mlil") is None  # raises
    assert bn_adapter.function_lines(helper, "hlil") is None  # unavailable
    assert bn_adapter.function_lines(helper, "pseudo_c") is None
    assert bn_adapter.function_lines(check_mz, "disassembly", max_lines=2) == disassembly[:2]


def test_function_lines_hlil_without_root_uses_instructions(sample_view):
    check_mz = sample_view.functions[0]
    check_mz.il["hlil"] = binaryninja.FakeILFunction([(0x400010, "if (x)"), (0x400017, "return 1")])
    assert bn_adapter.function_lines(check_mz, "hlil") == [(0x400010, "if (x)"), (0x400017, "return 1")]
    check_mz.il["llil"] = binaryninja.FakeILFunction([(0x400010, "a"), (0x400011, "b"), (0x400012, "c")])
    assert bn_adapter.function_lines(check_mz, "llil", max_lines=2) == [(0x400010, "a"), (0x400011, "b")]
    check_mz.il["hlil"] = binaryninja.FakeILFunction([], lines=[(0x400010, "a"), (0x400011, "b"), (0x400012, "c")])
    assert bn_adapter.function_lines(check_mz, "hlil", max_lines=1) == [(0x400010, "a")]


def test_function_lines_skip_entries_without_an_address():
    function = SimpleNamespace(
        instructions=[([], None), ([SimpleNamespace(text="nop")], 0x10)],
        llil=SimpleNamespace(instructions=[SimpleNamespace(address=None), SimpleNamespace(address=0x20)]),
    )
    assert bn_adapter.function_lines(function, "disassembly") == [(0x10, "nop")]
    assert [address for address, _text in bn_adapter.function_lines(function, "llil")] == [0x20]


def test_broken_cancel_callback_stops_il_search(sample_view):
    def cancelled():
        raise RuntimeError("task deleted")

    outcome = bn_adapter.run_il_search(sample_view, SearchQuery("il", "e"), cancelled=cancelled)
    assert outcome.cancelled and outcome.functions == 0


def test_run_il_search(sample_view):
    outcome = bn_adapter.run_il_search(sample_view, SearchQuery("il", "RETURN 1", ignore_case=True))
    assert [(hit.address, hit.function, hit.function_start) for hit in outcome.hits] == [(0x400017, "check_mz", 0x400010)]
    assert (outcome.functions, outcome.failed, outcome.lines) == (1, 1, 2)
    sensitive = bn_adapter.run_il_search(sample_view, SearchQuery("il", "RETURN 1", ignore_case=False))
    assert sensitive.hits == []
    llil = bn_adapter.run_il_search(sample_view, SearchQuery("il", "push(0x401010)", il_level="llil", ignore_case=True))
    assert [(hit.address, hit.function) for hit in llil.hits] == [(0x400043, "helper")]
    disassembly = bn_adapter.run_il_search(
        sample_view, SearchQuery("il", "cmp word [ ecx ],0x5a4d", il_level="disassembly", ignore_case=True)
    )
    assert [hit.address for hit in disassembly.hits] == [0x400010]


def test_run_il_search_limits_progress_and_cancel(sample_view):
    progress = []
    outcome = bn_adapter.run_il_search(sample_view, SearchQuery("il", "e", il_level="disassembly", ignore_case=True),
                                       max_results=3, progress=lambda index, total: progress.append((index, total)))
    assert len(outcome.hits) == 3 and outcome.truncated and progress == [(0, 2)]
    cancelled = bn_adapter.run_il_search(sample_view, SearchQuery("il", "e", ignore_case=True), cancelled=lambda: True)
    assert cancelled.cancelled and cancelled.hits == [] and cancelled.functions == 0
    broken = bn_adapter.run_il_search(sample_view, SearchQuery("il", "e", il_level="llil", ignore_case=True),
                                      progress=lambda index, total: 1 / 0)
    assert broken.functions == 2
    only = bn_adapter.run_il_search(sample_view, SearchQuery("il", "push", il_level="disassembly", ignore_case=True),
                                    functions=[sample_view.functions[1]])
    assert [hit.function for hit in only.hits] == ["helper", "helper"]
    with pytest.raises(ParseError):
        bn_adapter.run_il_search(sample_view, byte_query("4D"))
    with pytest.raises(ValueError):
        bn_adapter.run_il_search(sample_view, SearchQuery("il", "e"), max_results=0)


def test_run_il_search_caps_function_count(sample_view, monkeypatch):
    monkeypatch.setattr(bn_adapter, "MAX_IL_FUNCTIONS", 1)
    outcome = bn_adapter.run_il_search(sample_view, SearchQuery("il", "push", il_level="disassembly", ignore_case=True))
    assert outcome.hits == [] and outcome.functions == 1 and "first 1 functions" in outcome.notes[0]


# --------------------------------------------------------------------------
# undo grouping
# --------------------------------------------------------------------------
def test_undo_group_uses_undoable_transaction(sample_view):
    with bn_adapter.undo_group(sample_view):
        sample_view.create_tag_type("T", "t")
        sample_view.add_tag(0x401000, "T", "x")
    assert sample_view.undo_log == ["begin", "commit"]
    with pytest.raises(RuntimeError):
        with bn_adapter.undo_group(sample_view):
            sample_view.add_tag(0x401004, "T", "y")
            raise RuntimeError("boom")
    assert sample_view.undo_log[-1] == "revert"
    assert sample_view.all_tags() == [(0x401000, "T", "x")]


def test_undo_group_falls_back_to_begin_and_commit():
    log = []
    view = SimpleNamespace(begin_undo_actions=lambda: log.append("begin") or "id-1",
                           commit_undo_actions=lambda state=None: log.append(("commit", state)))
    with bn_adapter.undo_group(view):
        log.append("work")
    assert log == ["begin", "work", ("commit", "id-1")]

    def failing_begin():
        raise RuntimeError("old API")

    log.clear()
    view = SimpleNamespace(begin_undo_actions=failing_begin, commit_undo_actions=lambda *a: log.append(("commit",) + a))
    with bn_adapter.undo_group(view):
        pass
    assert log == [("commit",)]

    def failing_commit(*args):
        raise RuntimeError("nope")

    with bn_adapter.undo_group(SimpleNamespace(commit_undo_actions=failing_commit)):
        pass
    with bn_adapter.undo_group(SimpleNamespace()):
        pass


# --------------------------------------------------------------------------
# tags and highlights
# --------------------------------------------------------------------------
def test_tag_texts():
    assert bn_adapter.tag_text("hex 4D", 1) == "hex 4D (1 byte)"
    assert bn_adapter.tag_text("hex 4D", 2) == "hex 4D (2 bytes)"
    assert len(bn_adapter.tag_text("x" * 500, 2)) == bn_adapter.MAX_TAG_TEXT
    assert bn_adapter.il_tag_text("y" * 500).endswith("...")


def test_apply_tags(sample_view):
    items = [(0x400013, "hex 4D 5A (2 bytes)"), (0x401100, "hex 4D 5A (2 bytes)")]
    assert bn_adapter.apply_tags(sample_view, items, 100) == (2, 0)
    assert sample_view.get_tag_type(bn_adapter.TAG_TYPE_NAME).icon == bn_adapter.TAG_ICON
    check_mz = sample_view.functions[0]
    assert [tag.data for tag in check_mz.get_tags_at(0x400013)] == ["hex 4D 5A (2 bytes)"]
    assert [tag.data for tag in sample_view.get_tags_at(0x401100)] == ["hex 4D 5A (2 bytes)"]
    # same text at the same address is not added twice, other texts are
    assert bn_adapter.apply_tags(sample_view, items, 100) == (0, 2)
    assert bn_adapter.apply_tags(sample_view, [(0x401100, "other")], 100) == (1, 0)
    assert len(sample_view.all_tags()) == 3
    assert len(sample_view.tag_types) == 1


def test_apply_tags_limits(sample_view):
    items = [(0x401000 + i, "t") for i in range(10)]
    assert bn_adapter.apply_tags(sample_view, items, 4) == (4, 0)
    assert bn_adapter.apply_tags(sample_view, [], 4) == (0, 0)
    assert bn_adapter.apply_tags(sample_view, items, 0) == (0, 0)

    class NoTags:
        def get_tag_type(self, name):
            return None

        def create_tag_type(self, name, icon):
            return None

    assert bn_adapter.apply_tags(NoTags(), items, 4) == (0, 0)


def test_apply_and_clear_highlights(sample_view):
    records = bn_adapter.apply_highlights(sample_view, [0x400013, 0x400014, 0x401100, 0x400048, 0x400049])
    assert records == [(0x400010, 0x400010), (0x400040, 0x400048)]
    check_mz, helper = sample_view.functions
    assert check_mz.get_instr_highlight(0x400010).color == CYAN
    assert helper.get_instr_highlight(0x400048).color == CYAN
    # the user re-colors one instruction: it is left alone
    helper.set_user_instr_highlight(0x400048, binaryninja.HighlightStandardColor.RedHighlightColor)
    assert bn_adapter.clear_highlights(sample_view, records + [(0x999999, 1)]) == 1
    assert check_mz.highlights == {}
    assert helper.get_instr_highlight(0x400048).color == binaryninja.HighlightStandardColor.RedHighlightColor
    assert bn_adapter.apply_highlights(sample_view, [0x400010, 0x400017], limit=1) == [(0x400010, 0x400010)]


def test_existing_highlights_are_left_alone(sample_view):
    red = binaryninja.HighlightStandardColor.RedHighlightColor
    check_mz, helper = sample_view.functions
    helper.set_user_instr_highlight(0x400048, red)  # the user's own highlight
    records = bn_adapter.apply_highlights(sample_view, [0x400013, 0x400048, 0x400049])
    assert records == [(0x400010, 0x400010)]  # (0x400040, 0x400048) is not recorded as Deep Search's
    assert helper.get_instr_highlight(0x400048).color == red
    bn_adapter.remember_highlights(sample_view, records)
    assert bn_adapter.clear_annotations(sample_view) == (0, 1)
    assert helper.get_instr_highlight(0x400048).color == red and check_mz.highlights == {}
    # a custom color and a highlight that cannot be read are not overwritten either
    helper.set_user_instr_highlight(0x400043, binaryninja.HighlightColor(red=1, green=2, blue=3))
    check_mz.get_instr_highlight = lambda addr, arch=None: 1 / 0
    assert bn_adapter.apply_highlights(sample_view, [0x400013, 0x400043]) == []
    assert helper.get_instr_highlight(0x400043).red == 1


def test_clear_highlights_skips_functions_that_fail(sample_view):
    check_mz = sample_view.functions[0]
    check_mz.set_user_instr_highlight(0x400010, CYAN)

    def broken(addr, arch=None):
        raise RuntimeError("function was deleted")

    check_mz.get_instr_highlight = broken
    assert bn_adapter.clear_highlights(sample_view, [(0x400010, 0x400010)]) == 0


def test_color_value_handles_styles():
    assert bn_adapter._color_value(binaryninja.HighlightColor(CYAN)) == int(CYAN)
    assert bn_adapter._color_value(binaryninja.HighlightColor(red=1, green=2, blue=3)) is None
    assert bn_adapter._color_value(CYAN) == int(CYAN)
    assert bn_adapter._color_value(SimpleNamespace(style="weird")) is None
    assert bn_adapter._color_value(SimpleNamespace(color="cyan")) is None


def test_instruction_start_tolerates_failures():
    assert bn_adapter.instruction_start(SimpleNamespace(get_basic_block_at=lambda a: None), 5) is None
    assert bn_adapter.instruction_start(SimpleNamespace(), 5) is None
    block = SimpleNamespace(get_instruction_containing_address=lambda a: (False, 0))
    assert bn_adapter.instruction_start(SimpleNamespace(get_basic_block_at=lambda a: block), 5) is None


# --------------------------------------------------------------------------
# metadata
# --------------------------------------------------------------------------
def test_history_storage(sample_view):
    assert bn_adapter.load_history(sample_view) == []
    history = [SearchQuery("hex", "4D 5A"), SearchQuery("il", "call")]
    assert bn_adapter.save_history(sample_view, history)
    assert bn_adapter.load_history(sample_view) == history
    sample_view.store_metadata(bn_adapter.STATE_KEY, "{corrupt")
    assert bn_adapter.load_history(sample_view) == []
    sample_view.store_metadata(bn_adapter.STATE_KEY, [1, 2, 3])
    assert bn_adapter.load_history(sample_view) == []

    class ReadOnly:
        def store_metadata(self, key, value):
            raise RuntimeError("database is read-only")

        def query_metadata(self, key):
            raise RuntimeError("broken")

    assert not bn_adapter.save_history(ReadOnly(), history)
    assert bn_adapter.load_history(ReadOnly()) == []


def test_highlight_record_storage(sample_view):
    assert bn_adapter.load_highlight_records(sample_view) == []
    assert bn_adapter.remember_highlights(sample_view, [(1, 2)])
    assert bn_adapter.remember_highlights(sample_view, [(3, 4), (1, 2)])
    assert bn_adapter.load_highlight_records(sample_view) == [(1, 2), (3, 4)]
    sample_view.store_metadata(bn_adapter.STATE_KEY, "nonsense")
    assert bn_adapter.load_highlight_records(sample_view) == []

    class ReadOnly:
        def query_metadata(self, key):
            raise KeyError(key)

        def store_metadata(self, key, value):
            raise RuntimeError("read-only")

    assert not bn_adapter.remember_highlights(ReadOnly(), [(1, 2)])


def test_history_and_highlight_records_share_one_document(sample_view):
    query = SearchQuery("hex", "4D 5A")
    assert bn_adapter.remember_highlights(sample_view, [(1, 2)])
    assert bn_adapter.add_to_history(sample_view, query, 5)
    assert set(sample_view.metadata) == {bn_adapter.STATE_KEY}
    assert state_from_json(sample_view.query_metadata(bn_adapter.STATE_KEY)) == StoredState((query,), ((1, 2),))
    assert bn_adapter.remove_from_history(sample_view)  # clearing the history keeps the highlight records
    assert bn_adapter.load_highlight_records(sample_view) == [(1, 2)] and bn_adapter.load_history(sample_view) == []


def test_clear_annotations(sample_view):
    assert bn_adapter.clear_annotations(sample_view) == (0, 0)
    bn_adapter.apply_tags(sample_view, [(0x400013, "a"), (0x401100, "b")], 10)
    records = bn_adapter.apply_highlights(sample_view, [0x400013])
    bn_adapter.remember_highlights(sample_view, records)
    sample_view.create_tag_type("Mine", "m")
    sample_view.add_tag(0x401000, "Mine", "keep me")
    assert bn_adapter.clear_annotations(sample_view) == (2, 1)
    assert sample_view.all_tags() == [(0x401000, "Mine", "keep me")]
    assert sample_view.functions[0].highlights == {}
    assert bn_adapter.load_highlight_records(sample_view) == []
    assert state_from_json(sample_view.query_metadata(bn_adapter.STATE_KEY)).highlights == ()
    assert sample_view.undo_log[-2:] == ["begin", "commit"]


NEWER_STATE = '{"highlights":[[4194320,4194320]],"queries":[{"future":1,"kind":"hex","text":"4D"}],"version":2}'


def test_a_state_of_a_newer_version_is_never_overwritten(sample_view):
    from deep_search import plugin

    sample_view.store_metadata(bn_adapter.STATE_KEY, NEWER_STATE)
    plugin._register_settings()
    binaryninja.Settings().set_bool(plugin.KEY_HIGHLIGHT, True)
    plugin.execute_byte_search(sample_view, SearchQuery("hex", "4D 5A"), show=False)
    assert sample_view.query_metadata(bn_adapter.STATE_KEY) == NEWER_STATE  # byte-identical
    assert bn_adapter.state_is_newer(sample_view)
    # highlights that could not be recorded (and so never cleared) are not set; tagging still works
    assert sample_view.functions[0].highlights == {} and len(sample_view.all_tags()) == 2
    assert plugin.NEWER_STATE_HIGHLIGHT_NOTE in plugin.last_results(sample_view).summary.notes

    def warnings():
        return [text for level, text in binaryninja.LOG if level == "warn" and "newer version" in text]

    assert len(warnings()) == 1 and bn_adapter.STATE_KEY in warnings()[0]
    assert not bn_adapter.add_to_history(sample_view, SearchQuery("hex", "90"), 5)
    assert not bn_adapter.remove_from_history(sample_view)
    assert not bn_adapter.save_history(sample_view, [])
    assert not bn_adapter.remember_highlights(sample_view, [(1, 2)])
    assert bn_adapter.load_history(sample_view) == [] and bn_adapter.load_highlight_records(sample_view) == []
    bn_adapter.clear_annotations(sample_view)
    assert sample_view.query_metadata(bn_adapter.STATE_KEY) == NEWER_STATE
    assert len(warnings()) == 1  # logged once per view and session


def test_the_newer_state_warning_without_session_storage(sample_view, monkeypatch):
    sample_view.store_metadata(bn_adapter.STATE_KEY, NEWER_STATE)
    monkeypatch.setattr(type(sample_view), "session_data", property(lambda self: 1 / 0))
    assert not bn_adapter.add_to_history(sample_view, SearchQuery("hex", "90"), 5)
    assert not bn_adapter.add_to_history(sample_view, SearchQuery("hex", "91"), 5)
    assert len([text for level, text in binaryninja.LOG if level == "warn" and "newer version" in text]) == 2
    assert sample_view.query_metadata(bn_adapter.STATE_KEY) == NEWER_STATE


def test_the_documents_of_earlier_versions_carry_over(sample_view):
    """Earlier versions kept the history and the highlight records as two documents under other keys."""
    older = [SearchQuery("hex", "4D 5A"), SearchQuery("il", "call")]
    sample_view.store_metadata(bn_adapter.LEGACY_HISTORY_KEY, history_to_json(older))
    sample_view.store_metadata(bn_adapter.LEGACY_HIGHLIGHTS_KEY, highlights_to_json([(0x400010, 0x400010)]))
    before = sample_view.metadata
    assert bn_adapter.load_history(sample_view) == older
    assert bn_adapter.load_highlight_records(sample_view) == [(0x400010, 0x400010)]
    assert sample_view.metadata == before  # reading writes nothing
    newest = SearchQuery("regex", "MZ")
    assert bn_adapter.add_to_history(sample_view, newest, 20)
    assert set(sample_view.metadata) == {bn_adapter.STATE_KEY}  # the old documents are part of the state now
    state = state_from_json(sample_view.query_metadata(bn_adapter.STATE_KEY))
    assert state == StoredState((newest,) + tuple(older), ((0x400010, 0x400010),))
    # Clear Tags and Highlights still finds a highlight an earlier version set, and keeps the history
    sample_view.functions[0].set_user_instr_highlight(0x400010, CYAN)
    assert bn_adapter.clear_annotations(sample_view) == (0, 1)
    assert sample_view.functions[0].highlights == {}
    assert bn_adapter.load_history(sample_view) == [newest] + older


def test_old_documents_next_to_the_state_are_merged_without_duplicates(sample_view):
    first, second, third = SearchQuery("hex", "01"), SearchQuery("hex", "02"), SearchQuery("hex", "03")
    sample_view.store_metadata(bn_adapter.STATE_KEY, state_to_json([first, second], [(1, 2)]))
    sample_view.store_metadata(bn_adapter.LEGACY_HISTORY_KEY, history_to_json([second, third]))
    sample_view.store_metadata(bn_adapter.LEGACY_HIGHLIGHTS_KEY, highlights_to_json([(1, 2), (3, 4)]))
    assert bn_adapter.load_history(sample_view) == [first, second, third]
    assert bn_adapter.load_highlight_records(sample_view) == [(1, 2), (3, 4)]
    assert bn_adapter.remember_highlights(sample_view, [(5, 6)])
    assert set(sample_view.metadata) == {bn_adapter.STATE_KEY}
    assert bn_adapter.load_history(sample_view) == [first, second, third]
    assert bn_adapter.load_highlight_records(sample_view) == [(1, 2), (3, 4), (5, 6)]


def test_unreadable_documents_of_earlier_versions(sample_view):
    newer = '{"queries":[],"version":2}'
    sample_view.store_metadata(bn_adapter.LEGACY_HISTORY_KEY, newer)  # never written by Deep Search: kept
    sample_view.store_metadata(bn_adapter.LEGACY_HIGHLIGHTS_KEY, "nonsense")  # corrupt: nothing to carry over
    assert bn_adapter.load_history(sample_view) == [] and bn_adapter.load_highlight_records(sample_view) == []
    query = SearchQuery("hex", "90")
    assert bn_adapter.add_to_history(sample_view, query, 5)
    assert sample_view.query_metadata(bn_adapter.LEGACY_HISTORY_KEY) == newer
    assert bn_adapter.LEGACY_HIGHLIGHTS_KEY not in sample_view.metadata
    assert bn_adapter.load_history(sample_view) == [query]


def test_old_documents_stay_until_the_state_is_written(sample_view, monkeypatch):
    older = [SearchQuery("hex", "01")]
    sample_view.store_metadata(bn_adapter.LEGACY_HISTORY_KEY, history_to_json(older))

    def refuse(key, value, *args, **kwargs):
        raise RuntimeError("read-only database")

    monkeypatch.setattr(sample_view, "store_metadata", refuse)
    assert not bn_adapter.add_to_history(sample_view, SearchQuery("hex", "02"), 5)
    assert bn_adapter.load_history(sample_view) == older  # nothing was lost
    assert set(sample_view.metadata) == {bn_adapter.LEGACY_HISTORY_KEY}


def test_clear_annotations_survives_metadata_removal_failure(sample_view):
    sample_view.store_metadata(bn_adapter.LEGACY_HIGHLIGHTS_KEY, highlights_to_json([(0x400010, 0x400010)]))

    def refuse(key):
        raise RuntimeError("cannot remove")

    sample_view.remove_metadata = refuse
    assert bn_adapter.clear_annotations(sample_view) == (0, 0)
    assert bn_adapter.STATE_KEY in sample_view.metadata  # the state was written; the old document is merged again
    assert bn_adapter.clear_annotations(sample_view) == (0, 0)


def test_unreadable_stored_entries_are_logged_and_kept(sample_view):
    from deep_search.core.query import dump_json

    other_python = {"kind": "string", "text": "x", "encoding": "no-such-codec-here"}
    good = SearchQuery("hex", "4D 5A")
    sample_view.store_metadata(bn_adapter.STATE_KEY, dump_json(
        {"version": 1, "queries": [good.to_dict(), other_python], "highlights": [[0x400010, 0x400010], "junk"]}))
    del binaryninja.LOG[:]
    assert bn_adapter.load_history(sample_view) == [good]
    assert bn_adapter.load_highlight_records(sample_view) == [(0x400010, 0x400010)]
    warnings = [text for level, text in binaryninja.LOG if level == "warn"]
    assert len(warnings) == 1 and warnings[0].startswith("Deep Search: 2 stored search history or highlight entries")
    # a later write keeps the entry this version cannot read (behind the history)
    assert bn_adapter.add_to_history(sample_view, SearchQuery("hex", "90"), 10)
    stored = json.loads(sample_view.query_metadata(bn_adapter.STATE_KEY))
    assert stored["queries"][1:] == [good.to_dict(), other_python]
    assert stored["highlights"] == [[0x400010, 0x400010]]
    assert bn_adapter.remove_from_history(sample_view, good)
    # the next load finds 1 unreadable entry (the junk record is gone): logged once more, with the new count
    assert len([level for level, _text in binaryninja.LOG if level == "warn"]) == 2
    assert binaryninja.LOG[-1][1].startswith("Deep Search: 1 stored search history or highlight entry")
    assert other_python in json.loads(sample_view.query_metadata(bn_adapter.STATE_KEY))["queries"]
    # clearing the whole history clears it too
    assert bn_adapter.remove_from_history(sample_view)
    assert json.loads(sample_view.query_metadata(bn_adapter.STATE_KEY))["queries"] == []


def test_a_corrupt_state_is_logged_once(sample_view):
    sample_view.store_metadata(bn_adapter.STATE_KEY, "{corrupt")
    del binaryninja.LOG[:]
    assert bn_adapter.load_history(sample_view) == [] and bn_adapter.load_highlight_records(sample_view) == []
    warnings = [text for level, text in binaryninja.LOG if level == "warn"]
    assert len(warnings) == 1 and "could not be read" in warnings[0] and bn_adapter.STATE_KEY in warnings[0]
