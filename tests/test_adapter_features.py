"""Adapter features: raw file scope, data symbols and references, find next/previous, selection patterns,
Pseudo C and SSA listings, IL scopes, analysis state, per-search tag removal and the history helpers."""

from __future__ import annotations

from types import SimpleNamespace

import pytest

import binaryninja
from deep_search import bn_adapter
from deep_search.core.errors import ParseError
from deep_search.core.models import Location
from deep_search.core.query import SearchQuery

RX = binaryninja.SegmentFlag.SegmentReadable | binaryninja.SegmentFlag.SegmentExecutable
RO = binaryninja.SegmentFlag.SegmentReadable


def query(text, kind="hex", **kwargs):
    return SearchQuery(kind, text, **kwargs)


# --------------------------------------------------------------------------
# ranges, raw file, whole view
# --------------------------------------------------------------------------
def test_mapped_ranges(sample_view):
    assert bn_adapter.mapped_ranges(sample_view) == [(0x400000, 0x403000)]
    assert bn_adapter.mapped_ranges(binaryninja.BinaryView(b"ab")) is None
    # every segment counts, readable or not; broken segment objects are ignored
    bv = binaryninja.BinaryView(b"\x00" * 0x4000, start=0x1000)
    bv.add_segment(0x1000, 0x1000, RO)
    bv.add_segment(0x2000, 0x1000, binaryninja.SegmentFlag.SegmentExecutable)
    bv.add_segment(0x4000, 0x1000, RO)
    bv._segments.append(SimpleNamespace(start="x", end=None))
    assert bn_adapter.mapped_ranges(bv) == [(0x1000, 0x3000), (0x4000, 0x5000)]
    assert bn_adapter.segment_ranges(bv) == [(0x1000, 0x2000), (0x4000, 0x5000)]


def test_whole_view_scope_skips_the_gaps_between_segments():
    bv = binaryninja.BinaryView(b"\x00" * 0x400, start=0x1000)
    bv.add_segment(0x1000, 0x100, RO)
    bv.add_segment(0x1300, 0x100, RO)
    bv.write(0x1310, b"MZ")
    bv.write(0x1180, b"MZ")  # outside every segment
    outcome = bn_adapter.run_byte_search(bv, query("4D 5A", scope="view"))
    assert [hit.address for hit in outcome.hits] == [0x1310]
    assert outcome.result.unmapped == [(0x1100, 0x1300)] and outcome.result.unreadable == []
    assert outcome.result.notes == ["512 byte(s) between the mapped ranges were skipped without reading (nothing "
                                    "is mapped there)."]
    assert all(not (0x1100 <= address < 0x1300) for address, _length in bv.reads)


def x_only_view():
    """Readable segments around a segment without the readable flag that bv.read can still read."""
    bv = binaryninja.BinaryView(b"\x00" * 0x4000, start=0x1000)
    bv.add_segment(0x1000, 0x1000, RO)
    bv.add_segment(0x2000, 0x1000, binaryninja.SegmentFlag.SegmentExecutable)
    bv.add_segment(0x4000, 0x1000, RO)
    bv.write(0x1100, b"MZ")
    bv.write(0x2000, b"MZMZ")
    bv.write(0x3800, b"MZ")  # in the gap: no segment maps it
    bv.write(0x4100, b"MZ")
    return bv


def test_whole_view_searches_segments_that_are_not_marked_readable():
    # regression: the Whole view scope used only the readable segments as the readable ranges and so skipped the
    # X-only segment, reporting its bytes as unreadable although bv.read returns them
    bv = x_only_view()
    assert bv.read(0x2000, 4) == b"MZMZ"
    outcome = bn_adapter.run_byte_search(bv, query("4D 5A", scope="view"))
    assert [hit.address for hit in outcome.hits] == [0x1100, 0x2000, 0x2002, 0x4100]
    assert outcome.result.unmapped == [(0x3000, 0x4000)] and outcome.result.unreadable == []
    assert all(not (0x3000 <= address < 0x4000) for address, _length in bv.reads)
    # the segment scopes keep searching only readable segments, so Whole view is not the same as All segments
    segments = bn_adapter.run_byte_search(bv, query("4D 5A"))
    assert [hit.address for hit in segments.hits] == [0x1100, 0x4100]
    assert segments.result.unmapped == [] and segments.result.unreadable == []
    # a selection inside the X-only segment is searched too
    selection = bn_adapter.run_byte_search(bv, query("4D 5A", scope="selection", selection=(0x1F00, 0x2100)))
    assert [hit.address for hit in selection.hits] == [0x2000, 0x2002]


def test_whole_view_still_reports_holes_inside_segments_as_unreadable():
    bv = x_only_view()
    bv.add_hole(0x2800, 0x2900)
    outcome = bn_adapter.run_byte_search(bv, query("4D 5A", scope="view"))
    assert outcome.result.unreadable == [(0x2800, 0x2900)] and outcome.result.unmapped == [(0x3000, 0x4000)]
    assert outcome.result.notes[-1] == ("256 byte(s) could not be read (the view returned no data for them) and "
                                        "were skipped.")


def raw_sample():
    bv = binaryninja.BinaryView(b"\x00" * 0x200, start=0x401000, filename="C:/x/raw.exe")
    bv.add_segment(0x401000, 0x200, RX, data_offset=0x400)
    raw = bv.set_raw(b"MZ" + b"\x00" * 0x3FE + b"\x00" * 0x10 + b"MZ" + b"\x00" * 0x1EE + b"overlay MZ")
    bv.write(0x401010, b"MZ")
    bv.add_function(0x401000, [[(b"\x90" * 0x20, "nop")]], name="start")
    return bv, raw


def test_raw_file_scope_reports_file_offsets_and_mapped_addresses():
    bv, raw = raw_sample()
    assert bn_adapter.raw_view(bv) is raw
    outcome = bn_adapter.run_byte_search(bv, query("4D 5A", scope="raw"))
    assert [(hit.file_offset, hit.address) for hit in outcome.hits] == [(0, None), (0x410, 0x401010), (0x608, None)]
    assert outcome.hits[1].location.function == "start"
    assert outcome.hits[0].location == Location()
    assert outcome.scope == "Raw file"
    assert outcome.notes == ["2 match(es) lie in parts of the file that are not mapped into the view (no address)."]
    assert raw.reads and not any(address >= 0x400000 for address, _length in raw.reads)


def test_raw_file_scope_needs_a_raw_view():
    bv = SimpleNamespace(file=SimpleNamespace(raw=None), parent_view=None)
    with pytest.raises(ParseError):
        bn_adapter.scope_ranges(bv, query("4D", scope="raw"))
    assert bn_adapter.raw_view(SimpleNamespace()) is None


def test_mapped_address_tolerates_failures():
    assert bn_adapter.mapped_address(SimpleNamespace(), 5) is None
    assert bn_adapter.mapped_address(SimpleNamespace(get_address_for_data_offset=lambda offset: "x"), 5) is None


# --------------------------------------------------------------------------
# data symbols and references
# --------------------------------------------------------------------------
def test_data_hits_name_their_variable(sample_view):
    sample_view.add_data_var(0x401010, 12, "g_greeting")
    sample_view.add_data_var(0x401100, 4)
    assert bn_adapter.resolve_location(sample_view, 0x401014) == Location(
        (".rdata",), symbol="g_greeting", symbol_start=0x401010)
    assert bn_adapter.resolve_location(sample_view, 0x401100).symbol == "data_401100"
    assert bn_adapter.resolve_location(sample_view, 0x401050).symbol == ""  # past the variable's end
    sample_view.define_user_symbol(binaryninja.Symbol(binaryninja.SymbolType.DataSymbol, 0x401050, "label"))
    assert bn_adapter.data_symbol(sample_view, 0x401050) == ("label", 0x401050)
    assert Location((".rdata",), symbol="g", symbol_start=0x10).describe(0x14) == "g+0x4 [.rdata]"
    assert Location(symbol="g", symbol_start=0x10).describe(0x8) == "g-0x8"


def test_data_symbol_tolerates_broken_objects():
    class Odd:
        address = 0x10

        def __len__(self):
            raise RuntimeError("no type")

        name = None
        symbol = SimpleNamespace(name="sym")

    view = SimpleNamespace(get_data_var_at=lambda address: Odd(), get_previous_data_var_before=lambda address: None)
    assert bn_adapter.data_symbol(view, 0x10) == ("sym", 0x10)
    assert bn_adapter.data_symbol(view, 0x11) == ("", None)
    broken = SimpleNamespace(get_data_var_at=lambda address: 1 / 0)
    assert bn_adapter.data_symbol(broken, 0x10) == ("", None)


def test_references_are_capped(sample_view):
    for source in (0x400044, 0x400050, 0x400060, 0x400070):
        sample_view.add_code_ref(source, 0x401010)
    sample_view.add_data_ref(0x402000, 0x401012)
    refs, more = bn_adapter.references(sample_view, 0x401010, 4)
    assert refs == (0x400044, 0x400050, 0x400060) and more
    assert bn_adapter.references(sample_view, 0x401012, 1) == ((0x402000,), False)
    assert bn_adapter.references(SimpleNamespace(), 0x10, 1) == ((), False)


def test_byte_search_finds_references_when_asked(sample_view):
    sample_view.add_code_ref(0x400043, 0x401010)
    outcome = bn_adapter.run_byte_search(sample_view, query("Hello", "string"), find_refs=True)
    assert [(hit.address, hit.refs) for hit in outcome.hits] == [(0x401010, (0x400043,))]
    assert bn_adapter.run_byte_search(sample_view, query("Hello", "string")).hits[0].refs == ()


def test_variants_and_status_messages(sample_view, monkeypatch):
    monkeypatch.setattr(bn_adapter, "STATUS_INTERVAL", 2)
    sample_view.write(0x402200, bytes(c ^ 0x33 for c in b"Hello"))
    messages = []
    outcome = bn_adapter.run_byte_search(sample_view, query("Hello", "string", variant="xor", xor_keys="0-255"),
                                         status=messages.append)
    assert [(hit.address, hit.variant) for hit in outcome.hits] == [(0x401010, "xor 0x00"), (0x402200, "xor 0x33")]
    zeros = bn_adapter.run_byte_search(sample_view, query("00"), max_results=5, status=messages.append)
    assert len(zeros.hits) == 5 and "resolving locations 4 of 5..." in messages
    bn_adapter.run_byte_search(sample_view, query("00"), max_results=5, status=lambda text: 1 / 0)  # tolerated


# --------------------------------------------------------------------------
# find next / previous and navigation
# --------------------------------------------------------------------------
def test_find_next_and_previous(sample_view):
    q = query("4D 5A")
    assert bn_adapter.find_adjacent(sample_view, q, 0x400000, True) == 0x400013
    assert bn_adapter.find_adjacent(sample_view, q, 0x400013, True) == 0x401100
    assert bn_adapter.find_adjacent(sample_view, q, 0x401100, True) is None
    assert bn_adapter.find_adjacent(sample_view, q, 0x402FFF, False) == 0x401100
    assert bn_adapter.find_adjacent(sample_view, q, 0x401100, False) == 0x400013
    assert bn_adapter.find_adjacent(sample_view, q, 0x400013, False) is None


def test_find_previous_widens_its_window(sample_view, monkeypatch):
    monkeypatch.setattr(bn_adapter, "FIND_WINDOW", 4)
    monkeypatch.setattr(bn_adapter, "FIND_MAX_WINDOW", 64)
    assert bn_adapter.find_adjacent(sample_view, query("4D 5A"), 0x402F00, False) == 0x401100
    # every start counts, so overlapping matches are found too
    sample_view.write(0x402300, b"\x01\x01\x01")
    assert bn_adapter.find_adjacent(sample_view, query("01 01"), 0x402303, False) == 0x402301


def sparse_view():
    """Two small segments 2**40 bytes apart, with an MZ only in the low one."""
    bv = binaryninja.BinaryView(b"\x00" * 0x1000, start=0x400000)
    bv.add_segment(0x400000, 0x1000, RO)
    bv.add_segment(0x400000 + 2**40, 0x1000, RO)  # nothing backs it: reads return no bytes
    bv.write(0x400100, b"MZ")
    return bv


def counting_scan(monkeypatch):
    calls = []
    real = bn_adapter.scan

    def scan(*args, **kwargs):
        calls.append(1)
        assert len(calls) < 50, "the gap between the segments was walked through"
        return real(*args, **kwargs)

    monkeypatch.setattr(bn_adapter, "scan", scan)
    return calls


def test_find_previous_skips_the_gaps_between_ranges(monkeypatch):
    # the window walked down 1 MiB per scan: about 2**20 scans for this gap, and a cancel was not polled there
    bv = sparse_view()
    calls = counting_scan(monkeypatch)
    high = 0x400000 + 2**40 + 0x800
    assert bn_adapter.find_adjacent(bv, query("4D 5A"), high, False) == 0x400100
    assert len(calls) < 50
    assert bn_adapter.find_wrapping(bv, query("4D 5A"), 0x400000, False) == (0x400100, True)  # restart at the end
    assert bn_adapter.find_adjacent(bv, query("4D 5A", scope="view"), high, False) == 0x400100
    calls.clear()
    assert bn_adapter.find_adjacent(bv, query("4D 5A"), high, False, cancelled=lambda: True) is None
    assert len(calls) <= 1


def test_find_previous_sees_the_lookahead_past_the_cursor(sample_view):
    sample_view.write(0x400080, b"A")
    sample_view.write(0x400100, b"A")  # both are followed by at least eight zero bytes
    ahead = query(r"A(?=\x00{8})", "regex")
    assert bn_adapter.find_adjacent(sample_view, ahead, 0x400102, False) == 0x400100  # was 0x400080
    bv = binaryninja.BinaryView(b"\x00" * 0x1000, start=0x400000)
    bv.add_segment(0x400000, 0x1000, RO)
    bv.write(0x400100, b"A\x00B")
    not_ahead = query(r"A(?!\x00B)", "regex")
    assert bn_adapter.find_adjacent(bv, not_ahead, 0x400101, False) is None  # was a false match at 0x400100
    bv.write(0x400080, b"A")
    assert bn_adapter.find_adjacent(bv, not_ahead, 0x400101, False) == 0x400080


def test_find_with_lookbehind_and_anchors(sample_view):
    behind = query("(?<=H)ello", "regex")
    assert bn_adapter.find_adjacent(sample_view, behind, 0x401010, True) == 0x401011
    assert bn_adapter.find_adjacent(sample_view, behind, 0x401020, False) == 0x401011
    selection = query("^Hel", "regex", scope="selection", selection=(0x401010, 0x401020))
    assert bn_adapter.find_adjacent(sample_view, selection, 0x401000, True) == 0x401010
    assert bn_adapter.find_adjacent(sample_view, selection, 0x401010, True) is None  # only the range start counts
    assert bn_adapter.find_adjacent(sample_view, selection, 0x401015, False) == 0x401010


def test_find_is_cancellable_and_refuses_raw_searches(sample_view):
    assert bn_adapter.find_adjacent(sample_view, query("4D 5A"), 0x400000, True, cancelled=lambda: True) is None
    with pytest.raises(ParseError):
        bn_adapter.find_adjacent(sample_view, query("4D", scope="raw"), 0, True)


def test_navigate(sample_view, monkeypatch):
    assert bn_adapter.navigate(sample_view, 0x401100)
    assert sample_view.offset == 0x401100 and binaryninja.MAIN_THREAD_CALLS
    monkeypatch.delattr(binaryninja, "execute_on_main_thread")
    sample_view.navigate = lambda view, offset: False
    bn_adapter.navigate(sample_view, 0x400010)
    assert sample_view.offset == 0x400010

    def refuse(view, offset):
        raise RuntimeError("no UI")

    sample_view.navigate = refuse
    bn_adapter.navigate(sample_view, 0x400020)
    assert sample_view.offset == 0x400020

    class Stuck:
        view = "x"

        def navigate(self, view, offset):
            raise RuntimeError("closed")

        @property
        def offset(self):
            return 0

        @offset.setter
        def offset(self, value):
            raise RuntimeError("closed")

    assert bn_adapter.navigate(Stuck(), 5)  # failures are swallowed


def test_navigate_survives_a_failing_main_thread_runner(sample_view, monkeypatch):
    def broken(func):
        raise RuntimeError("no main thread")

    monkeypatch.setattr(binaryninja, "execute_on_main_thread", broken)
    bn_adapter.navigate(sample_view, 0x400030)
    assert sample_view.offset == 0x400030


def test_current_address(sample_view):
    sample_view.offset = 0x400012
    assert bn_adapter.current_address(sample_view) == 0x400012
    assert bn_adapter.current_address(SimpleNamespace()) is None
    assert bn_adapter.current_address(SimpleNamespace(offset=-1)) is None


# --------------------------------------------------------------------------
# patterns from the selection
# --------------------------------------------------------------------------
def test_selection_pattern(sample_view):
    text, notes = bn_adapter.selection_pattern(sample_view, 0x400043, 5)
    assert text == "68 10 10 40 00" and notes == []
    sample_view.add_relocation(0x400044, 0x400048)
    text, notes = bn_adapter.selection_pattern(sample_view, 0x400043, 6)
    assert text == "68 ?? ?? ?? ?? E8" and notes == ["4 relocated byte(s) were turned into ?? wildcards."]
    assert bn_adapter.selection_pattern(sample_view, 0x400043, 6, wildcard_relocations=False)[0] == "68 10 10 40 00 E8"
    text, notes = bn_adapter.selection_pattern(sample_view, 0x401010, 100, limit=5)
    assert text == "48 65 6C 6C 6F" and "first 5 of the 100" in notes[0]
    text, notes = bn_adapter.selection_pattern(sample_view, 0x4027FE, 4)
    assert text == "00 00" and "Only 2 of the selected bytes" in notes[0]
    with pytest.raises(ParseError):
        bn_adapter.selection_pattern(sample_view, 0x402800, 4)
    broken = SimpleNamespace(read=lambda a, n: b"\x01", relocation_ranges_in_range=lambda a, n: [("x", None)])
    assert bn_adapter.selection_pattern(broken, 0, 1)[0] == "01"
    with pytest.raises(ParseError):
        bn_adapter.selection_pattern(SimpleNamespace(read=lambda a, n: 1 / 0), 0, 1)


# --------------------------------------------------------------------------
# listings
# --------------------------------------------------------------------------
def test_pseudo_c_and_ssa_listings(sample_view):
    check_mz, helper = sample_view.functions
    check_mz.il["pseudo_c"] = binaryninja.FakeLanguageRepresentation(
        [(0x400010, "if (*(uint16_t*)arg1 == 0x5a4d)"), (None, "{"), (0x400017, "return 1;")])
    assert bn_adapter.function_lines(check_mz, "pseudo_c") == [(0x400010, "if (*(uint16_t*)arg1 == 0x5a4d)"),
                                                              (0x400017, "return 1;")]
    assert bn_adapter.function_lines(helper, "pseudo_c") is None  # no Pseudo C
    helper.il["pseudo_c"] = binaryninja.FakeLanguageRepresentation([(0x400040, "x")])
    assert bn_adapter.function_lines(helper, "pseudo_c") is None  # no HLIL to render it from
    check_mz.il["llil"].ssa_form = binaryninja.FakeILFunction([(0x400017, "eax#1 = 1")])
    assert bn_adapter.function_lines(check_mz, "llil_ssa") == [(0x400017, "eax#1 = 1")]
    check_mz.il["hlil"].ssa_form = binaryninja.FakeILFunction([], lines=[(0x400017, "return 1#0")])
    assert bn_adapter.function_lines(check_mz, "hlil_ssa") == [(0x400017, "return 1#0")]
    assert bn_adapter.function_lines(check_mz, "mlil_ssa") is None  # no SSA form
    assert bn_adapter.function_lines(check_mz, "bogus") is None


def test_il_search_of_pseudo_c(sample_view):
    sample_view.functions[0].il["pseudo_c"] = binaryninja.FakeLanguageRepresentation([(0x400017, "return 1;")])
    outcome = bn_adapter.run_il_search(sample_view, query("return 1;", "il", il_level="pseudo_c"))
    assert [hit.address for hit in outcome.hits] == [0x400017] and outcome.failed == 1


# --------------------------------------------------------------------------
# IL scopes, analysis state, skipped functions
# --------------------------------------------------------------------------
def test_il_scope_of_the_current_function(sample_view):
    q = query("push", "il", il_level="disassembly", il_scope="function", il_range=(0x400045, 0x400046))
    outcome = bn_adapter.run_il_search(sample_view, q)
    assert [hit.function for hit in outcome.hits] == ["helper", "helper"] and outcome.functions == 1
    assert outcome.scope == "The function at 0x400045 (helper)"
    nowhere = bn_adapter.run_il_search(sample_view, query("push", "il", il_scope="function", il_range=(0x900000, 0x900001)))
    assert nowhere.hits == [] and "No function matched the search scope." in nowhere.notes
    assert nowhere.scope == "The function at 0x900000"


def test_il_scope_of_a_selection_and_name_filter(sample_view):
    q = query("e", "il", il_level="disassembly", il_scope="selection", il_range=(0x400000, 0x400020))
    outcome = bn_adapter.run_il_search(sample_view, q)
    assert {hit.function for hit in outcome.hits} == {"check_mz"}
    assert outcome.scope == "Functions overlapping 0x400000-0x400020"
    named = bn_adapter.run_il_search(sample_view, query("e", "il", il_level="disassembly", function_filter="HELP"))
    assert {hit.function for hit in named.hits} == {"helper"} and named.scope == "All functions named *HELP*"
    ranged = SimpleNamespace(start=0x10, address_ranges=[SimpleNamespace(start=0x10, end=0x20)])
    assert bn_adapter._overlaps(ranged, 0x1F, 0x30) and not bn_adapter._overlaps(ranged, 0x20, 0x30)
    plain = SimpleNamespace(start=0x10)
    assert bn_adapter._overlaps(plain, 0x10, 0x11) and not bn_adapter._overlaps(plain, 0x11, 0x12)


def test_il_search_word_and_regex_modes(sample_view):
    word = bn_adapter.run_il_search(sample_view, query("ebp", "il", il_level="disassembly", match_mode="word"))
    assert [hit.address for hit in word.hits] == [0x400040, 0x400041, 0x40004D]
    regex = bn_adapter.run_il_search(sample_view, query(r"^(push|pop)\s+ebp", "il", il_level="disassembly",
                                                        match_mode="regex"))
    assert [hit.address for hit in regex.hits] == [0x400040, 0x40004D]
    with pytest.raises(ParseError):
        bn_adapter.run_il_search(sample_view, query("(", "il", match_mode="regex"))


def test_analysis_state_and_skipped_functions(sample_view):
    sample_view.analysis_progress = binaryninja.AnalysisProgress(binaryninja.AnalysisState.AnalyzeState, 3, 10)
    sample_view.functions[1].analysis_skipped = True
    outcome = bn_adapter.run_il_search(sample_view, query("e", "il", il_level="disassembly"))
    assert outcome.skipped == 1
    assert outcome.notes[0].startswith("Analysis was still running (Analyzing (3/10))")
    assert "1 function(s) were skipped by analysis" in outcome.notes[-1]
    assert outcome.counts() == {"functions": 2, "without_text": 0, "analysis_skipped": 1, "lines": 10,
                                "truncated": False, "cancelled": False, "lines_cut": 0}
    assert bn_adapter.analysis_note(SimpleNamespace()) is None


def test_il_search_with_explicit_functions_and_limits(sample_view):
    outcome = bn_adapter.run_il_search(sample_view, query("e", "il", il_level="disassembly"),
                                       functions=[sample_view.functions[0]], max_results=1)
    assert outcome.scope == "Selected functions" and outcome.truncated and len(outcome.hits) == 1


# --------------------------------------------------------------------------
# tags of one search, removal, history
# --------------------------------------------------------------------------
def test_tag_search_labels_and_groups(sample_view):
    assert bn_adapter.tag_search_label("hex 4D 5A (2 bytes)") == "hex 4D 5A"
    assert bn_adapter.tag_search_label("hex 4D (1 byte)") == "hex 4D"
    assert bn_adapter.tag_search_label("hlil text 'x'") == "hlil text 'x'"
    bn_adapter.apply_tags(sample_view, [(0x400013, "hex 4D 5A (2 bytes)"), (0x401100, "hex 4D 5A (2 bytes)"),
                                        (0x401010, "string \"Hello\" (ascii) (5 bytes)")], 10)
    tags = bn_adapter.plugin_tags(sample_view)
    assert sorted(address for address, _tag in tags) == [0x400013, 0x401010, 0x401100]
    assert bn_adapter.tag_groups(tags) == [("hex 4D 5A", 2), ('string "Hello" (ascii)', 1)]


def test_plugin_tags_without_a_listing_api():
    class NoListing:
        def get_tag_type(self, name):
            return object()

        @property
        def tags_all_scopes(self):
            raise RuntimeError("old API")

        def tags_by_type(self, tag_type):
            raise RuntimeError("old API")

    assert bn_adapter.plugin_tags(NoListing()) is None
    listing = SimpleNamespace(get_tag_type=lambda name: 1, tags_by_type=lambda t: [(1,), ("x", 2)])
    assert bn_adapter.plugin_tags(listing) == []


def test_clear_only_the_tags_of_one_search(sample_view):
    bn_adapter.apply_tags(sample_view, [(0x400013, "hex 4D 5A (2 bytes)"), (0x401100, "hex 4D 5A (2 bytes)"),
                                        (0x401010, "other (5 bytes)")], 10)
    records = bn_adapter.apply_highlights(sample_view, [0x400013])
    bn_adapter.remember_highlights(sample_view, records)
    assert bn_adapter.clear_annotations(sample_view, "hex 4D 5A") == (2, 0)
    assert sample_view.all_tags() == [(0x401010, "Deep Search", "other (5 bytes)")]
    assert bn_adapter.load_highlight_records(sample_view) == records  # highlights stay
    assert sample_view.undo_log[-2:] == ["begin", "commit"]


def test_clear_falls_back_to_removing_the_tag_type(sample_view, monkeypatch):
    bn_adapter.apply_tags(sample_view, [(0x401100, "x (2 bytes)")], 10)
    monkeypatch.setattr(bn_adapter, "plugin_tags", lambda bv: None)
    assert bn_adapter.clear_annotations(sample_view) == (-1, 0)
    assert sample_view.get_tag_type(bn_adapter.TAG_TYPE_NAME) is None
    assert bn_adapter.clear_annotations(sample_view, "x") == (0, 0)


def test_remove_tags_tolerates_failures(sample_view):
    bn_adapter.apply_tags(sample_view, [(0x400013, "a"), (0x401100, "b")], 10)
    tags = bn_adapter.plugin_tags(sample_view)

    def refuse(*args):
        raise RuntimeError("read-only database")

    sample_view.functions[0].remove_user_address_tag = refuse
    sample_view.remove_user_data_tag = refuse
    assert bn_adapter.remove_tags(sample_view, tags) == 0


def test_function_tags_are_removed_and_tags_that_stay_are_not_counted(sample_view, monkeypatch):
    bn_adapter.ensure_tag_type(sample_view)
    check_mz = sample_view.functions[0]
    check_mz.add_tag(bn_adapter.TAG_TYPE_NAME, "added by hand")  # a function tag, listed at the function start
    bn_adapter.apply_tags(sample_view, [(0x400013, "hex 4D 5A (2 bytes)"), (0x401100, "hex 4D 5A (2 bytes)")], 10)
    tags = bn_adapter.plugin_tags(sample_view)
    assert sorted(address for address, _tag in tags) == [0x400010, 0x400013, 0x401100]
    assert check_mz.get_tags_at(0x400010) == []  # like the real API: address tags only
    # a listed tag that is no longer an address, function or data tag anywhere cannot be removed: it is not
    # counted (the data-tag fallback used to count it although nothing was removed)
    ghost = (0x401200, binaryninja.Tag(sample_view.get_tag_type(bn_adapter.TAG_TYPE_NAME), "gone"))
    assert bn_adapter.remove_tags(sample_view, tags + [ghost]) == 3
    assert sample_view.all_tags() == [] and check_mz.get_function_tags() == []
    check_mz.add_tag(bn_adapter.TAG_TYPE_NAME, "again")
    listed = bn_adapter.plugin_tags(sample_view)
    monkeypatch.setattr(bn_adapter, "plugin_tags", lambda bv: listed + [ghost])
    outcome = bn_adapter.clear_plugin_annotations(sample_view)
    assert (outcome.removed, outcome.failed, outcome.cancelled) == (1, 1, False)
    assert sample_view.all_tags() == []


def test_tagging_and_highlighting_stop_when_cancelled(sample_view, monkeypatch):
    monkeypatch.setattr(bn_adapter, "CANCEL_CHECK_INTERVAL", 4)
    addresses = list(range(0x400010, 0x40001D))
    polls = []

    def after(count):
        polls.clear()

        def cancelled():
            polls.append(1)
            return len(polls) > count

        return cancelled

    added, present = bn_adapter.apply_tags(sample_view, [(a, "t") for a in addresses], 100, cancelled=after(2))
    assert (added, present) == (8, 0) and len(sample_view.all_tags()) == 8  # polled at items 0, 4 and 8
    records = bn_adapter.apply_highlights(sample_view, addresses, cancelled=after(2))
    # items 0-7 cover the instructions at 0x400010, 0x400015 and 0x400017; 0x40001C was not reached
    assert records == [(0x400010, 0x400010), (0x400010, 0x400015), (0x400010, 0x400017)]
    assert sorted(sample_view.functions[0].highlights) == [start for _function, start in records]
    assert bn_adapter.apply_tags(sample_view, [(0x401000, "u")], 10, cancelled=lambda: True) == (0, 0)


def test_clearing_stops_when_cancelled_and_keeps_what_is_left(sample_view, monkeypatch):
    monkeypatch.setattr(bn_adapter, "CANCEL_CHECK_INTERVAL", 1)
    records = bn_adapter.apply_highlights(sample_view, [0x400010, 0x400015, 0x400017])
    bn_adapter.remember_highlights(sample_view, records)
    polls = []

    def cancelled():
        polls.append(1)
        return len(polls) > 1  # after the first highlight

    outcome = bn_adapter.clear_plugin_annotations(sample_view, cancelled=cancelled)
    assert (outcome.removed, outcome.cleared, outcome.cancelled) == (0, 1, True)
    assert bn_adapter.load_highlight_records(sample_view) == records[1:]
    assert sorted(sample_view.functions[0].highlights) == [0x400015, 0x400017]
    assert sample_view.undo_log[-2:] == ["begin", "commit"]
    # cancelled before anything was done: the records stay as they were
    bn_adapter.apply_tags(sample_view, [(0x401100, "x (2 bytes)")], 10)
    outcome = bn_adapter.clear_plugin_annotations(sample_view, cancelled=lambda: True)
    assert (outcome.removed, outcome.cleared, outcome.cancelled) == (0, 0, True)
    assert bn_adapter.load_highlight_records(sample_view) == records[1:] and len(sample_view.all_tags()) == 1
    assert bn_adapter.clear_annotations(sample_view) == (1, 2)
    assert bn_adapter.load_highlight_records(sample_view) == []


def test_history_helpers(sample_view):
    a, b = query("01"), query("02")
    assert bn_adapter.add_to_history(sample_view, a, 5) and bn_adapter.add_to_history(sample_view, b, 5)
    assert bn_adapter.load_history(sample_view) == [b, a]
    assert bn_adapter.add_to_history(sample_view, a, 1)
    assert bn_adapter.load_history(sample_view) == [a]
    assert bn_adapter.add_to_history(sample_view, b, 5) and bn_adapter.remove_from_history(sample_view, a)
    assert bn_adapter.load_history(sample_view) == [b]
    assert bn_adapter.remove_from_history(sample_view)
    assert bn_adapter.load_history(sample_view) == []


def test_status_messages_while_annotating(sample_view, monkeypatch):
    monkeypatch.setattr(bn_adapter, "STATUS_INTERVAL", 1)
    messages = []
    bn_adapter.apply_tags(sample_view, [(0x401000 + i, "t") for i in range(3)], 10, messages.append)
    bn_adapter.apply_highlights(sample_view, [0x400010, 0x400013], status=messages.append)
    assert "tagging 2 of 3..." in messages and "highlighting match 1..." in messages


def test_il_lines_longer_than_the_limit_are_noted_and_logged():
    from deep_search.core.text_search import MAX_LINE_CHARS, cut_lines_note

    def token(text):
        return SimpleNamespace(text=text)

    long_text = "x" * MAX_LINE_CHARS + " needle"
    function = SimpleNamespace(start=0x1000, name="big", instructions=[([token(long_text)], 0x1000),
                                                                       ([token("needle")], 0x1004)])
    del binaryninja.LOG[:]
    outcome = bn_adapter.run_il_search(SimpleNamespace(), query("needle", "il", il_level="disassembly"),
                                       functions=[function])
    assert [hit.address for hit in outcome.hits] == [0x1004]  # the match past the limit is not found ...
    assert outcome.cut_lines == 1 and outcome.counts()["lines_cut"] == 1  # ... but it is counted
    assert cut_lines_note(1) in outcome.notes
    assert ("warn", "Deep Search: " + cut_lines_note(1)) in binaryninja.LOG
