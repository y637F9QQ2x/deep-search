"""Report links and optional columns, CSV/JSON additions, and the text helpers."""

from __future__ import annotations

import csv
import io
import json

from deep_search.core.matcher import Match
from deep_search.core.models import ByteHit, IlHit, Location, SearchSummary
from deep_search.core.report import (
    address_link,
    byte_hits_csv,
    byte_hits_json,
    groups_text,
    il_hits_json,
    il_summary,
    render_byte_markdown,
    render_byte_text,
    render_export,
    render_il_markdown,
    scan_json,
)
from deep_search.core.scanner import ScanResult
from deep_search.core.textutil import format_size, mark_position, short_size

SUMMARY = SearchSummary("Deep Search: q - a.exe", (("Query", "q"),))
RAW_HITS = [
    ByteHit(Match(0x200, 2, b"MZ"), Location((".text",), "start", 0x401000), True, 0x401000, "", (0x402000,)),
    ByteHit(Match(0x9000, 2, b"MZ"), in_raw_file=True),
]


def test_address_links():
    assert address_link(0x401000) == "[0x401000](binaryninja://?expr=0x401000)"
    assert address_link(0x10, "a_[b]") == "[a\\_\\[b\\]](binaryninja://?expr=0x10)"


def test_raw_file_hits_show_file_offsets_and_mapped_addresses():
    markdown = render_byte_markdown(SUMMARY, RAW_HITS)
    lines = markdown.splitlines()
    assert "| # | File offset | Address | Length | Location | Bytes | ASCII | Referenced by |" in lines
    assert ("| 1 | 0x200 | [0x401000](binaryninja://?expr=0x401000) | 2 | start \\[.text\\] | 4D 5A | MZ | "
            "[0x402000](binaryninja://?expr=0x402000) |") in lines
    assert "| 2 | 0x9000 | not mapped | 2 |  | 4D 5A | MZ |  |" in lines
    text = render_byte_text(SUMMARY, RAW_HITS)
    assert "file 0x200  0x401000  len 2      start [.text]  4D 5A  MZ  refs: 0x402000" in text
    assert "file 0x9000  not mapped  len 2      -  4D 5A  MZ" in text
    rows = list(csv.reader(io.StringIO(byte_hits_csv(RAW_HITS))))
    assert rows[1][0] == "0x401000" and rows[1][7] == "0x200" and rows[1][11] == "0x402000"
    assert rows[2][0] == "" and rows[2][7] == "0x9000"
    payload = json.loads(byte_hits_json(SUMMARY, RAW_HITS))
    assert payload["matches"][1]["address"] is None and payload["matches"][1]["file_offset"] == 0x9000


def test_variant_group_and_symbol_columns():
    hits = [
        ByteHit(Match(0x10, 6, b"v1.2;x", ((1, 4), None)), Location((".rdata",), symbol="banner", symbol_start=0x8),
                variant="xor 0x5a"),
        ByteHit(Match(0x20, 6000, b"A" * 4096, ((0, 4095), (5000, 5001)))),
    ]
    names = ("ver", None)
    markdown = render_byte_markdown(SUMMARY, hits, group_names=names)
    assert "| # | Address | Length | Location | Variant | Groups | Bytes | ASCII |" in markdown
    assert ("| 1 | [0x10](binaryninja://?expr=0x10) | 6 | banner\\+0x8 \\[.rdata\\] | xor 0x5a | "
            'ver="1.2"; 2=- | 76 31 2E 32 3B 78 | v1.2;x |') in markdown
    assert "2=\\(beyond the kept bytes\\)" in markdown
    text = render_byte_text(SUMMARY, hits, group_names=names)
    assert '[xor 0x5a]  {ver="1.2"; 2=-}' in text
    rows = list(csv.reader(io.StringIO(byte_hits_csv(hits, names))))
    assert rows[1][8:11] == ["banner", "xor 0x5a", "ver=312e32;2="]
    payload = json.loads(byte_hits_json(SUMMARY, hits, group_names=names))
    first = payload["matches"][0]
    assert first["symbol"] == "banner" and first["symbol_start"] == 0x8 and first["variant"] == "xor 0x5a"
    assert first["groups"] == [{"group": 1, "name": "ver", "offset": 1, "length": 3, "bytes_hex": "312e32"},
                               {"group": 2, "name": None, "offset": None, "length": None, "bytes_hex": None}]


def test_groups_text_previews():
    hit = ByteHit(Match(0, 4, b"\x00\x01ab", ((0, 2), (2, 4))))
    assert groups_text(hit) == '1=00 01; 2="ab"'
    assert groups_text(ByteHit(Match(0, 1, b"a"))) == ""


def test_reference_overflow_is_marked():
    hit = ByteHit(Match(0x10, 1, b"a"), refs=(1, 2, 3), more_refs=True)
    assert render_byte_text(SUMMARY, [hit]).splitlines()[-1].endswith("refs: 0x1, 0x2, 0x3, ...")
    many = ByteHit(Match(0x10, 1, b"a"), refs=(1, 2, 3, 4))
    assert "[0x3](binaryninja://?expr=0x3), ..." in render_byte_markdown(SUMMARY, [many])


def test_row_limit_note_points_at_save_last_results():
    hits = [ByteHit(Match(i, 1, b"a")) for i in range(3)]
    note = render_byte_markdown(SUMMARY, hits, max_rows=2).splitlines()[-1]
    assert note == ("Showing the first 2 of 3 results; use Deep Search > Save Last Results... to save all of them "
                    "as CSV or JSON.")


def test_json_exports_carry_the_query_and_the_scan():
    result = ScanResult(ranges=[(0, 10)], bytes_total=10, bytes_scanned=8, unreadable=[(8, 10)], unreadable_bytes=2,
                        truncated=True, overlap=2)
    scan = scan_json(result)
    assert scan == {"ranges": [[0, 10]], "bytes_total": 10, "bytes_scanned": 8, "unreadable": [[8, 10]],
                    "unreadable_bytes": 2, "unreadable_truncated": False, "unreadable_not_listed": 0, "unmapped": [],
                    "unmapped_bytes": 0, "unmapped_truncated": False, "unmapped_not_listed": 0,
                    "ranges_truncated": False, "readable_truncated": False, "read_errors": 0, "exact": True,
                    "overlap": 2, "truncated": True, "cancelled": False}
    gaps = scan_json(ScanResult(ranges=[(0, 10)], unmapped=[(2, 4)], unmapped_bytes=2))
    assert gaps["unmapped"] == [[2, 4]] and gaps["unmapped_bytes"] == 2 and gaps["unreadable"] == []
    query = {"kind": "hex", "text": "4D"}
    payload = json.loads(byte_hits_json(SUMMARY, [], query=query, scan=scan))
    assert payload["query"] == query and payload["scan"] == scan
    il = json.loads(il_hits_json(SUMMARY, [], query=query, search={"functions": 2}))
    assert il["query"] == query and il["search"] == {"functions": 2}
    kind, text = render_export("x.json", SUMMARY, il_hits=[], query=query, scan={"functions": 1})
    assert kind == "json" and json.loads(text)["search"] == {"functions": 1}
    kind, text = render_export("x.json", SUMMARY, byte_hits=[], query=query, scan=scan)
    assert json.loads(text)["scan"]["truncated"] is True


def test_il_summary_scope_and_skipped_functions():
    summary = il_summary("T", "q", 3, 10, 1, failed=1, skipped=2, scope_label="All functions named *main*")
    details = dict(summary.details)
    assert details["Scope"] == "All functions named *main*"
    assert details["Searched"] == "3 functions, 10 lines (1 without text at this level; 2 not analyzed " \
                                  "(analysis skipped them))"
    assert [label for label, _value in summary.details] == ["Query", "Scope", "Searched", "Matches"]


def test_il_report_links_function_starts():
    hits = [IlHit(0x401004, "x", "main", 0x401000), IlHit(0x10, "y", "", None)]
    markdown = render_il_markdown(SUMMARY, hits)
    assert "| 1 | [0x401004](binaryninja://?expr=0x401004) | [main](binaryninja://?expr=0x401000) | x |" in markdown
    assert "| 2 | [0x10](binaryninja://?expr=0x10) |  | y |" in markdown


def test_size_helpers():
    assert format_size(0) == "0 bytes" and format_size(1) == "1 byte" and format_size(1023) == "1023 bytes"
    assert format_size(1024) == "1.0 KiB (1024 bytes)"
    assert format_size(3 << 30) == "3.0 GiB (3221225472 bytes)"
    assert format_size(5 << 40) == "5.0 TiB (5497558138880 bytes)"
    assert format_size(5 << 50).startswith("5120.0 TiB")
    assert short_size(1 << 16) == "64 KiB" and short_size(1 << 20) == "1 MiB" and short_size(1 << 30) == "1 GiB"
    assert short_size(1000) == "1000 bytes" and short_size(1) == "1 byte" and short_size(1536) == "1536 bytes"


def test_mark_position():
    assert mark_position("4D 5A G0 00", 6) == "4D 5A >>G0 00"
    assert mark_position("abc", 3) == "abc>>"
    assert mark_position("abc", -5) == ">>abc"
    long = "0123456789" * 10
    assert mark_position(long, 50, width=5) == "...56789>>01234..."
    assert mark_position("a\nb", 1) == "a>>\\nb"


def test_json_export_marks_span_lists_and_ranges_that_were_cut():
    result = ScanResult(ranges=[(0, 10)], unreadable=[(1, 2)], unreadable_bytes=5, unreadable_dropped=3,
                        unmapped=[(4, 5)], unmapped_bytes=2, unmapped_dropped=1, ranges_truncated=True)
    scan = scan_json(result)
    assert scan["unreadable_truncated"] is True and scan["unreadable_not_listed"] == 3
    assert scan["unmapped_truncated"] is True and scan["unmapped_not_listed"] == 1
    assert scan["ranges_truncated"] is True and scan["readable_truncated"] is False
