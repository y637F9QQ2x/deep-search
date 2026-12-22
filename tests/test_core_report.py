from __future__ import annotations

import csv
import io
import json

import pytest

from deep_search.core.matcher import Match
from deep_search.core.models import NOWHERE, ByteHit, IlHit, Location, SearchSummary
from deep_search.core.report import (
    BYTE_CSV_COLUMNS,
    IL_CSV_COLUMNS,
    ascii_preview,
    byte_hits_csv,
    byte_hits_json,
    byte_summary,
    csv_safe,
    export_format,
    format_address,
    hex_preview,
    il_hits_csv,
    il_hits_json,
    il_summary,
    md_escape,
    render_byte_markdown,
    render_byte_text,
    render_export,
    render_il_markdown,
    render_il_text,
)
from deep_search.core.scanner import ScanResult
from deep_search.core.textutil import printable, truncate

HITS = [
    ByteHit(Match(0x401013, 2, b"MZ"), Location((".text",), "check_mz", 0x401010)),
    ByteHit(Match(0x402000, 4, b"\x00|*<"), Location((".data", ".tls"))),
    ByteHit(Match(0x403000, 20, bytes(range(20)))),
]
IL_HITS = [
    IlHit(0x401010, "  if (*arg1 == 0x5a4d)", "check_mz", 0x401010),
    IlHit(0x401020, "call(=cmd|' /C calc'!A0)", "=evil", None),
    IlHit(0x401030, "x = y"),
]
SUMMARY = SearchSummary("Deep Search: a.exe", (("Query", "hex 4D 5A"), ("Matches", "3 matches")), ("note one",))


def test_printable_and_truncate():
    assert printable("a\tb\nc\x00\u200b\xe9") == "a\\tb\\nc\\x00\\u200b\xe9"
    assert truncate("abcdef", 10) == "abcdef"
    assert truncate("abcdefghijk", 8) == "abcde..."
    assert truncate("abcdef", 3) == "abc"
    assert truncate("abcdef", 0) == "" and truncate("abcdef", -1) == ""


def test_md_escape_neutralizes_markup():
    hostile = "<img src=http://x/a.png>|`code`|**b**|[l](http://x)|# h|&amp;|~~s~~|_i_"
    escaped = md_escape(hostile, 500)
    for char in "<>|`*[]()#&~_":
        assert char not in escaped.replace("\\" + char, "")
    assert md_escape("a\nb\rc") == "a\\\\nb\\\\rc"
    assert len(md_escape("x" * 1000)) == 160


def test_previews():
    assert hex_preview(b"MZ\x90\x00") == "4D 5A 90 00"
    assert hex_preview(bytes(20)) == " ".join(["00"] * 16) + " ..."
    assert hex_preview(b"") == ""
    assert ascii_preview(b"MZ\x90\x00 ~\x7f") == "MZ.. ~."
    assert ascii_preview(b"A" * 20) == "A" * 16 + "..."
    assert format_address(0x401000) == "0x401000"


@pytest.mark.parametrize("cell, safe", [("=1+1", "'=1+1"), ("+x", "'+x"), ("-x", "'-x"), ("@x", "'@x"),
                                        ("\tx", "\\tx"), ("ok", "ok"), ("0x10", "0x10"), ("a=b", "a=b")])
def test_csv_safe(cell, safe):
    assert csv_safe(cell) == safe


def test_location_describe():
    assert Location((".text",), "main", 0x1000).describe(0x1010) == "main+0x10 [.text]"
    assert Location((), "main", 0x1000).describe(0x1000) == "main"
    assert Location((), "main", 0x1000).describe(0xFF0) == "main-0x10"
    assert Location((".a", ".b")).describe(5) == "[.a, .b]"
    assert Location((), "f").describe(5) == "f"
    assert NOWHERE.describe(5) == ""
    assert HITS[0].address == 0x401013


def test_byte_summary():
    result = ScanResult(matches=[h.match for h in HITS], ranges=[(0, 10), (20, 30)], bytes_total=20,
                        bytes_scanned=15, truncated=True, cancelled=True, notes=["scan note"])
    summary = byte_summary("T", "hex 4D", "All segments", result, 3)
    assert summary.title == "T" and summary.notes == ("scan note",)
    details = dict(summary.details)
    assert details["Query"] == "hex 4D"
    assert details["Scope"] == "All segments: 2 ranges, 20 bytes"
    assert details["Scanned"] == "15 bytes"
    assert details["Matches"] == "at least 3 matches (stopped at the limit of 3) (cancelled)"
    one = byte_summary("T", "q", "Selection", ScanResult(matches=[HITS[0].match], ranges=[(0, 1)], bytes_total=1), 10)
    assert dict(one.details)["Matches"] == "1 match" and dict(one.details)["Scope"] == "Selection: 1 range, 1 byte"
    # large sizes are shown in binary units with the exact count
    big = byte_summary("T", "q", "All segments", ScanResult(ranges=[(0, 48234496)], bytes_total=48234496,
                                                            bytes_scanned=1536), 10)
    assert dict(big.details)["Scope"] == "All segments: 1 range, 46.0 MiB (48234496 bytes)"
    assert dict(big.details)["Scanned"] == "1.5 KiB (1536 bytes)"


def test_il_summary():
    summary = il_summary("T", "q", 10, 200, 2, failed=3, truncated=True, cancelled=True, limit=2, notes=["n"])
    details = dict(summary.details)
    assert details["Searched"] == "10 functions, 200 lines (3 without text at this level)"
    assert details["Matches"] == "at least 2 matches (stopped at the limit of 2) (cancelled)"
    assert summary.notes == ("n",)
    plain = dict(il_summary("T", "q", 1, 1, 1).details)
    assert plain["Searched"] == "1 function, 1 line" and plain["Matches"] == "1 match"


def test_byte_markdown_report():
    text = render_byte_markdown(SUMMARY, HITS)
    lines = text.splitlines()
    assert lines[0] == "# Deep Search: a.exe"
    assert "* **Query:** hex 4D 5A" in lines
    assert "> note one" in lines
    assert "| # | Address | Length | Location | Bytes | ASCII |" in lines
    assert ("| 1 | [0x401013](binaryninja://?expr=0x401013) | 2 | check\\_mz\\+0x3 \\[.text\\] | 4D 5A | MZ |"
            in lines)
    assert ("| 2 | [0x402000](binaryninja://?expr=0x402000) | 4 | \\[.data, .tls\\] | 00 7C 2A 3C | .\\|\\*\\< |"
            in lines)
    row = [line for line in lines if line.startswith("| 3 |")][0]
    assert row.count(" | ") == 5 and "..." in row and "|---:|---|---:|---|---|---|" in lines
    assert render_byte_markdown(SUMMARY, HITS) == text  # deterministic


def test_reports_without_hits_and_with_row_limit():
    assert "No matches." in render_byte_markdown(SUMMARY, [])
    assert "No matches." in render_byte_text(SUMMARY, [])
    assert "No matches." in render_il_markdown(SUMMARY, [])
    assert "No matches." in render_il_text(SUMMARY, [])
    limited = render_byte_markdown(SUMMARY, HITS, max_rows=2)
    assert "| 2 |" in limited and "| 3 |" not in limited
    assert "Showing the first 2 of 3 results" in limited
    assert "Showing the first 1 of 3 results" in render_il_text(SUMMARY, IL_HITS, max_rows=1)
    assert "Showing" not in render_byte_text(SUMMARY, HITS)


def test_plain_text_reports():
    text = render_byte_text(SUMMARY, HITS)
    assert text.startswith("Deep Search: a.exe\n\nQuery: hex 4D 5A\nMatches: 3 matches\nNote: note one\n")
    assert "0x401013  len 2      check_mz+0x3 [.text]  4D 5A  MZ" in text
    assert "0x403000  len 20     -  " in text
    il = render_il_text(SUMMARY, IL_HITS)
    assert "0x401010  check_mz (0x401010)    if (*arg1 == 0x5a4d)" in il
    assert "0x401030  -  x = y" in il


def test_il_markdown_report():
    text = render_il_markdown(SUMMARY, IL_HITS)
    assert "| # | Address | Function | Text |" in text
    assert ("| 1 | [0x401010](binaryninja://?expr=0x401010) | [check\\_mz](binaryninja://?expr=0x401010) | "
            "if \\(\\*arg1 == 0x5a4d\\) |") in text
    # a function without a known start is plain (escaped) text
    assert "| 2 | [0x401020](binaryninja://?expr=0x401020) | =evil | call\\(=cmd" in text
    assert "| 3 | [0x401030](binaryninja://?expr=0x401030) |  | x = y |" in text


def test_byte_csv():
    text = byte_hits_csv(HITS)
    rows = list(csv.reader(io.StringIO(text)))
    assert tuple(rows[0]) == BYTE_CSV_COLUMNS
    assert rows[1] == ["0x401013", "2", "check_mz", "0x401010", ".text", "4d5a", "yes", "", "", "", "", ""]
    assert rows[2] == ["0x402000", "4", "", "", ".data;.tls", "007c2a3c", "yes", "", "", "", "", ""]
    assert rows[3][5] == bytes(range(20)).hex()
    assert "\r" not in text and text.endswith("\n")
    partial = byte_hits_csv([ByteHit(Match(0, 5000, b"A" * 4096))])
    assert list(csv.reader(io.StringIO(partial)))[1][6] == "no"


def test_il_csv_neutralizes_formulas():
    rows = list(csv.reader(io.StringIO(il_hits_csv(IL_HITS))))
    assert tuple(rows[0]) == IL_CSV_COLUMNS
    assert rows[1] == ["0x401010", "check_mz", "0x401010", "  if (*arg1 == 0x5a4d)"]
    assert rows[2] == ["0x401020", "'=evil", "", "call(=cmd|' /C calc'!A0)"]
    assert rows[3] == ["0x401030", "", "", "x = y"]


def test_json_exports():
    payload = json.loads(byte_hits_json(SUMMARY, HITS))
    assert payload["summary"] == {"title": "Deep Search: a.exe", "details": {"Query": "hex 4D 5A", "Matches": "3 matches"},
                                  "notes": ["note one"]}
    assert payload["matches"][0] == {"address": 0x401013, "length": 2, "bytes_hex": "4d5a", "complete": True,
                                     "function": "check_mz", "function_start": 0x401010, "sections": [".text"],
                                     "file_offset": None, "symbol": None, "symbol_start": None, "variant": None,
                                     "groups": [], "referenced_by": [], "more_references": False}
    assert "query" not in payload and "scan" not in payload
    assert payload["matches"][2]["function"] is None and payload["matches"][2]["sections"] == []
    il = json.loads(il_hits_json(SUMMARY, IL_HITS))
    assert il["matches"][1] == {"address": 0x401020, "function": "=evil", "function_start": None,
                                "text": "call(=cmd|' /C calc'!A0)"}
    assert il["matches"][2]["function"] is None
    assert byte_hits_json(SUMMARY, HITS) == byte_hits_json(SUMMARY, HITS)
    assert byte_hits_json(SUMMARY, HITS).isascii()


def test_export_dispatch():
    assert export_format("out.JSON") == "json" and export_format("out.csv") == "csv" and export_format("out") == "csv"
    kind, text = render_export("r.json", SUMMARY, byte_hits=HITS)
    assert kind == "json" and json.loads(text)["matches"]
    kind, text = render_export("r.csv", SUMMARY, byte_hits=HITS)
    assert kind == "csv" and text.startswith("address,length")
    kind, text = render_export("r.csv", SUMMARY, il_hits=IL_HITS)
    assert kind == "csv" and text.startswith("address,function")
    kind, text = render_export("r.json", SUMMARY)
    assert kind == "json" and json.loads(text)["matches"] == []
