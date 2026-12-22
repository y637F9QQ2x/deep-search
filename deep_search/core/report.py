"""Markdown, plain-text, CSV and JSON renderings of search results.

Names and text that come from the analysed binary (symbols, sections, IL
text) are untrusted: Markdown output escapes every Markdown/HTML special
character and non-printable characters are written as escapes; CSV cells
that a spreadsheet would treat as a formula get a leading apostrophe.
Addresses in Markdown reports are ``binaryninja://?expr=0x...`` links, so a
click navigates the view there.  All output is deterministic for the same
input.
"""

from __future__ import annotations

import csv
import io
import json
from typing import Any, Dict, List, Mapping, Optional, Sequence, Tuple

from .models import ByteHit, IlHit, SearchSummary
from .scanner import ScanResult
from .textutil import format_size, printable, truncate

MAX_PREVIEW_BYTES = 16
MAX_REPORT_ROWS = 2000
MAX_CELL_CHARS = 160
MAX_SHOWN_REFS = 3
LINK_PREFIX = "binaryninja://?expr="
SAVE_COMMAND = "Save Last Results..."

_MD_SPECIAL = frozenset("\\`*_{}[]()#+!|~<>&")
_FORMULA_START = ("=", "+", "-", "@", "\t", "\r")


# --------------------------------------------------------------------------
# cells
# --------------------------------------------------------------------------
def md_escape(text: str, limit: int = MAX_CELL_CHARS) -> str:
    """``text`` made safe for one Markdown line or table cell."""
    shown = truncate(printable(str(text)), limit)
    return "".join("\\" + char if char in _MD_SPECIAL else char for char in shown)


def hex_preview(data: bytes, limit: int = MAX_PREVIEW_BYTES) -> str:
    shown = " ".join("%02X" % value for value in data[:limit])
    return shown + " ..." if len(data) > limit else shown


def ascii_preview(data: bytes, limit: int = MAX_PREVIEW_BYTES) -> str:
    shown = "".join(chr(value) if 0x20 <= value < 0x7F else "." for value in data[:limit])
    return shown + "..." if len(data) > limit else shown


def csv_safe(text: str) -> str:
    """Neutralize a CSV cell that spreadsheet software would evaluate as a formula."""
    text = printable(str(text))
    return "'" + text if text.startswith(_FORMULA_START) else text


def format_address(address: int) -> str:
    return "0x%x" % address


def address_link(address: int, text: Optional[str] = None) -> str:
    """A Markdown link that navigates Binary Ninja to ``address`` (``text`` is escaped)."""
    label = format_address(address) if text is None else md_escape(text)
    return "[%s](%s0x%x)" % (label, LINK_PREFIX, address)


def _group_value(data: bytes) -> str:
    if data and all(0x20 <= value < 0x7F for value in data[:MAX_PREVIEW_BYTES]):
        return '"%s"' % ascii_preview(data)
    return hex_preview(data, 8)


def groups_text(hit: ByteHit, names: Sequence[Optional[str]] = ()) -> str:
    """``1="1.2.3"; host=68 74`` for the capture groups of a regex match (``-`` for a group that did not match)."""
    match = hit.match
    parts = []
    for number, span in enumerate(match.groups, 1):
        name = names[number - 1] if number - 1 < len(names) and names[number - 1] else str(number)
        if span is None:
            parts.append("%s=-" % name)
        elif span[1] > len(match.matched_bytes):
            parts.append("%s=(beyond the kept bytes)" % name)
        else:
            parts.append("%s=%s" % (name, _group_value(match.matched_bytes[span[0] : span[1]])))
    return "; ".join(parts)


def _refs_cell(hit: ByteHit, link: bool) -> str:
    shown = [address_link(ref) if link else format_address(ref) for ref in hit.refs[:MAX_SHOWN_REFS]]
    if hit.more_refs or len(hit.refs) > MAX_SHOWN_REFS:
        shown.append("...")
    return ", ".join(shown)


# --------------------------------------------------------------------------
# summaries
# --------------------------------------------------------------------------
def _count(count: int, word: str, plural: str = "") -> str:
    return "%d %s" % (count, word if count == 1 else (plural or word + "s"))


def byte_summary(title: str, query_label: str, scope_label: str, result: ScanResult, limit: int) -> SearchSummary:
    """Header for a byte search report built from its :class:`ScanResult`."""
    matches = _count(len(result.matches), "match", "matches")
    if result.truncated:  # more matches may follow the last one kept
        matches = "at least %s (stopped at the limit of %d)" % (matches, limit)
    if result.cancelled:
        matches += " (cancelled)"
    details = (
        ("Query", query_label),
        ("Scope", "%s: %s, %s" % (scope_label, _count(len(result.ranges), "range"), format_size(result.bytes_total))),
        ("Scanned", format_size(result.bytes_scanned)),
        ("Matches", matches),
    )
    return SearchSummary(title, details, tuple(result.notes))


def il_summary(
    title: str,
    query_label: str,
    functions: int,
    lines: int,
    hits: int,
    *,
    failed: int = 0,
    skipped: int = 0,
    truncated: bool = False,
    cancelled: bool = False,
    limit: Optional[int] = None,
    notes: Sequence[str] = (),
    scope_label: str = "",
) -> SearchSummary:
    """Header for an IL text search report."""
    searched = "%s, %s" % (_count(functions, "function"), _count(lines, "line"))
    extra = []
    if failed:
        extra.append("%d without text at this level" % failed)
    if skipped:
        extra.append("%d not analyzed (analysis skipped them)" % skipped)
    if extra:
        searched += " (%s)" % "; ".join(extra)
    matches = _count(hits, "match", "matches")
    if truncated and limit is not None:  # more matching lines may follow the last one kept
        matches = "at least %s (stopped at the limit of %d)" % (matches, limit)
    if cancelled:
        matches += " (cancelled)"
    details: Tuple[Tuple[str, str], ...] = (("Query", query_label),)
    if scope_label:
        details += (("Scope", scope_label),)
    details += (("Searched", searched), ("Matches", matches))
    return SearchSummary(title, details, tuple(notes))


# --------------------------------------------------------------------------
# markdown / plain text
# --------------------------------------------------------------------------
def _header_markdown(summary: SearchSummary) -> List[str]:
    lines = ["# " + md_escape(summary.title, 200), ""]
    for label, value in summary.details:
        lines.append("* **%s:** %s" % (md_escape(label, 40), md_escape(value, 400)))
    if summary.notes:
        lines.append("")
        lines.extend("> " + md_escape(note, 400) for note in summary.notes)
    lines.append("")
    return lines


def _header_text(summary: SearchSummary) -> List[str]:
    lines = [printable(summary.title), ""]
    lines.extend("%s: %s" % (printable(label), printable(value)) for label, value in summary.details)
    lines.extend("Note: " + printable(note) for note in summary.notes)
    lines.append("")
    return lines


def _row_limit_note(shown: int, total: int) -> List[str]:
    if total <= shown:
        return []
    return ["", "Showing the first %d of %d results; use Deep Search > %s to save all of them as CSV or JSON."
            % (shown, total, SAVE_COMMAND)]


def _byte_columns(hits: Sequence[ByteHit]) -> Dict[str, bool]:
    return {
        "raw": any(hit.in_raw_file for hit in hits),
        "variant": any(hit.variant for hit in hits),
        "groups": any(hit.match.groups for hit in hits),
        "refs": any(hit.refs for hit in hits),
    }


def _address_cell(hit: ByteHit, link: bool) -> str:
    address = hit.address
    if address is None:
        return "not mapped"
    return address_link(address) if link else format_address(address)


def render_byte_markdown(summary: SearchSummary, hits: Sequence[ByteHit], max_rows: int = MAX_REPORT_ROWS,
                         group_names: Sequence[Optional[str]] = ()) -> str:
    lines = _header_markdown(summary)
    shown = list(hits[: max(0, max_rows)])
    if shown:
        columns = _byte_columns(shown)
        header = ["#"] + (["File offset"] if columns["raw"] else []) + ["Address", "Length", "Location"]
        header += (["Variant"] if columns["variant"] else []) + (["Groups"] if columns["groups"] else [])
        header += ["Bytes", "ASCII"] + (["Referenced by"] if columns["refs"] else [])
        lines.append("| " + " | ".join(header) + " |")
        lines.append("|" + "|".join("---:" if name in ("#", "Length") else "---" for name in header) + "|")
        for number, hit in enumerate(shown, 1):
            match = hit.match
            cells = [str(number)]
            if columns["raw"]:
                cells.append(format_address(match.offset))
            cells += [_address_cell(hit, True), str(match.length)]
            location = hit.location.describe(hit.address) if hit.address is not None else ""
            cells.append(md_escape(location))
            if columns["variant"]:
                cells.append(md_escape(hit.variant))
            if columns["groups"]:
                cells.append(md_escape(groups_text(hit, group_names)))
            cells += [md_escape(hex_preview(match.matched_bytes)), md_escape(ascii_preview(match.matched_bytes))]
            if columns["refs"]:
                cells.append(_refs_cell(hit, True))
            lines.append("| " + " | ".join(cells) + " |")
    else:
        lines.append("No matches.")
    lines.extend(_row_limit_note(len(shown), len(hits)))
    return "\n".join(lines) + "\n"


def render_byte_text(summary: SearchSummary, hits: Sequence[ByteHit], max_rows: int = MAX_REPORT_ROWS,
                     group_names: Sequence[Optional[str]] = ()) -> str:
    lines = _header_text(summary)
    shown = list(hits[: max(0, max_rows)])
    for hit in shown:
        match = hit.match
        prefix = ("file 0x%x  " % match.offset) if hit.in_raw_file else ""
        location = hit.location.describe(hit.address) if hit.address is not None else ""
        line = "%s%s  len %-5d  %s  %s  %s" % (
            prefix,
            _address_cell(hit, False),
            match.length,
            printable(location) or "-",
            hex_preview(match.matched_bytes),
            ascii_preview(match.matched_bytes),
        )
        if hit.variant:
            line += "  [%s]" % printable(hit.variant)
        if match.groups:
            line += "  {%s}" % printable(groups_text(hit, group_names))
        if hit.refs:
            line += "  refs: " + _refs_cell(hit, False)
        lines.append(line)
    if not shown:
        lines.append("No matches.")
    lines.extend(_row_limit_note(len(shown), len(hits)))
    return "\n".join(lines) + "\n"


def _function_cell(hit: IlHit) -> str:
    if not hit.function:
        return ""
    if hit.function_start is None:
        return hit.function
    return "%s (%s)" % (hit.function, format_address(hit.function_start))


def _function_link(hit: IlHit) -> str:
    if hit.function and hit.function_start is not None:
        return address_link(hit.function_start, hit.function)
    return md_escape(hit.function)


def render_il_markdown(summary: SearchSummary, hits: Sequence[IlHit], max_rows: int = MAX_REPORT_ROWS) -> str:
    lines = _header_markdown(summary)
    shown = list(hits[: max(0, max_rows)])
    if shown:
        lines.append("| # | Address | Function | Text |")
        lines.append("|---:|---|---|---|")
        for number, hit in enumerate(shown, 1):
            lines.append(
                "| %d | %s | %s | %s |"
                % (number, address_link(hit.address), _function_link(hit), md_escape(hit.text.strip(), 300))
            )
    else:
        lines.append("No matches.")
    lines.extend(_row_limit_note(len(shown), len(hits)))
    return "\n".join(lines) + "\n"


def render_il_text(summary: SearchSummary, hits: Sequence[IlHit], max_rows: int = MAX_REPORT_ROWS) -> str:
    lines = _header_text(summary)
    shown = list(hits[: max(0, max_rows)])
    for hit in shown:
        lines.append("%s  %s  %s" % (format_address(hit.address), printable(_function_cell(hit)) or "-", printable(hit.text)))
    if not shown:
        lines.append("No matches.")
    lines.extend(_row_limit_note(len(shown), len(hits)))
    return "\n".join(lines) + "\n"


# --------------------------------------------------------------------------
# CSV / JSON
# --------------------------------------------------------------------------
BYTE_CSV_COLUMNS = ("address", "length", "function", "function_start", "sections", "bytes_hex", "complete",
                    "file_offset", "symbol", "variant", "groups", "referenced_by")
IL_CSV_COLUMNS = ("address", "function", "function_start", "text")


def _csv(header: Sequence[str], rows: Sequence[Sequence[str]]) -> str:
    buffer = io.StringIO()
    writer = csv.writer(buffer, lineterminator="\n")
    writer.writerow(header)
    for row in rows:
        writer.writerow([csv_safe(cell) for cell in row])
    return buffer.getvalue()


def _optional_address(value: Optional[int]) -> str:
    return "" if value is None else format_address(value)


def _group_csv(hit: ByteHit, names: Sequence[Optional[str]]) -> str:
    parts = []
    for number, span in enumerate(hit.match.groups, 1):
        name = names[number - 1] if number - 1 < len(names) and names[number - 1] else str(number)
        if span is None:
            parts.append("%s=" % name)
        else:
            parts.append("%s=%s" % (name, hit.match.matched_bytes[span[0] : span[1]].hex()))
    return ";".join(parts)


def byte_hits_csv(hits: Sequence[ByteHit], group_names: Sequence[Optional[str]] = ()) -> str:
    rows = []
    for hit in hits:
        match, location = hit.match, hit.location
        rows.append(
            (
                _optional_address(hit.address),
                str(match.length),
                location.function,
                _optional_address(location.function_start),
                ";".join(location.sections),
                match.matched_bytes.hex(),
                "yes" if match.complete else "no",
                _optional_address(hit.file_offset),
                location.symbol,
                hit.variant,
                _group_csv(hit, group_names),
                ";".join(format_address(ref) for ref in hit.refs),
            )
        )
    return _csv(BYTE_CSV_COLUMNS, rows)


def il_hits_csv(hits: Sequence[IlHit]) -> str:
    rows = [
        (
            format_address(hit.address),
            hit.function,
            "" if hit.function_start is None else format_address(hit.function_start),
            hit.text,
        )
        for hit in hits
    ]
    return _csv(IL_CSV_COLUMNS, rows)


def _summary_json(summary: SearchSummary) -> Dict[str, Any]:
    return {
        "title": summary.title,
        "details": {label: value for label, value in summary.details},
        "notes": list(summary.notes),
    }


def scan_json(result: ScanResult) -> Dict[str, Any]:
    """The machine-readable facts of a scan (what was covered and how it ended)."""
    return {
        "ranges": [list(item) for item in result.ranges],
        "bytes_total": result.bytes_total,
        "bytes_scanned": result.bytes_scanned,
        "unreadable": [list(item) for item in result.unreadable],
        "unreadable_bytes": result.unreadable_bytes,
        "unreadable_truncated": result.unreadable_dropped > 0,
        "unreadable_not_listed": result.unreadable_dropped,
        "unmapped": [list(item) for item in result.unmapped],
        "unmapped_bytes": result.unmapped_bytes,
        "unmapped_truncated": result.unmapped_dropped > 0,
        "unmapped_not_listed": result.unmapped_dropped,
        "ranges_truncated": result.ranges_truncated,
        "readable_truncated": result.readable_truncated,
        "read_errors": result.read_errors,
        "exact": result.exact,
        "overlap": result.overlap,
        "truncated": result.truncated,
        "cancelled": result.cancelled,
    }


def _dump(payload: Any) -> str:
    return json.dumps(payload, indent=2, sort_keys=True, ensure_ascii=True) + "\n"


def _with_context(payload: Dict[str, Any], query: Optional[Mapping[str, Any]], search: Optional[Mapping[str, Any]],
                  key: str) -> Dict[str, Any]:
    if query is not None:
        payload["query"] = dict(query)
    if search is not None:
        payload[key] = dict(search)
    return payload


def byte_hits_json(summary: SearchSummary, hits: Sequence[ByteHit], *, query: Optional[Mapping[str, Any]] = None,
                   scan: Optional[Mapping[str, Any]] = None, group_names: Sequence[Optional[str]] = ()) -> str:
    items = []
    for hit in hits:
        match, location = hit.match, hit.location
        groups = []
        for number, span in enumerate(match.groups, 1):
            name = group_names[number - 1] if number - 1 < len(group_names) else None
            entry: Dict[str, Any] = {"group": number, "name": name, "offset": None, "length": None, "bytes_hex": None}
            if span is not None:
                entry.update(offset=span[0], length=span[1] - span[0],
                             bytes_hex=match.matched_bytes[span[0] : span[1]].hex())
            groups.append(entry)
        items.append(
            {
                "address": hit.address,
                "file_offset": hit.file_offset,
                "length": match.length,
                "bytes_hex": match.matched_bytes.hex(),
                "complete": match.complete,
                "function": location.function or None,
                "function_start": location.function_start,
                "symbol": location.symbol or None,
                "symbol_start": location.symbol_start,
                "sections": list(location.sections),
                "variant": hit.variant or None,
                "groups": groups,
                "referenced_by": list(hit.refs),
                "more_references": hit.more_refs,
            }
        )
    payload = _with_context({"summary": _summary_json(summary), "matches": items}, query, scan, "scan")
    return _dump(payload)


def il_hits_json(summary: SearchSummary, hits: Sequence[IlHit], *, query: Optional[Mapping[str, Any]] = None,
                 search: Optional[Mapping[str, Any]] = None) -> str:
    items = [
        {"address": hit.address, "function": hit.function or None, "function_start": hit.function_start, "text": hit.text}
        for hit in hits
    ]
    payload = _with_context({"summary": _summary_json(summary), "matches": items}, query, search, "search")
    return _dump(payload)


def export_format(path: str) -> str:
    """``"json"`` for a ``.json`` file name, otherwise ``"csv"``."""
    return "json" if str(path).lower().endswith(".json") else "csv"


def render_export(path: str, summary: SearchSummary, byte_hits: Optional[Sequence[ByteHit]] = None,
                  il_hits: Optional[Sequence[IlHit]] = None, *, query: Optional[Mapping[str, Any]] = None,
                  scan: Optional[Mapping[str, Any]] = None,
                  group_names: Sequence[Optional[str]] = ()) -> Tuple[str, str]:
    """``(format, text)`` of the export for ``path`` (CSV unless it ends in ``.json``).

    ``query`` (a :meth:`SearchQuery.to_dict`) and ``scan`` (:func:`scan_json`
    for byte searches, the IL search counts otherwise) are added to JSON
    exports so they can be re-run and audited.
    """
    kind = export_format(path)
    if byte_hits is not None:
        if kind == "json":
            return kind, byte_hits_json(summary, byte_hits, query=query, scan=scan, group_names=group_names)
        return kind, byte_hits_csv(byte_hits, group_names)
    hits = list(il_hits or ())
    return kind, il_hits_json(summary, hits, query=query, search=scan) if kind == "json" else il_hits_csv(hits)
