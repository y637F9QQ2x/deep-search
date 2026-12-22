"""Binary Ninja adapter.

Turns a BinaryView into core inputs (address ranges, a read callback, text
lines) and applies results back (tags, instruction highlights, metadata,
navigation).  Only this module and :mod:`.plugin` import ``binaryninja``;
all searching happens in :mod:`.core`.
"""

from __future__ import annotations

import contextlib
import dataclasses
import re
import threading
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, Iterable, Iterator, List, Optional, Sequence, Tuple

import binaryninja as bn

from .core.errors import CompileCancelled, NewerFormatError, ParseError
from .core.matcher import Pattern
from .core.models import NOWHERE, ByteHit, IlHit, Location
from .core.query import (
    MAX_HIGHLIGHTS,
    MAX_HISTORY,
    SCOPE_LABELS,
    SearchQuery,
    StoredState,
    forget,
    highlights_from_json,
    history_from_json,
    remember,
    state_from_json,
    state_to_json,
)
from .core.report import MAX_REPORT_ROWS
from .core.scanner import (
    DEFAULT_CHUNK_SIZE,
    DEFAULT_MAX_RESULTS,
    DEFAULT_UNBOUNDED_OVERLAP,
    MAX_RESULTS_LIMIT,
    ScanResult,
    normalize_ranges,
    scan,
)
from .core.text_search import MAX_LINE_CHARS, cut_lines_note, line_matcher
from .core.textutil import truncate

TAG_TYPE_NAME = "Deep Search"
TAG_ICON = "\U0001F50E"
# The view's state (history and highlight records) is one versioned document under STATE_KEY.  Earlier versions
# kept the two lists under the LEGACY_* keys; they are read, carried over into STATE_KEY on its next write, and
# removed once that write succeeded (see _load_state and _store_state).
STATE_KEY = "deep_search.state"
LEGACY_HISTORY_KEY = "deep_search.history"
LEGACY_HIGHLIGHTS_KEY = "deep_search.highlights"
NEWER_STATE_WARNED = "deep_search.newer_state_warned"  # session_data flag: the warning was logged for this view
DROPPED_STATE_WARNED = "deep_search.dropped_state_warned"  # session_data: what was last logged about unread state
MAX_TAG_TEXT = 200
MAX_IL_FUNCTIONS = 200_000
MAX_LINES_PER_FUNCTION = 200_000
CANCEL_CHECK_INTERVAL = 256
STATUS_INTERVAL = 1024
MAX_REFS = 3  # references kept per match (one more is fetched to know whether there are others)
MAX_SELECTION_BYTES = 4096  # bytes a "Find Selected Bytes" pattern is built from
FIND_WINDOW = 1 << 12  # first window of a backward search; it doubles up to FIND_MAX_WINDOW
FIND_MAX_WINDOW = 1 << 20

IL_SOURCES = {
    "llil": ("llil", False),
    "mlil": ("mlil", False),
    "hlil": ("hlil", False),
    "llil_ssa": ("llil", True),
    "mlil_ssa": ("mlil", True),
    "hlil_ssa": ("hlil", True),
}

Range = Tuple[int, int]
ProgressFunc = Callable[[int, int], None]
CancelFunc = Callable[[], bool]
StatusFunc = Callable[[str], None]

# Serializes the load-modify-store of the state document (history, highlight records) of a view:
# two searches finishing at the same time must not lose each other's update.
_METADATA_LOCK = threading.RLock()
UI_LOCK_TIMEOUT = 0.5  # seconds the main thread waits for _METADATA_LOCK before reporting busy


# --------------------------------------------------------------------------
# helpers
# --------------------------------------------------------------------------
def _safe_list(producer: Callable[[], Any]) -> List[Any]:
    try:
        return list(producer() or [])
    except Exception:
        return []


def _is_int(value: object) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _stop(cancelled: Optional[CancelFunc]) -> bool:
    if cancelled is None:
        return False
    try:
        return bool(cancelled())
    except Exception:
        return True


def _say(status: Optional[StatusFunc], text: str) -> None:
    if status is not None:
        try:
            status(text)
        except Exception:
            pass


def view_name(bv: Any) -> str:
    """The file name of ``bv`` without its directory (``/`` and ``\\`` separate directories on every OS)."""
    try:
        name = str(bv.file.filename).replace("\\", "/").rsplit("/", 1)[-1]
    except Exception:
        name = ""
    return name or "binary view"


def _function_start(function: Any) -> Optional[int]:
    start = getattr(function, "start", None)
    return start if _is_int(start) else None


def _first_function(functions: Sequence[Any]) -> Any:
    """The function with the lowest start address (deterministic choice)."""
    candidates = [function for function in functions if _function_start(function) is not None]
    if not candidates:
        return None
    return min(candidates, key=lambda function: _function_start(function))


def functions_containing(bv: Any, address: int) -> List[Any]:
    return _safe_list(lambda: bv.get_functions_containing(address))


def function_name(function: Any) -> str:
    try:
        return str(function.name or "")
    except Exception:
        return ""


def current_address(bv: Any) -> Optional[int]:
    """The address the view is at (``here``), or ``None`` when unknown."""
    try:
        address = bv.offset
    except Exception:
        return None
    return address if _is_int(address) and address >= 0 else None


# --------------------------------------------------------------------------
# ranges and reading
# --------------------------------------------------------------------------
def segment_ranges(bv: Any, which: str = "segments") -> List[Range]:
    """Readable segments; ``which`` is ``segments``, ``executable`` or ``data``."""
    ranges = []
    for segment in _safe_list(lambda: bv.segments):
        try:
            start, end = int(segment.start), int(segment.end)
            readable = bool(getattr(segment, "readable", True))
            executable = bool(getattr(segment, "executable", False))
        except Exception:
            continue
        if not readable:
            continue
        if which == "executable" and not executable:
            continue
        if which == "data" and executable:
            continue
        ranges.append((start, end))
    return normalize_ranges(ranges)


def view_ranges(bv: Any) -> List[Range]:
    try:
        return normalize_ranges([(int(bv.start), int(bv.end))])
    except Exception:
        return []


def mapped_ranges(bv: Any) -> Optional[List[Range]]:
    """Every segment of ``bv`` (readable or not), or ``None`` when it has none (then any address may be readable).

    The scanner skips the gaps between these ranges without reading them;
    inside them it reads, so a segment without the readable flag is still
    searched when its scope includes it (``bv.read`` returns its bytes).
    """
    ranges = []
    for segment in _safe_list(lambda: bv.segments):
        try:
            ranges.append((int(segment.start), int(segment.end)))
        except Exception:
            continue
    return normalize_ranges(ranges) or None


def raw_view(bv: Any) -> Any:
    """The view of the file's bytes as stored on disk (``Raw``), or ``None``."""
    for producer in (lambda: bv.file.raw, lambda: bv.parent_view):
        try:
            view = producer()
        except Exception:
            view = None
        if view is not None:
            return view
    return None


def scope_ranges(bv: Any, query: SearchQuery) -> Tuple[List[Range], List[str]]:
    """Address ranges searched by ``query`` and notes about them."""
    if query.scope == "selection":
        return normalize_ranges([query.selection] if query.selection else []), []
    if query.scope == "view":
        return view_ranges(bv), []
    if query.scope == "raw":
        raw = raw_view(bv)
        if raw is None:
            raise ParseError("this view has no raw file view to search")
        return view_ranges(raw), []
    ranges = segment_ranges(bv, query.scope)
    if not ranges and query.scope == "segments":
        return view_ranges(bv), ["The view has no readable segments; the whole view was searched."]
    return ranges, []


def scope_label(query: SearchQuery) -> str:
    label = SCOPE_LABELS.get(query.scope, query.scope)
    if query.scope == "selection" and query.selection:
        label += " 0x%x-0x%x" % query.selection
    return label


def make_reader(bv: Any) -> Callable[[int, int], bytes]:
    def read(address: int, length: int) -> bytes:
        return bv.read(address, length)

    return read


# --------------------------------------------------------------------------
# locations and references
# --------------------------------------------------------------------------
def _variable_name(bv: Any, variable: Any) -> str:
    name = getattr(variable, "name", None)
    if isinstance(name, str) and name:
        return name
    symbol = getattr(variable, "symbol", None)
    symbol_name = getattr(symbol, "name", None)
    if isinstance(symbol_name, str) and symbol_name:
        return symbol_name
    return "data_%x" % variable.address


def _containing_variable(bv: Any, address: int) -> Any:
    for producer in (lambda: bv.get_data_var_at(address), lambda: bv.get_previous_data_var_before(address)):
        try:
            variable = producer()
        except Exception:
            variable = None
        start = getattr(variable, "address", None)
        if variable is None or not _is_int(start):
            continue
        try:
            size = max(1, len(variable))
        except Exception:
            size = 1
        if start <= address < start + size:
            return variable
    return None


def data_symbol(bv: Any, address: int) -> Tuple[str, Optional[int]]:
    """Name and start of the data variable containing ``address``, else of a symbol at it (``("", None)``)."""
    variable = _containing_variable(bv, address)
    if variable is not None:
        return _variable_name(bv, variable), variable.address
    try:
        symbol = bv.get_symbol_at(address)
    except Exception:
        symbol = None
    name = getattr(symbol, "name", None)
    if isinstance(name, str) and name:
        return name, address
    return "", None


def resolve_location(bv: Any, address: int) -> Location:
    sections = set()
    for section in _safe_list(lambda: bv.get_sections_at(address)):
        name = getattr(section, "name", None)
        if isinstance(name, str) and name:
            sections.add(name)
    function = _first_function(functions_containing(bv, address))
    if function is None:
        symbol, symbol_start = data_symbol(bv, address)
        return Location(tuple(sorted(sections)), symbol=symbol, symbol_start=symbol_start)
    return Location(tuple(sorted(sections)), function_name(function), _function_start(function))


def references(bv: Any, address: int, length: int, limit: int = MAX_REFS) -> Tuple[Tuple[int, ...], bool]:
    """Up to ``limit`` addresses of code and data that reference ``[address, address + length)``, and whether there are more."""
    found = set()
    for ref in _safe_list(lambda: bv.get_code_refs(address, length, limit + 1)):
        source = getattr(ref, "address", None)
        if _is_int(source):
            found.add(source)
    for ref in _safe_list(lambda: bv.get_data_refs(address, length, limit + 1)):
        if _is_int(ref):
            found.add(ref)
    ordered = sorted(found)
    return tuple(ordered[:limit]), len(ordered) > limit


def mapped_address(bv: Any, file_offset: int) -> Optional[int]:
    """The virtual address the byte at ``file_offset`` is loaded at, or ``None``."""
    try:
        address = bv.get_address_for_data_offset(file_offset)
    except Exception:
        return None
    return address if _is_int(address) else None


# --------------------------------------------------------------------------
# byte search
# --------------------------------------------------------------------------
@dataclass
class ByteSearchOutcome:
    """A finished byte search; ``notes`` are about the scope (scan notes are in ``result``)."""

    query: SearchQuery
    pattern: Pattern
    result: ScanResult
    hits: List[ByteHit]
    scope: str
    notes: List[str] = field(default_factory=list)


def _describe_hits(bv: Any, pattern: Pattern, result: ScanResult, raw: bool, find_refs: bool,
                   cancelled: Optional[CancelFunc], status: Optional[StatusFunc]) -> List[ByteHit]:
    """Locations, variants and references of the matches (only the reported rows once cancelled)."""
    hits: List[ByteHit] = []
    resolve_limit: Optional[int] = None
    total = len(result.matches)
    for index, match in enumerate(result.matches):
        if resolve_limit is None and index % CANCEL_CHECK_INTERVAL == 0 and (result.cancelled or _stop(cancelled)):
            result.cancelled = True
            resolve_limit = max(index, MAX_REPORT_ROWS)
        if index % STATUS_INTERVAL == 0 and total > STATUS_INTERVAL:
            _say(status, "resolving locations %d of %d..." % (index, total))
        variant = pattern.variant_of(match)
        address = mapped_address(bv, match.offset) if raw else match.offset
        if address is None or (resolve_limit is not None and index >= resolve_limit):
            hits.append(ByteHit(match, NOWHERE, raw, address if raw else None, variant))
            continue
        refs: Tuple[int, ...] = ()
        more = False
        if find_refs:
            refs, more = references(bv, address, match.length)
        hits.append(ByteHit(match, resolve_location(bv, address), raw, address if raw else None, variant, refs, more))
    return hits


def run_byte_search(
    bv: Any,
    query: SearchQuery,
    *,
    max_results: int = DEFAULT_MAX_RESULTS,
    unbounded_overlap: int = DEFAULT_UNBOUNDED_OVERLAP,
    chunk_size: int = DEFAULT_CHUNK_SIZE,
    cancelled: Optional[CancelFunc] = None,
    progress: Optional[ProgressFunc] = None,
    status: Optional[StatusFunc] = None,
    find_refs: bool = False,
    overlap_hint: str = "",
) -> ByteSearchOutcome:
    """Compile ``query``, scan its scope and describe every match (location, variant, references).

    ``cancelled()`` is polled while the pattern is compiled too; a search
    cancelled then is reported like one cancelled before its first chunk:
    nothing scanned, no matches.
    """
    scan_cancelled = cancelled
    try:
        pattern = query.compile(cancelled=cancelled)
    except CompileCancelled:
        pattern, scan_cancelled = _uncompiled_pattern(query), _always
    ranges, notes = scope_ranges(bv, query)
    raw = query.scope == "raw"
    source = raw_view(bv) if raw else bv
    result = scan(
        make_reader(source),
        ranges,
        pattern,
        max_results=max_results,
        chunk_size=chunk_size,
        cancelled=scan_cancelled,
        progress=progress,
        unbounded_overlap=unbounded_overlap,
        readable=None if raw else mapped_ranges(bv),
        overlap_hint=overlap_hint,
    )
    if scan_cancelled is _always:
        result.cancelled = True  # also when the scope is empty and the scan polled nothing
    hits = _describe_hits(bv, pattern, result, raw, find_refs, cancelled, status)
    if raw:
        unmapped = sum(1 for hit in hits if hit.address is None)
        if unmapped:
            notes.append("%d match(es) lie in parts of the file that are not mapped into the view (no address)." % unmapped)
    return ByteSearchOutcome(query, pattern, result, hits, scope_label(query), notes)


def _always() -> bool:
    return True


def _uncompiled_pattern(query: SearchQuery) -> Pattern:
    """Stand-in for the pattern of a search cancelled while it was compiled: it is never searched with."""
    return Pattern(kind=query.kind, source=query.text, regex=re.compile(b"(?!)"), min_length=1, max_length=1,
                   canonical=query.label())


# --------------------------------------------------------------------------
# find next / previous
# --------------------------------------------------------------------------
def _clip(ranges: Sequence[Range], low: int, high: int) -> List[Range]:
    return [(max(start, low), min(end, high)) for start, end in ranges if max(start, low) < min(end, high)]


def _intersect(first: Sequence[Range], second: Sequence[Range]) -> List[Range]:
    """The parts of the sorted, disjoint ranges ``first`` that lie inside the sorted, disjoint ranges ``second``."""
    result: List[Range] = []
    i = j = 0
    while i < len(first) and j < len(second):
        low = max(first[i][0], second[j][0])
        high = min(first[i][1], second[j][1])
        if low < high:
            result.append((low, high))
        if first[i][1] < second[j][1]:
            i += 1
        else:
            j += 1
    return result


def find_adjacent(
    bv: Any,
    query: SearchQuery,
    address: int,
    forward: bool,
    *,
    unbounded_overlap: int = DEFAULT_UNBOUNDED_OVERLAP,
    cancelled: Optional[CancelFunc] = None,
) -> Optional[int]:
    """Start of the nearest match of ``query`` after (``forward``) or before ``address``, or ``None``.

    Every start position counts (as with *Report overlapping matches*), so
    the answer does not depend on where an earlier match ended.
    """
    if query.scope == "raw":
        raise ParseError("Find Next and Find Previous work on view addresses, not on raw file searches")
    try:
        pattern = dataclasses.replace(query, overlapping=True).compile(cancelled=cancelled)
    except CompileCancelled:
        return None
    ranges, _notes = scope_ranges(bv, query)
    readable = mapped_ranges(bv)
    read = make_reader(bv)
    anchored = pattern.start_anchored or pattern.end_anchored

    def matches_in(window: List[Range], limit: int) -> List[int]:
        result = scan(read, window, pattern, max_results=limit, cancelled=cancelled,
                      unbounded_overlap=unbounded_overlap, readable=readable)
        if result.cancelled:
            raise _FindCancelled()
        return [match.offset for match in result.matches]

    try:
        if anchored:
            # anchors refer to the true ends of the scope, so search it whole
            starts = matches_in(list(ranges), MAX_RESULTS_LIMIT)
            candidates = [start for start in starts if (start > address if forward else start < address)]
            if not candidates:
                return None
            return min(candidates) if forward else max(candidates)
        context = pattern.lookbehind  # windows start this much earlier so lookbehind assertions see real bytes
        if forward:
            window = _clip(ranges, address + 1 - context, 1 << 64)
            after = [begin for begin in matches_in(window, context + 2) if begin > address]
            return after[0] if after else None
        reach = pattern.max_length if pattern.max_length is not None else unbounded_overlap
        # A match lies inside one part of the scope that can be read (the scanner never lets one cross the end
        # of a range or of a mapped region), so the gaps between those parts are skipped, not walked through.
        searchable = list(ranges) if readable is None else _intersect(ranges, readable)
        low = min((start for start, _end in searchable), default=address)
        high = address
        size = FIND_WINDOW
        while high > low:
            if _stop(cancelled):
                return None
            # no match starts at or past the end of the last searchable part that begins below ``high``
            high = min(high, max((end for begin, end in searchable if begin < high), default=low))
            if high <= low:
                break
            start = max(low, high - size)
            # the regex may look past the longest match (lookahead assertions, $): read that far too
            window = _clip(ranges, start - context, high + reach + pattern.lookahead)
            limit = min(MAX_RESULTS_LIMIT, size + reach + context + 1)
            before = [begin for begin in matches_in(window, limit) if start <= begin < high]
            if before:
                return max(before)
            high = start
            size = min(size * 2, FIND_MAX_WINDOW)
        return None
    except _FindCancelled:
        return None


class _FindCancelled(Exception):
    pass


def find_wrapping(
    bv: Any,
    query: SearchQuery,
    address: int,
    forward: bool,
    *,
    unbounded_overlap: int = DEFAULT_UNBOUNDED_OVERLAP,
    cancelled: Optional[CancelFunc] = None,
) -> Tuple[Optional[int], bool]:
    """:func:`find_adjacent`, continuing from the other end of the scope when nothing lies after (before) ``address``.

    Returns ``(start, wrapped)``; ``wrapped`` is True when the match was
    found by starting over at the start (or, backwards, the end) of the
    scope.  ``(None, False)`` means the scope has no match at all (or the
    search was cancelled).
    """
    found = find_adjacent(bv, query, address, forward, unbounded_overlap=unbounded_overlap, cancelled=cancelled)
    if found is not None or _stop(cancelled):
        return found, False
    ranges, _notes = scope_ranges(bv, query)
    if not ranges:
        return None, False
    if forward:
        restart = ranges[0][0] - 1  # every match starts after this
        found = find_adjacent(bv, query, restart, True, unbounded_overlap=unbounded_overlap, cancelled=cancelled)
        wrapped = found is not None and found <= address
    else:
        restart = ranges[-1][1]  # every match starts before this
        found = find_adjacent(bv, query, restart, False, unbounded_overlap=unbounded_overlap, cancelled=cancelled)
        wrapped = found is not None and found >= address
    if not wrapped:
        return None, False
    return found, True


def navigate(bv: Any, address: int) -> bool:
    """Move the view to ``address`` (on the main thread when called from a background task)."""

    def go() -> None:
        try:
            if not bv.navigate(bv.view, address):
                bv.offset = address
        except Exception:
            try:
                bv.offset = address
            except Exception:
                pass

    runner = getattr(bn, "execute_on_main_thread", None)
    if callable(runner):
        try:
            runner(go)
            return True
        except Exception:
            pass
    go()
    return True


# --------------------------------------------------------------------------
# patterns from the selection
# --------------------------------------------------------------------------
def selection_pattern(bv: Any, start: int, length: int, wildcard_relocations: bool = True,
                      limit: int = MAX_SELECTION_BYTES) -> Tuple[str, List[str]]:
    """Hex pattern text of the selected bytes (relocated bytes as ``??``) and notes about it."""
    notes: List[str] = []
    if length > limit:
        notes.append("Only the first %d of the %d selected bytes are used." % (limit, length))
        length = limit
    try:
        data = bytes(bv.read(start, length) or b"")
    except Exception:
        data = b""
    if not data:
        raise ParseError("the selected bytes could not be read")
    if len(data) < length:
        notes.append("Only %d of the selected bytes could be read." % len(data))
    wild = set()
    if wildcard_relocations:
        for item in _safe_list(lambda: bv.relocation_ranges_in_range(start, len(data))):
            try:
                low, high = int(item[0]), int(item[1])
            except Exception:
                continue
            wild.update(range(max(low, start), min(high, start + len(data))))
        if wild:
            notes.append("%d relocated byte(s) were turned into ?? wildcards." % len(wild))
    text = " ".join("??" if start + index in wild else "%02X" % value for index, value in enumerate(data))
    return text, notes


# --------------------------------------------------------------------------
# IL text search
# --------------------------------------------------------------------------
def _tokens_text(tokens: Iterable[Any]) -> str:
    return "".join(str(getattr(token, "text", "")) for token in tokens)


def _line_items(lines: Iterable[Any], result: List[Tuple[int, str]], max_lines: int) -> None:
    for line in lines:
        address = getattr(line, "address", None)
        if _is_int(address):
            result.append((address, str(line)))
        if len(result) >= max_lines:
            break


def function_lines(function: Any, level: str, max_lines: int = MAX_LINES_PER_FUNCTION) -> Optional[List[Tuple[int, str]]]:
    """``(address, text)`` lines of ``function`` at ``level``; ``None`` if unavailable."""
    lines: List[Tuple[int, str]] = []
    try:
        if level == "disassembly":
            for tokens, address in function.instructions:
                if _is_int(address):
                    lines.append((address, _tokens_text(tokens)))
                if len(lines) >= max_lines:
                    break
            return lines
        if level == "pseudo_c":
            representation = function.pseudo_c
            hlil = function.hlil
            if representation is None or hlil is None or getattr(hlil, "root", None) is None:
                return None
            _line_items(representation.get_linear_lines(hlil.root), lines, max_lines)
            return lines
        if level not in IL_SOURCES:
            return None
        name, ssa = IL_SOURCES[level]
        il = getattr(function, name)
        if il is not None and ssa:
            il = il.ssa_form
        if il is None:
            return None
        if name == "hlil":
            root = getattr(il, "root", None)
            if root is not None:
                _line_items(root.lines, lines, max_lines)
                return lines
        for instruction in il.instructions:
            address = getattr(instruction, "address", None)
            if _is_int(address):
                lines.append((address, str(instruction)))
            if len(lines) >= max_lines:
                break
        return lines
    except Exception:
        return None


@dataclass
class IlSearchOutcome:
    query: SearchQuery
    hits: List[IlHit] = field(default_factory=list)
    functions: int = 0
    failed: int = 0
    skipped: int = 0
    lines: int = 0
    truncated: bool = False
    cancelled: bool = False
    notes: List[str] = field(default_factory=list)
    scope: str = "All functions"
    cut_lines: int = 0  # lines searched only in their first MAX_LINE_CHARS characters

    def counts(self) -> Dict[str, Any]:
        return {"functions": self.functions, "without_text": self.failed, "analysis_skipped": self.skipped,
                "lines": self.lines, "truncated": self.truncated, "cancelled": self.cancelled,
                "lines_cut": self.cut_lines}


def _overlaps(function: Any, low: int, high: int) -> bool:
    ranges = _safe_list(lambda: function.address_ranges)
    for item in ranges:
        start, end = getattr(item, "start", None), getattr(item, "end", None)
        if _is_int(start) and _is_int(end) and start < high and low < end:
            return True
    start = _function_start(function)
    return not ranges and start is not None and low <= start < high


def il_scope_functions(bv: Any, query: SearchQuery) -> Tuple[List[Any], str]:
    """The functions an IL query searches and a label for them."""
    if query.il_scope == "function" and query.il_range:
        targets = functions_containing(bv, query.il_range[0])
        names = ", ".join(function_name(function) or "?" for function in targets[:3])
        label = "The function at 0x%x%s" % (query.il_range[0], " (%s)" % names if names else "")
    elif query.il_scope == "selection" and query.il_range:
        low, high = query.il_range
        targets = [function for function in _safe_list(lambda: bv.functions) if _overlaps(function, low, high)]
        label = "Functions overlapping 0x%x-0x%x" % (low, high)
    else:
        targets = _safe_list(lambda: bv.functions)
        label = "All functions"
    if query.function_filter:
        wanted = query.function_filter.casefold()
        targets = [function for function in targets if wanted in function_name(function).casefold()]
        label += " named *%s*" % query.function_filter
    return targets, label


def analysis_note(bv: Any) -> Optional[str]:
    """A note when the view's analysis is still running (functions may still be missing)."""
    try:
        progress = bv.analysis_progress
        state = progress.state
        idle = int(state) == int(bn.AnalysisState.IdleState)
    except Exception:
        return None
    if idle:
        return None
    return ("Analysis was still running (%s): functions and listings that it had not produced yet were not "
            "searched." % truncate(str(progress), 80))


def run_il_search(
    bv: Any,
    query: SearchQuery,
    *,
    functions: Optional[Sequence[Any]] = None,
    max_results: int = DEFAULT_MAX_RESULTS,
    cancelled: Optional[CancelFunc] = None,
    progress: Optional[ProgressFunc] = None,
) -> IlSearchOutcome:
    """Search the text of the functions of ``query``'s scope (or of ``functions``) at ``query.il_level``."""
    if query.is_byte_search:
        raise ParseError("not an IL text query")
    if not _is_int(max_results) or max_results < 1:
        raise ValueError("max_results must be a positive int")
    matches = line_matcher(query.text, not query.ignore_case, query.match_mode)
    outcome = IlSearchOutcome(query)
    if functions is not None:
        targets = list(functions)
        outcome.scope = "Selected functions"
    else:
        targets, outcome.scope = il_scope_functions(bv, query)
    note = analysis_note(bv)
    if note:
        outcome.notes.append(note)
    targets = sorted((f for f in targets if _function_start(f) is not None), key=lambda f: _function_start(f))
    if len(targets) > MAX_IL_FUNCTIONS:
        outcome.notes.append("Only the first %d functions were searched." % MAX_IL_FUNCTIONS)
        targets = targets[:MAX_IL_FUNCTIONS]
    total = len(targets)
    for index, function in enumerate(targets):
        if _stop(cancelled):
            outcome.cancelled = True
            break
        if progress is not None:
            try:
                progress(index, total)
            except Exception:
                progress = None
        if getattr(function, "analysis_skipped", False) is True:
            outcome.skipped += 1
        lines = function_lines(function, query.il_level)
        if lines is None:
            outcome.failed += 1
            continue
        outcome.functions += 1
        outcome.lines += len(lines)
        name = function_name(function)
        start = _function_start(function)
        for address, text in lines:
            if len(text) > MAX_LINE_CHARS:
                outcome.cut_lines += 1
            if matches(text[:MAX_LINE_CHARS]):
                outcome.hits.append(IlHit(address, text, name, start))
                if len(outcome.hits) >= max_results:
                    break
        if len(outcome.hits) >= max_results:
            outcome.truncated = True
            break
    if outcome.cut_lines:
        note = cut_lines_note(outcome.cut_lines)
        outcome.notes.append(note)
        _warn("Deep Search: " + note)
    if outcome.skipped:
        outcome.notes.append(
            "%d function(s) were skipped by analysis (for example because they are too large) and have little or no "
            "text; analyze them in Binary Ninja to search them." % outcome.skipped
        )
    if not targets:
        outcome.notes.append("No function matched the search scope.")
    return outcome


# --------------------------------------------------------------------------
# annotations
# --------------------------------------------------------------------------
@contextlib.contextmanager
def undo_group(bv: Any) -> Iterator[None]:
    """Group the changes made in the block into one undo step when the API allows it."""
    transaction = getattr(bv, "undoable_transaction", None)
    if callable(transaction):
        with transaction():
            yield
        return
    begin = getattr(bv, "begin_undo_actions", None)
    commit = getattr(bv, "commit_undo_actions", None)
    state = None
    if callable(begin):
        try:
            state = begin()
        except Exception:
            state = None
    try:
        yield
    finally:
        if callable(commit):
            try:
                if state is None:
                    commit()
                else:
                    commit(state)
            except Exception:
                pass


def tag_text(label: str, length: int) -> str:
    """Tag text for a byte match: the query label and the match length."""
    return truncate("%s (%d byte%s)" % (label, length, "" if length == 1 else "s"), MAX_TAG_TEXT)


def il_tag_text(label: str) -> str:
    """Tag text for an IL text match: the query label."""
    return truncate(label, MAX_TAG_TEXT)


_LENGTH_SUFFIX = re.compile(r" \(\d+ bytes?\)$")


def tag_search_label(data: str) -> str:
    """The search label a Deep Search tag text starts with (the text without its ``(N bytes)`` suffix)."""
    return _LENGTH_SUFFIX.sub("", data)


def _has_tag(tags: Iterable[Any], data: str) -> bool:
    for tag in tags:
        if getattr(getattr(tag, "type", None), "name", None) == TAG_TYPE_NAME and getattr(tag, "data", None) == data:
            return True
    return False


def ensure_tag_type(bv: Any) -> bool:
    if bv.get_tag_type(TAG_TYPE_NAME) is None:
        bv.create_tag_type(TAG_TYPE_NAME, TAG_ICON)
    return bv.get_tag_type(TAG_TYPE_NAME) is not None


def apply_tags(bv: Any, items: Sequence[Tuple[int, str]], max_tags: int,
               status: Optional[StatusFunc] = None, cancelled: Optional[CancelFunc] = None) -> Tuple[int, int]:
    """Add a tag for each ``(address, text)``; returns ``(added, already_present)``.

    Addresses inside a function get a function address tag, others a data
    tag.  A tag with the same text at the same address is not added twice.
    ``cancelled()`` is polled every CANCEL_CHECK_INTERVAL items; when it
    returns True the tags added so far stay and no more are added.
    """
    if not items or max_tags <= 0 or not ensure_tag_type(bv):
        return 0, 0
    added = present = 0
    for index, (address, data) in enumerate(items):
        if added >= max_tags:
            break
        if index % CANCEL_CHECK_INTERVAL == 0 and _stop(cancelled):
            break
        if index % STATUS_INTERVAL == 0 and len(items) > STATUS_INTERVAL:
            _say(status, "tagging %d of %d..." % (index, len(items)))
        function = _first_function(functions_containing(bv, address))
        if function is not None:
            if _has_tag(_safe_list(lambda: function.get_tags_at(address)), data):
                present += 1
                continue
            function.add_tag(TAG_TYPE_NAME, data, address)
        else:
            if _has_tag(_safe_list(lambda: bv.get_tags_at(address)), data):
                present += 1
                continue
            bv.add_tag(address, TAG_TYPE_NAME, data)
        added += 1
    return added, present


def plugin_tags(bv: Any) -> Optional[List[Tuple[int, Any]]]:
    """``(address, tag)`` of every tag of the plugin's type; ``None`` when they cannot be listed."""
    tag_type = bv.get_tag_type(TAG_TYPE_NAME)
    if tag_type is None:
        return []
    for producer in (lambda: bv.tags_by_type(tag_type), lambda: bv.tags_all_scopes):
        try:
            items = list(producer())
        except Exception:
            continue
        result = []
        for item in items:
            try:
                address, tag = item[-2], item[-1]
            except Exception:
                continue
            if _is_int(address) and getattr(getattr(tag, "type", None), "name", None) == TAG_TYPE_NAME:
                result.append((address, tag))
        return result
    return None


def tag_groups(tags: Sequence[Tuple[int, Any]]) -> List[Tuple[str, int]]:
    """``(search label, tag count)`` of the plugin's tags, most tags first."""
    counts: Dict[str, int] = {}
    for _address, tag in tags:
        label = tag_search_label(str(getattr(tag, "data", "")))
        counts[label] = counts.get(label, 0) + 1
    return sorted(counts.items(), key=lambda item: (-item[1], item[0]))


def _listed(tags: Iterable[Any], tag: Any) -> bool:
    return any(existing is tag or existing == tag for existing in tags)


def _remove_tag(bv: Any, address: int, tag: Any) -> bool:
    """Remove one user tag where it is listed: an address tag of a function containing ``address``, a function tag
    of the function starting there, or a data tag.  True only when it was listed there and its removal did not fail.
    """
    for function in functions_containing(bv, address):
        if _listed(_safe_list(lambda: function.get_tags_at(address)), tag):
            try:
                function.remove_user_address_tag(address, tag)
            except Exception:
                return False
            return True
    try:
        owner = bv.get_function_at(address)  # function tags are listed at the function's start
    except Exception:
        owner = None
    if owner is not None and _listed(_safe_list(lambda: owner.get_function_tags()), tag):
        try:
            owner.remove_user_function_tag(tag)
        except Exception:
            return False
        return True
    if _listed(_safe_list(lambda: bv.get_tags_at(address)), tag):
        try:
            bv.remove_user_data_tag(address, tag)
        except Exception:
            return False
        return True
    return False


def _remove_tag_list(bv: Any, tags: Sequence[Tuple[int, Any]], cancelled: Optional[CancelFunc],
                     status: Optional[StatusFunc]) -> Tuple[int, int, bool]:
    """``(removed, not removed, cancelled)`` after removing ``tags`` one by one (see :func:`remove_tags`)."""
    removed = failed = 0
    total = len(tags)
    for index, (address, tag) in enumerate(tags):
        if index % CANCEL_CHECK_INTERVAL == 0 and _stop(cancelled):
            return removed, failed, True
        if index and index % STATUS_INTERVAL == 0:
            _say(status, "removing tag %d of %d..." % (index, total))
        if _remove_tag(bv, address, tag):
            removed += 1
        else:
            failed += 1
    return removed, failed, False


def remove_tags(bv: Any, tags: Sequence[Tuple[int, Any]], *, cancelled: Optional[CancelFunc] = None,
                status: Optional[StatusFunc] = None) -> int:
    """Remove the given ``(address, tag)`` user tags (function address tags, function tags or data tags).

    Returns how many were removed: a tag counts only when it was found where
    it is listed and its removal did not fail.  ``cancelled()`` is polled
    every CANCEL_CHECK_INTERVAL tags.
    """
    return _remove_tag_list(bv, tags, cancelled, status)[0]


def _highlight_color() -> Any:
    return bn.HighlightStandardColor.CyanHighlightColor


def _color_value(color: Any) -> Optional[int]:
    style = getattr(color, "style", None)
    if style is not None:
        try:
            if int(style) != int(bn.HighlightColorStyle.StandardHighlightColor):
                return None
        except Exception:
            return None
    value = getattr(color, "color", color)
    try:
        return int(value)
    except Exception:
        return None


def instruction_start(function: Any, address: int) -> Optional[int]:
    """Start of the instruction of ``function`` that contains ``address``."""
    try:
        block = function.get_basic_block_at(address)
        if block is None:
            return None
        found, start = block.get_instruction_containing_address(address)
    except Exception:
        return None
    return start if found and _is_int(start) else None


def apply_highlights(bv: Any, addresses: Iterable[int], limit: int = MAX_HIGHLIGHTS,
                     status: Optional[StatusFunc] = None,
                     cancelled: Optional[CancelFunc] = None) -> List[Tuple[int, int]]:
    """Highlight the instructions containing ``addresses``; returns the ``(function, instruction)`` pairs highlighted.

    An instruction that already has a highlight (one the user set, or one of
    an earlier search) is left as it is and not returned, so clearing the
    plugin's highlights never removes a color it did not set.  At most
    ``limit`` pairs are highlighted, also when one address lies in several
    functions.  ``cancelled()`` is polled every CANCEL_CHECK_INTERVAL
    addresses; when it returns True the pairs highlighted so far are
    returned.
    """
    return highlight_instructions(bv, addresses, limit, status, cancelled)[0]


def highlight_instructions(bv: Any, addresses: Iterable[int], limit: int = MAX_HIGHLIGHTS,
                           status: Optional[StatusFunc] = None,
                           cancelled: Optional[CancelFunc] = None) -> Tuple[List[Tuple[int, int]], bool]:
    """:func:`apply_highlights`, and whether the limit stopped it.

    The flag is True only when an instruction that would have been
    highlighted was left as it is because ``limit`` pairs were highlighted
    already, never when every remaining instruction was highlighted before.
    """
    color = _highlight_color()
    no_color = int(bn.HighlightStandardColor.NoHighlightColor)
    records: List[Tuple[int, int]] = []
    seen = set()
    for index, address in enumerate(addresses):
        if index % CANCEL_CHECK_INTERVAL == 0 and _stop(cancelled):
            break
        if index and index % STATUS_INTERVAL == 0:
            _say(status, "highlighting match %d..." % index)
        for function in functions_containing(bv, address):
            function_start = _function_start(function)
            start = instruction_start(function, address)
            if function_start is None or start is None or (function_start, start) in seen:
                continue
            seen.add((function_start, start))
            try:
                current = _color_value(function.get_instr_highlight(start))
            except Exception:
                current = None  # unknown: treated as highlighted, so it is not overwritten
            if current != no_color:
                continue  # already highlighted
            if len(records) >= limit:
                return records, True
            function.set_user_instr_highlight(start, color)
            records.append((function_start, start))
    return records, False


def _clear_highlight_list(bv: Any, records: Sequence[Tuple[int, int]], cancelled: Optional[CancelFunc],
                          status: Optional[StatusFunc]) -> Tuple[int, List[Tuple[int, int]]]:
    """``(cleared, records not processed because of a cancel)`` (see :func:`clear_highlights`)."""
    ours = int(_highlight_color())
    cleared = 0
    total = len(records)
    for index, (function_start, address) in enumerate(records):
        if index % CANCEL_CHECK_INTERVAL == 0 and _stop(cancelled):
            return cleared, list(records[index:])
        if index and index % STATUS_INTERVAL == 0:
            _say(status, "clearing highlight %d of %d..." % (index, total))
        try:
            function = bv.get_function_at(function_start)
            if function is None:
                continue
            if _color_value(function.get_instr_highlight(address)) != ours:
                continue
            function.set_user_instr_highlight(address, bn.HighlightStandardColor.NoHighlightColor)
        except Exception:
            continue
        cleared += 1
    return cleared, []


def clear_highlights(bv: Any, records: Iterable[Tuple[int, int]], *, cancelled: Optional[CancelFunc] = None,
                     status: Optional[StatusFunc] = None) -> int:
    """Remove highlights this plugin set, unless the user re-colored them since; returns how many were cleared."""
    return _clear_highlight_list(bv, list(records), cancelled, status)[0]


# --------------------------------------------------------------------------
# metadata
# --------------------------------------------------------------------------
def _query_metadata(bv: Any, key: str) -> Any:
    try:
        return bv.query_metadata(key)
    except Exception:  # KeyError when the key does not exist
        return None


def _warn(text: str) -> None:
    function = getattr(bn, "log_warn", None)
    if function is None:
        return
    try:
        function(text, "DeepSearch")
    except TypeError:
        function(text)
    except Exception:
        pass


@dataclass
class _State:
    """The state of a view as loaded: ``newer`` when STATE_KEY holds a newer format (then it must not be written);
    ``legacy`` names the documents of earlier versions that were read into it."""

    history: List[SearchQuery]
    highlights: List[Tuple[int, int]]
    newer: bool = False
    legacy: Tuple[str, ...] = ()
    unread: Tuple[Any, ...] = ()  # stored query entries this version cannot read, written back unchanged
    dropped: int = 0  # stored entries (queries and highlight records) that could not be read


def _load_state(bv: Any) -> _State:
    """The stored state of ``bv``; a missing or unreadable document gives an empty state.

    The history and highlight records that earlier versions stored under the
    LEGACY_* keys are merged in (after this version's own entries), so they
    carry over on upgrade.  A legacy document of a newer format was never
    written by Deep Search: it is neither read nor removed.
    """
    history: List[SearchQuery] = []
    highlights: List[Tuple[int, int]] = []
    unread: List[Any] = []
    dropped = 0
    raw = _query_metadata(bv, STATE_KEY)
    if raw is not None:
        try:
            stored = state_from_json(raw)
        except NewerFormatError:
            return _State([], [], newer=True)
        except ParseError as exc:
            stored = StoredState()  # corrupt: replaced by the next write
            _warn_once(bv, "corrupt", "Deep Search: the search history and highlight records stored in this database "
                       "(metadata key '%s') could not be read (%s); they are replaced by the next search."
                       % (STATE_KEY, exc))
        history, highlights = list(stored.history), list(stored.highlights)
        unread, dropped = list(stored.unread_queries), stored.dropped
    legacy: List[str] = []
    for key in (LEGACY_HISTORY_KEY, LEGACY_HIGHLIGHTS_KEY):
        raw = _query_metadata(bv, key)
        if raw is None:
            continue
        rejected: List[Any] = []
        try:
            if key == LEGACY_HISTORY_KEY:
                history += [query for query in history_from_json(raw, rejected) if query not in history]
                unread += [item for item in rejected if isinstance(item, dict) and item not in unread]
            else:
                highlights = sorted(set(highlights).union(highlights_from_json(raw, rejected)))
        except NewerFormatError:
            continue
        except ParseError:
            pass  # corrupt: nothing to carry over, removed with the others
        dropped += len(rejected)
        legacy.append(key)
    if dropped:
        _warn_once(bv, dropped, "Deep Search: %d stored search history or highlight entr%s in this database could not "
                   "be read (for example a search with an encoding this Python does not have) and %s left out; search "
                   "history entries are kept in the database for a version that can read them."
                   % (dropped, "y" if dropped == 1 else "ies", "is" if dropped == 1 else "are"))
    return _State(history[:MAX_HISTORY], highlights[:MAX_HIGHLIGHTS], legacy=tuple(legacy), unread=tuple(unread),
                  dropped=dropped)


def _warn_once(bv: Any, marker: Any, text: str) -> None:
    """Log ``text`` about the stored state once per view and session (again when ``marker`` changes)."""
    try:
        session = bv.session_data
        if session.get(DROPPED_STATE_WARNED) == marker:
            return
        session[DROPPED_STATE_WARNED] = marker
    except Exception:
        pass  # no session store: warn every time
    _warn(text)


def _store_state(bv: Any, state: _State, history: Sequence[SearchQuery],
                 highlights: Iterable[Tuple[int, int]], keep_unread: bool = True) -> bool:
    """Store ``history`` and ``highlights`` as the state of ``bv``; False when nothing was written.

    A state of a newer format is left unchanged.  The stored query entries
    this version could not read are written back after the history (unless
    ``keep_unread`` is False: the whole history is being cleared).  Once
    the new document is stored, the legacy documents read into ``state``
    are removed: their entries are part of it now.
    """
    if state.newer:
        return _keep_newer(bv)
    try:
        bv.store_metadata(STATE_KEY, state_to_json(history, highlights, state.unread if keep_unread else ()))
    except Exception:
        return False
    for key in state.legacy:
        try:
            bv.remove_metadata(key)
        except Exception:
            pass  # merged again (without duplicates) on the next load
    return True


def _keep_newer(bv: Any) -> bool:
    """Log (once per view and session) that a newer Deep Search wrote the state, which stays unchanged; False."""
    try:
        session = bv.session_data
        if session.get(NEWER_STATE_WARNED):
            return False
        session[NEWER_STATE_WARNED] = True
    except Exception:
        pass  # no session store: warn every time
    _warn("Deep Search: the search history and highlight records stored in this database (metadata key '%s') were "
          "written by a newer version of Deep Search; they are left unchanged. Update Deep Search to use them."
          % STATE_KEY)
    return False


def state_is_newer(bv: Any) -> bool:
    """True when a newer Deep Search wrote the stored state: this version reads none of it and changes none of it."""
    return _load_state(bv).newer


def load_history(bv: Any) -> List[SearchQuery]:
    return _load_state(bv).history


def save_history(bv: Any, history: Sequence[SearchQuery]) -> bool:
    """Replace the stored history (the highlight records stay)."""
    with _METADATA_LOCK:
        state = _load_state(bv)
        return _store_state(bv, state, history, state.highlights)


def add_to_history(bv: Any, query: SearchQuery, size: int) -> bool:
    """Move ``query`` to the front of the stored history (at most ``size`` entries).

    A state written by a newer Deep Search is left unchanged (returns False).
    """
    with _METADATA_LOCK:
        state = _load_state(bv)
        return _store_state(bv, state, remember(state.history, query, size), state.highlights)


def remove_from_history(bv: Any, query: Optional[SearchQuery] = None) -> bool:
    """Drop ``query`` (or, with ``None``, every entry) from the stored history.

    A state written by a newer Deep Search is left unchanged (returns False).
    """
    with _METADATA_LOCK:
        state = _load_state(bv)
        return _store_state(bv, state, [] if query is None else forget(state.history, query), state.highlights,
                            keep_unread=query is not None)


@contextlib.contextmanager
def state_lock(timeout: float) -> Iterator[bool]:
    """Hold the stored-state lock for a main-thread change; yields False after ``timeout`` seconds.

    A background task (a long Clear Tags and Highlights) can hold the lock
    for minutes, and the main thread must not wait for it.  The lock is
    reentrant, so the state functions called inside do not wait again.
    """
    locked = _METADATA_LOCK.acquire(timeout=max(0.0, timeout))
    try:
        yield locked
    finally:
        if locked:
            _METADATA_LOCK.release()


def load_highlight_records(bv: Any) -> List[Tuple[int, int]]:
    return _load_state(bv).highlights


def remember_highlights(bv: Any, records: Iterable[Tuple[int, int]]) -> bool:
    """Add ``records`` to the stored highlight records.

    A state written by a newer Deep Search is left unchanged (returns False).
    """
    with _METADATA_LOCK:
        state = _load_state(bv)
        merged = set(state.highlights)
        merged.update(records)
        return _store_state(bv, state, state.history, sorted(merged))


@dataclass
class ClearOutcome:
    """What :func:`clear_plugin_annotations` did.

    ``removed`` is -1 when the whole tag type was removed (its tags could
    not be listed), ``failed`` counts listed tags that could not be removed,
    and ``cancelled`` tells that the work stopped early on request.
    """

    removed: int = 0
    cleared: int = 0
    failed: int = 0
    cancelled: bool = False


LIST_TAGS = object()  # clear_plugin_annotations(tags=...) default: list the tags first


def clear_plugin_annotations(bv: Any, label: Optional[str] = None, *, cancelled: Optional[CancelFunc] = None,
                             status: Optional[StatusFunc] = None, tags: Any = LIST_TAGS) -> ClearOutcome:
    """Remove the plugin's tags (only those of search ``label`` when given) and, for all, its highlights.

    Tags are removed one by one as user actions inside one undo step; when
    they cannot be listed, the whole tag type is removed instead.  ``tags``
    is what :func:`plugin_tags` returned when the caller listed them
    already (the tags are then not listed again).
    ``cancelled()`` is polled every CANCEL_CHECK_INTERVAL tags or
    highlights; on a cancel what was done stays (in the same undo step) and
    the highlight records not processed yet stay stored, so a later clear
    finds them.  Highlight records written by a newer Deep Search are left
    as they are.
    """
    outcome = ClearOutcome()
    with _METADATA_LOCK:
        state = _load_state(bv)
        records: List[Tuple[int, int]] = list(state.highlights) if label is None else []
        if tags is LIST_TAGS:
            tags = plugin_tags(bv)
        remaining: List[Tuple[int, int]] = list(records)
        with undo_group(bv):
            if tags is None:
                if label is None and bv.get_tag_type(TAG_TYPE_NAME) is not None:
                    bv.remove_tag_type(TAG_TYPE_NAME)
                    outcome.removed = -1  # unknown number
            else:
                chosen = [item for item in tags if label is None
                          or tag_search_label(str(getattr(item[1], "data", ""))) == label]
                outcome.removed, outcome.failed, outcome.cancelled = _remove_tag_list(bv, chosen, cancelled, status)
            if not outcome.cancelled:
                outcome.cleared, remaining = _clear_highlight_list(bv, records, cancelled, status)
                outcome.cancelled = bool(remaining)
        if records and len(remaining) < len(records):
            _store_state(bv, state, state.history, remaining)
        return outcome


def clear_annotations(bv: Any, label: Optional[str] = None, *, cancelled: Optional[CancelFunc] = None,
                      status: Optional[StatusFunc] = None) -> Tuple[int, int]:
    """``(tags removed, highlights cleared)`` of :func:`clear_plugin_annotations`."""
    outcome = clear_plugin_annotations(bv, label, cancelled=cancelled, status=status)
    return outcome.removed, outcome.cleared
