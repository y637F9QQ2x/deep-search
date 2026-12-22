"""Chunked scanning of address ranges through a read callback.

The ranges are read in chunks (1 MiB by default).  Each read extends
``overlap`` bytes past the chunk (``overlap`` = the pattern's maximum match
length), so a match that starts in one chunk and ends in the next is still
found, and a match is reported only by the chunk it starts in.  For a
pattern with a maximum length the result is therefore identical to
searching each range as one contiguous buffer, whatever the chunk size
(a regex sees ``pattern.lookbehind`` bytes before a chunk for lookbehind
assertions, and ``pattern.lookahead`` bytes past the overlap for lookahead
assertions and ``$``).

Patterns without a maximum length (unbounded YARA jumps, ``*``/``+`` in a
regex) use a configurable overlap instead; their matches cannot extend more
than that many bytes past a chunk boundary.

Unreadable bytes (the read callback raises, or returns fewer bytes than
asked for even when asked again) end the current contiguous run: the
scanner skips to the next readable address and records the skipped span
(``unreadable``).  When the caller knows which address ranges can be read
at all (the ``readable`` argument, such as the segments of a mapped view),
the gaps between them are skipped without reading and recorded apart
(``unmapped``), and the next readable address is known exactly.  Inside a
readable range (or without that knowledge) the next readable address is
found by probing forward with growing steps; a small readable island
between two unreadable probes can then be missed.

A regular expression anchored with ``^``/``\\A`` or ``$``/``\\Z`` only
matches at the true start or end of a searched range, never next to an
unreadable hole or at a chunk boundary.

Each match keeps up to MAX_KEPT_BYTES of its bytes; once a scan has kept
MAX_KEPT_TOTAL bytes, later matches keep only their first SHORT_KEPT bytes
(a note says so), which bounds the memory of a scan with many long matches.
"""

from __future__ import annotations

import bisect
from dataclasses import dataclass, field
from typing import Any, Callable, Iterable, List, Optional, Tuple

from .exact import ExactPlan
from .matcher import MAX_KEPT_BYTES, Match, Pattern
from .textutil import short_size

ReadFunc = Callable[[int, int], Any]
CancelFunc = Callable[[], bool]
ProgressFunc = Callable[[int, int], None]
Range = Tuple[int, int]

DEFAULT_CHUNK_SIZE = 1 << 20
MAX_CHUNK_SIZE = 1 << 26
DEFAULT_MAX_RESULTS = 10000
MAX_RESULTS_LIMIT = 1_000_000
DEFAULT_UNBOUNDED_OVERLAP = 1 << 16
MAX_OVERLAP = 1 << 24
MAX_RESYNC_STEP = 1 << 20
MAX_RANGES = 1 << 20
MAX_UNREADABLE_SPANS = 1000
MAX_READ_CALLS = 1 << 16  # read calls spent completing one short read
ADDRESS_LIMIT = 1 << 64
MAX_KEPT_TOTAL = 1 << 28  # match bytes kept by one scan before further matches keep only SHORT_KEPT bytes
SHORT_KEPT = 64


@dataclass
class ScanResult:
    """Outcome of :func:`scan`.

    ``truncated`` means the scan stopped after ``max_results`` matches;
    ``exact`` is False when the pattern has no usable maximum length (see
    the module documentation).  ``unreadable`` lists the spans whose reads
    failed, ``unmapped`` the spans outside the known-readable ranges, which
    were skipped without reading.  Each list keeps at most
    MAX_UNREADABLE_SPANS spans; ``unreadable_dropped``/``unmapped_dropped``
    count the further spans left out (the byte totals still include them).
    ``ranges_truncated``/``readable_truncated`` tell that more than
    MAX_RANGES ranges were given and the rest were ignored.  ``warnings``
    repeats the notes about such left-out data.
    """

    matches: List[Match] = field(default_factory=list)
    ranges: List[Range] = field(default_factory=list)
    bytes_total: int = 0
    bytes_scanned: int = 0
    unreadable: List[Range] = field(default_factory=list)
    unreadable_bytes: int = 0
    unmapped: List[Range] = field(default_factory=list)
    unmapped_bytes: int = 0
    read_errors: int = 0
    truncated: bool = False
    cancelled: bool = False
    overlap: int = 0
    exact: bool = True
    notes: List[str] = field(default_factory=list)
    unreadable_dropped: int = 0
    unmapped_dropped: int = 0
    ranges_truncated: bool = False
    readable_truncated: bool = False
    warnings: List[str] = field(default_factory=list)


def _is_int(value: object) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _as_range(item: Any) -> Optional[Range]:
    if isinstance(item, (tuple, list)):
        if len(item) != 2:
            return None
        start, end = item
    else:
        start = getattr(item, "start", None)
        end = getattr(item, "end", None)
    if not _is_int(start) or not _is_int(end) or start < 0:
        return None
    end = min(end, ADDRESS_LIMIT)
    if end <= start:
        return None
    return start, end


def normalize_ranges(segments: Iterable[Any]) -> List[Range]:
    """Sorted ``(start, end)`` ranges with overlapping and adjacent ones merged.

    Items may be ``(start, end)`` pairs or objects with integer ``start`` and
    ``end`` attributes (such as Binary Ninja segments); anything else, and
    empty or negative ranges, are ignored.  At most MAX_RANGES items are read.
    """
    return _normalize(segments)[0]


def _normalize(segments: Iterable[Any]) -> Tuple[List[Range], bool]:
    """:func:`normalize_ranges` and whether items past the first MAX_RANGES were ignored."""
    collected: List[Range] = []
    truncated = False
    for index, item in enumerate(segments):
        if index >= MAX_RANGES:
            truncated = True
            break
        found = _as_range(item)
        if found is not None:
            collected.append(found)
    collected.sort()
    merged: List[List[int]] = []
    for start, end in collected:
        if merged and start <= merged[-1][1]:
            merged[-1][1] = max(merged[-1][1], end)
        else:
            merged.append([start, end])
    return [(start, end) for start, end in merged], truncated


def overlap_for(pattern: Pattern, unbounded_overlap: int = DEFAULT_UNBOUNDED_OVERLAP) -> Tuple[int, bool]:
    """``(overlap, exact)`` used when scanning for ``pattern``."""
    if pattern.max_length is None:
        return max(1, min(unbounded_overlap, MAX_OVERLAP)), False
    if pattern.max_length > MAX_OVERLAP:
        return MAX_OVERLAP, False
    return pattern.max_length, True


def _add_span(spans: List[Range], start: int, end: int) -> bool:
    """Record ``[start, end)``, joining it to the previous span when they touch; False when the list is full."""
    if spans and spans[-1][1] == start:
        spans[-1] = (spans[-1][0], end)
    elif len(spans) < MAX_UNREADABLE_SPANS:
        spans.append((start, end))
    else:
        return False
    return True


class _Scanner:
    def __init__(
        self,
        read: ReadFunc,
        pattern: Pattern,
        result: ScanResult,
        max_results: int,
        chunk: int,
        cancelled: Optional[CancelFunc],
        progress: Optional[ProgressFunc],
        readable: Optional[List[Range]] = None,
    ) -> None:
        self.read = read
        self.readable = readable
        self.readable_starts = [region[0] for region in readable] if readable is not None else []
        self.pattern = pattern
        self.result = result
        self.max_results = max_results
        self.chunk = chunk
        self.overlap = result.overlap
        # Only an exact (bounded) pattern reads past the overlap: an unbounded match must not reach further.
        self.lookahead = max(0, pattern.lookahead) if result.exact else 0
        self.cancel = cancelled
        self.progress = progress
        self.done = 0
        self.kept = 0  # bytes of the matches kept so far (Match.matched_bytes)
        self.shortened = False  # True once matches keep only SHORT_KEPT bytes
        self.unreadable_tail = -1  # end of the last unreadable span left out of the full list
        self.unmapped_tail = -1  # end of the last unmapped span left out of the full list

    # -- callbacks -----------------------------------------------------
    def stop_requested(self) -> bool:
        if self.cancel is None:
            return False
        try:
            stop = bool(self.cancel())
        except Exception:
            stop = True  # a broken callback must not leave a scan running unattended
        if stop:
            self.result.cancelled = True
        return stop

    def advance(self, count: int) -> None:
        self.done += count
        self.result.bytes_scanned = self.done
        if self.progress is not None:
            try:
                self.progress(self.done, self.result.bytes_total)
            except Exception:
                self.progress = None

    def read_once(self, address: int, length: int) -> bytes:
        try:
            data = self.read(address, length)
        except Exception:
            self.result.read_errors += 1
            return b""
        if data is None:
            return b""
        if not isinstance(data, bytes):
            try:
                data = bytes(data)
            except Exception:
                self.result.read_errors += 1
                return b""
        return data[:length]

    def fetch(self, address: int, length: int) -> bytes:
        """Up to ``length`` bytes; keeps reading after short reads that made progress."""
        data = self.read_once(address, length)
        if len(data) >= length or not data:
            return data
        parts = [data]
        got = len(data)
        for _attempt in range(MAX_READ_CALLS):
            piece = self.read_once(address + got, length - got)
            if not piece:
                break
            parts.append(piece)
            got += len(piece)
            if got >= length:
                break
        return b"".join(parts)

    # -- unreadable data -----------------------------------------------
    def can_read(self, address: int) -> bool:
        return len(self.fetch(address, 1)) == 1

    def region(self, address: int) -> Optional[Range]:
        """The known-readable range containing ``address``, else the next one after it (``None`` if none)."""
        assert self.readable is not None
        index = bisect.bisect_right(self.readable_starts, address) - 1
        if index >= 0 and address < self.readable[index][1]:
            return self.readable[index]
        following = index + 1
        return self.readable[following] if following < len(self.readable) else None

    def next_readable(self, position: int, end: int) -> Optional[int]:
        """First readable address in ``(position, end)``, ``end`` if none, ``None`` if cancelled.

        ``position`` is known to be unreadable.  Probes forward with steps
        doubling from 1 byte up to MAX_RESYNC_STEP, then bisects back to the
        first readable address.  A readable run shorter than the current
        step that lies between two unreadable probes is not noticed.
        """
        low = position
        step = 1
        probes = 0
        while True:
            probe = min(low + step, end - 1)
            if probe <= low:
                return end
            if self.can_read(probe):
                break
            if probe == end - 1:
                return end
            low = probe
            step = min(step * 2, MAX_RESYNC_STEP)
            probes += 1
            if probes % 64 == 0 and self.stop_requested():
                return None
        high = probe
        while high - low > 1:
            middle = (low + high) // 2
            if self.can_read(middle):
                high = middle
            else:
                low = middle
        return high

    def skip_unreadable(self, start: int, end: int) -> None:
        self.result.unreadable_bytes += end - start
        if not _add_span(self.result.unreadable, start, end):
            if start != self.unreadable_tail:  # a span touching the last left-out one is part of it
                self.result.unreadable_dropped += 1
            self.unreadable_tail = end

    def skip_unmapped(self, start: int, end: int) -> None:
        self.result.unmapped_bytes += end - start
        if not _add_span(self.result.unmapped, start, end):
            if start != self.unmapped_tail:
                self.result.unmapped_dropped += 1
            self.unmapped_tail = end

    # -- scanning --------------------------------------------------------
    def keep(self, data: bytes, begin: int, finish: int) -> bytes:
        """The bytes of a match to keep: up to MAX_KEPT_BYTES, only SHORT_KEPT once MAX_KEPT_TOTAL are kept."""
        if self.kept >= MAX_KEPT_TOTAL:
            if not self.shortened:
                self.shortened = True
                self.result.notes.append(
                    "After %s of match bytes, only the first %d bytes of each further match were kept."
                    % (short_size(MAX_KEPT_TOTAL), SHORT_KEPT)
                )
            return data[begin : min(finish, begin + SHORT_KEPT)]
        kept = data[begin : min(finish, begin + MAX_KEPT_BYTES)]
        self.kept += len(kept)
        return kept

    def scan_range(self, start: int, end: int) -> bool:
        """Scan one contiguous range; returns False when the whole scan must stop."""
        pattern = self.pattern
        matches = self.result.matches
        position = start
        resume = start  # earliest address where the next match may begin
        while position < end:
            if self.stop_requested():
                return False
            local_start, local_end = start, end
            if self.readable is not None:
                region = self.region(position)
                if region is None or position < region[0]:
                    # a gap between the known-readable ranges: nothing there can be read
                    skip_to = end if region is None else min(end, region[0])
                    self.skip_unmapped(position, skip_to)
                    self.advance(skip_to - position)
                    position = skip_to
                    resume = max(resume, position)
                    continue
                local_start, local_end = max(start, region[0]), min(end, region[1])
            chunk_end = min(position + self.chunk, local_end)
            want_end = min(chunk_end + self.overlap, local_end)
            read_end = min(want_end + self.lookahead, local_end)  # assertions may look past the longest match
            context = min(pattern.lookbehind, position - local_start)
            data = self.fetch(position - context, read_end - position + context)
            if context and len(data) <= context:
                context = 0
                data = self.fetch(position, read_end - position)
            if len(data) <= context:
                skip_to = self.next_readable(position, local_end)
                if skip_to is None:
                    return False
                self.skip_unreadable(position, skip_to)
                self.advance(skip_to - position)
                position = skip_to
                resume = max(resume, position)
                continue
            available_end = position + len(data) - context
            if available_end < want_end:
                # short read: the readable run ends here
                limit = available_end
            else:
                limit = chunk_end
            base = position - context
            found = pattern.iter_matches(
                data,
                max(resume, position) - base,
                limit - base,
                at_start=base == start,
                at_end=base + len(data) == end,
                cancelled=self.stop_requested if self.cancel is not None else None,
            )
            for begin, finish, groups in found:
                matches.append(Match(base + begin, finish - begin, self.keep(data, begin, finish), groups))
                resume = base + (begin + 1 if pattern.overlapping else finish)
                if len(matches) >= self.max_results:
                    # the search stopped right after this match
                    self.result.truncated = True
                    self.advance(min(limit, resume) - position)
                    return False
            if self.result.cancelled:
                return False
            self.advance(limit - position)
            position = limit
            resume = max(resume, position)
        return True


def _warn(result: ScanResult, note: str) -> None:
    """Add ``note`` about left-out data to the notes and the warnings of ``result``."""
    result.notes.append(note)
    result.warnings.append(note)


def scan(
    read: ReadFunc,
    segments: Iterable[Any],
    pattern: Pattern,
    *,
    max_results: int = DEFAULT_MAX_RESULTS,
    chunk_size: int = DEFAULT_CHUNK_SIZE,
    cancelled: Optional[CancelFunc] = None,
    progress: Optional[ProgressFunc] = None,
    unbounded_overlap: int = DEFAULT_UNBOUNDED_OVERLAP,
    readable: Optional[Iterable[Any]] = None,
    overlap_hint: str = "",
) -> ScanResult:
    """Search ``segments`` through ``read(address, length) -> bytes``.

    ``cancelled()`` is polled before every chunk and while a chunk is
    searched; when it returns True the scan stops and the matches found so
    far are returned with ``cancelled=True``.  ``progress(done_bytes,
    total_bytes)`` is called after every chunk.  ``readable`` optionally
    lists the only address ranges that can be read (anything else is
    skipped without reading and recorded in ``unmapped``, not in
    ``unreadable``).  ``overlap_hint`` is appended to the note
    about patterns without a maximum length.  Matches are returned in
    ascending address order.  A pattern with so many unbounded jumps that
    its largest read would need too much memory raises :class:`ParseError`
    before anything is read.
    """
    if not callable(read):
        raise TypeError("read must be callable")
    if not isinstance(pattern, Pattern):
        raise TypeError("pattern must be a compiled Pattern")
    if not _is_int(max_results) or not 1 <= max_results <= MAX_RESULTS_LIMIT:
        raise ValueError("max_results must be an int in 1..%d" % MAX_RESULTS_LIMIT)
    if not _is_int(chunk_size) or not 1 <= chunk_size <= MAX_CHUNK_SIZE:
        raise ValueError("chunk_size must be an int in 1..%d" % MAX_CHUNK_SIZE)
    if not _is_int(unbounded_overlap) or not 1 <= unbounded_overlap <= MAX_OVERLAP:
        raise ValueError("unbounded_overlap must be an int in 1..%d" % MAX_OVERLAP)
    if cancelled is not None and not callable(cancelled):
        raise TypeError("cancelled must be callable or None")
    if progress is not None and not callable(progress):
        raise TypeError("progress must be callable or None")
    if not isinstance(overlap_hint, str):
        raise TypeError("overlap_hint must be a string")
    ranges, ranges_truncated = _normalize(segments)
    known, readable_truncated = (None, False) if readable is None else _normalize(readable)
    overlap, exact = overlap_for(pattern, unbounded_overlap)
    result = ScanResult(ranges=ranges, bytes_total=sum(end - start for start, end in ranges), overlap=overlap, exact=exact,
                        ranges_truncated=ranges_truncated, readable_truncated=readable_truncated)
    chunk = max(chunk_size, overlap)
    if isinstance(pattern.plan, ExactPlan) and ranges:
        # The memory of a pattern with unbounded jumps grows with the bytes searched at once: reject it here, before
        # anything is read, rather than at the first large range (which would lose the matches found before it).
        largest = max(end - start for start, end in ranges)
        if known is not None:
            largest = min(largest, max((end - start for start, end in known), default=0))
        pattern.plan.check_reach(min(largest, chunk + overlap + max(0, pattern.lookahead)))
    if not exact:
        result.notes.append(
            "The pattern has no maximum length: a match is only found if it ends within %s after the end of "
            "the %s block it starts in%s." % (short_size(overlap), short_size(chunk), overlap_hint)
        )
    # A chunk never shrinks below the overlap, so the overlap at most doubles a read (a regex also reads its
    # lookbehind and lookahead context).
    scanner = _Scanner(read, pattern, result, max_results, chunk, cancelled, progress, known)
    for start, end in ranges:
        if not scanner.scan_range(start, end):
            break
    if ranges_truncated:
        _warn(result, "Only the first %d address ranges were searched; at least 1 more range was ignored."
              % MAX_RANGES)
    if readable_truncated:
        _warn(result, "Only the first %d mapped ranges were used; at least 1 more was ignored, so the bytes there "
              "were skipped as unmapped." % MAX_RANGES)
    if result.unmapped_dropped:
        _warn(result, "The list of unmapped spans holds the first %d; at least %d more unmapped span(s) are not "
              "listed (their bytes are counted)." % (MAX_UNREADABLE_SPANS, result.unmapped_dropped))
    if result.unreadable_dropped:
        _warn(result, "The list of unreadable spans holds the first %d; at least %d more unreadable span(s) are not "
              "listed (their bytes are counted)." % (MAX_UNREADABLE_SPANS, result.unreadable_dropped))
    if result.unmapped_bytes:
        result.notes.append(
            "%d byte(s) between the mapped ranges were skipped without reading (nothing is mapped there)."
            % result.unmapped_bytes
        )
    if result.unreadable_bytes:
        result.notes.append(
            "%d byte(s) could not be read (the view returned no data for them) and were skipped."
            % result.unreadable_bytes
        )
    return result


def chunked_scan(
    view_read_func: ReadFunc,
    segments: Iterable[Any],
    pattern: Pattern,
    max_results: int = DEFAULT_MAX_RESULTS,
    *,
    chunk_size: int = DEFAULT_CHUNK_SIZE,
    cancelled: Optional[CancelFunc] = None,
    progress: Optional[ProgressFunc] = None,
    unbounded_overlap: int = DEFAULT_UNBOUNDED_OVERLAP,
    readable: Optional[Iterable[Any]] = None,
) -> List[Match]:
    """The matches of :func:`scan` (see there for the parameters)."""
    return scan(
        view_read_func,
        segments,
        pattern,
        max_results=max_results,
        chunk_size=chunk_size,
        cancelled=cancelled,
        progress=progress,
        unbounded_overlap=unbounded_overlap,
        readable=readable,
    ).matches
