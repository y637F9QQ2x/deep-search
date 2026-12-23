"""Matching many fixed byte strings of one length through their XOR-delta stream.

The single-byte XOR forms of a text string (``secret`` XORed with every key
from 1 to 255) compile to an alternation of up to 255 fixed byte strings of
the same length.  The regex tries every one of them at every position, which
makes such a search about a thousand times slower than a plain one.

**Deltas.**  The delta of a byte string ``s`` is ``s[i] ^ s[i + 1]`` for each
pair of neighbours.  XORing every byte with the same key leaves the delta
unchanged, so all the XOR forms of one text share one delta.  In general, a
fixed string ``o`` of length ``n`` matches the data at ``p`` exactly when

* the delta of ``data[p : p + n]`` equals the delta of ``o``, and
* ``data[p] == o[0]``

(the first byte fixes the others through the deltas).  The alternatives are
grouped by their delta; each group keeps the set of first bytes its members
start with.  A search finds every occurrence of each group's delta in the
delta of the data (``bytes.find``) and keeps those whose first byte is in the
group's set.  This is an equivalence, not a heuristic, so it reports exactly
the positions where the regex alternation matches; and since every
alternative has the same length, the match there always ends ``n`` bytes
later, whichever alternative the regex would try first.

**Windows.**  The delta of a window of the data is one big-integer
shift-and-XOR (``x ^ (x >> 8)`` over the bytes read as a big-endian
integer).  The data is searched in windows of start positions, so no single
C-level call covers a large buffer and the cancel callback is polled between
windows and between candidate positions.
"""

from __future__ import annotations

from typing import Dict, Iterator, List, Optional, Sequence, Tuple

from .elements import Alternation, ByteMatch, Element
from .exact import CancelFunc, _Poller

MIN_OPTIONS = 8  # fewer alternatives are left to the regex, which handles them quickly
MAX_DELTAS = 8  # alternatives with more distinct deltas than this are left to the other engines
MIN_LENGTH = 2  # a one-byte string has no delta
WINDOW = 1 << 20  # start positions searched per window
POLL_CANDIDATES = 4096  # candidate positions between two polls of the cancel callback


def _fixed_bytes(option: Sequence[Element]) -> Optional[bytes]:
    """The bytes ``option`` matches when it is a run of exact single bytes, else ``None``."""
    values = []
    for element in option:
        if not isinstance(element, ByteMatch) or not element.is_exact:
            return None
        values.append(element.value)
    return bytes(values)


def delta_of(data: bytes) -> bytes:
    """``data[i] ^ data[i + 1]`` for every pair of neighbouring bytes (one byte shorter than ``data``)."""
    if len(data) < 2:
        return b""
    value = int.from_bytes(data, "big")
    return (value ^ (value >> 8)).to_bytes(len(data), "big")[1:]


class DeltaPlan:
    """An alternation of fixed byte strings of one length, matched through its deltas (see the module notes)."""

    def __init__(self, length: int, groups: Sequence[Tuple[bytes, bytes]]) -> None:
        self.length = length
        # (delta, table): table[b] is 1 when an alternative with this delta starts with byte b
        self.groups: Tuple[Tuple[bytes, bytes], ...] = tuple(groups)

    @classmethod
    def build(cls, elements: Sequence[Element]) -> Optional["DeltaPlan"]:
        """The plan for ``elements``, or ``None`` when they are not such an alternation."""
        if len(elements) != 1 or not isinstance(elements[0], Alternation):
            return None
        options = elements[0].options
        if len(options) < MIN_OPTIONS:
            return None
        strings = []
        for option in options:
            data = _fixed_bytes(option)
            if data is None:
                return None
            strings.append(data)
        length = len(strings[0])
        if length < MIN_LENGTH or any(len(data) != length for data in strings):
            return None
        firsts: Dict[bytes, bytearray] = {}
        for data in strings:
            table = firsts.get(delta_of(data))
            if table is None:
                if len(firsts) >= MAX_DELTAS:
                    return None
                table = firsts[delta_of(data)] = bytearray(256)
            table[data[0]] = 1
        return cls(length, [(delta, bytes(table)) for delta, table in firsts.items()])

    def matches(self, data: bytes, start: int, stop: int, overlapping: bool,
                cancelled: Optional[CancelFunc]) -> Iterator[Tuple[int, int]]:
        """``(begin, end)`` of the matches beginning in ``[start, stop)``, as the backtracking regex reports them.

        Non-overlapping mode resumes at the end of each match, overlapping
        mode one byte after its start.  Raises :class:`exact.Cancelled` when
        ``cancelled()`` returns True (or fails).
        """
        poller = _Poller(cancelled)
        length = self.length
        stop = min(stop, len(data) - length + 1)  # a match ends inside the data
        position = max(0, start)
        resume = position
        while position < stop:
            poller.poll()
            window_end = min(stop, position + WINDOW)
            region = data[position : window_end + length - 1]
            delta = delta_of(region)
            limit = window_end - position + length - 2  # a delta found must start before window_end
            found: List[int] = []
            seen = 0
            for pattern_delta, table in self.groups:
                accept: Optional[bytes] = None  # accept[i] is 1 when region[i] is a first byte of this group
                local = delta.find(pattern_delta, 0, limit)
                while local >= 0:
                    seen += 1
                    if seen % POLL_CANDIDATES == 0:
                        poller.poll()
                    if table[region[local]]:
                        found.append(local)
                        local = delta.find(pattern_delta, local + 1, limit)
                        continue
                    # Rejected: no start before the next accepted first byte can match, so
                    # jump there (one C-level find) instead of visiting every rejected hit,
                    # which a long run of one byte (a zero delta) would make one per byte.
                    if accept is None:
                        accept = bytes(region).translate(table)
                    local = accept.find(1, local + 1, limit)
                    if local >= 0:
                        local = delta.find(pattern_delta, local, limit)
            if len(self.groups) > 1:
                found = sorted(set(found))
            for local in found:
                begin = position + local
                if begin < resume:
                    continue
                poller.match()
                yield begin, begin + length
                resume = begin + 1 if overlapping else begin + length
            position = window_end
