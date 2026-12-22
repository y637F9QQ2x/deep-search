"""Exact linear-time matching of element patterns that a backtracking regex handles badly.

A backtracking regex explores every way through a pattern at every start
position.  For a variable jump nested inside an alternation
(``( 01 [0-200] ( 01 [0-200] 02 | 03 ) | 03 )``), or for a run of
alternations whose alternatives can match the same bytes, the number of
ways grows with the product of the choices, so the search takes hours
per megabyte and cannot be interrupted.  This module finds the same
matches without backtracking.

**Bit sets.**  For one buffer of ``n`` bytes, a set of positions
``0..n`` is a Python ``int`` in which position ``i`` is byte ``i``
(value 0 or 1, little endian).  Shifting right by 8 bits moves every
position down by one, and ``&``, ``|`` and shifts run over the whole
buffer at C speed.  The set of positions where a single byte element
matches is ``int.from_bytes(data.translate(table), "little")``.

**Viability.**  ``viable(p)`` is the set of positions from which the
rest of the pattern, starting at program point ``p``, can still match.
It is computed backwards over the pattern, once per buffer:

* the end of the pattern is viable everywhere (``0..n``),
* a fixed-length run of ``L`` bytes: ``mask & (viable(next) >> 8L)``,
  where ``mask`` holds the positions where the run's bytes match,
* a jump ``[lo-hi]``: the positions ``i`` with a viable
  ``i + lo .. i + hi`` (a sliding OR built from ``log2(hi - lo)``
  shifts; for an unbounded jump, everything up to the last viable
  position minus ``lo``),
* an alternation: the union of its alternatives, each computed with the
  viability after the alternation as its end.

The viable positions of the whole pattern are exactly the positions
where a match starts.

**Preferred end.**  The regex reports, for its leftmost start, the first
successful path in its search order: alternatives from left to right,
jumps from the shortest.  A path is successful exactly when every point
on it is viable, so walking forward from the start and taking, at each
choice, the first alternative (or the shortest jump) whose continuation
is viable reproduces that path.  The walk reads the viability of the
choice points from arrays kept by the backward pass, so it costs one
step per element of the path.

The work per buffer is a few big-integer operations per element of the
pattern, linear in the buffer size, and the cancel callback is polled
between them.
"""

from __future__ import annotations

from typing import Any, Callable, Dict, Iterator, List, Optional, Sequence, Tuple

from .elements import Alternation, ByteMatch, Element, Jump, length_bounds
from .errors import ParseError

CancelFunc = Callable[[], bool]

OPTION_GROUP = 255  # alternatives whose first viable one a single choice array can name (1..255)
WINDOW_MEMORY = 1 << 25  # bytes of choice arrays aimed at per window of start positions
MAX_MEMORY = 1 << 29  # the most choice-array memory a pattern may need for one window
MIN_WINDOW = 1 << 12  # start positions searched per window at least
MAX_UNBOUNDED_JUMPS = 64  # unbounded top-level jumps of a pattern matched exactly (one array each)
MAX_OPEN_SLOTS = 64  # choice arrays of a stretch without a maximum length (only through the API)
POLL_WORK = 1 << 20  # bytes of big-integer work between two polls of the cancel callback
POLL_MATCHES = 4096  # matches between two polls of the cancel callback
MASK_CACHE = 16  # byte-class masks kept per buffer

# node kinds of a compiled sequence
_FIXED = 0  # (_FIXED, length, mask tree or None)
_JUMP = 1  # (_JUMP, low, high or None, slot)
_CHOICE = 2  # (_CHOICE, options, ((first option, option count, slot), ...))

# mask tree kinds
_BYTES = 0  # (_BYTES, translate table)
_SEQUENCE = 1  # (_SEQUENCE, ((offset, tree), ...))
_UNION = 2  # (_UNION, (tree, ...))


class Cancelled(Exception):
    """Raised inside a search when the cancel callback asks to stop."""


def _merge_tables(trees: Sequence[Any]) -> Any:
    """One byte-table tree for alternatives that are each a single byte table."""
    merged = bytearray(256)
    for tree in trees:
        for value, accepted in enumerate(tree[1]):
            if accepted:
                merged[value] = 1
    return (_BYTES, bytes(merged))


def _fixed_mask(elements: Sequence[Element]) -> Any:
    """Mask tree of a fixed-length element sequence, or ``None`` when every byte is accepted."""
    parts: List[Tuple[int, Any]] = []
    offset = 0
    for element in elements:
        if isinstance(element, ByteMatch):
            if not element.is_wildcard:
                parts.append((offset, (_BYTES, element.table())))
            offset += 1
        elif isinstance(element, Jump):
            offset += element.low  # fixed: low == high
        else:
            options = [_fixed_mask(option) for option in element.options]
            if all(tree is not None for tree in options):
                if all(tree[0] == _BYTES for tree in options):
                    parts.append((offset, _merge_tables(options)))
                else:
                    parts.append((offset, (_UNION, tuple(options))))
            offset += length_bounds(element.options[0])[0]
    if not parts:
        return None
    if len(parts) == 1 and parts[0][0] == 0:
        return parts[0][1]
    return (_SEQUENCE, tuple(parts))


def _is_fixed(element: Element) -> bool:
    low, high = length_bounds((element,))
    return low == high


class ExactPlan:
    """A pattern compiled for :meth:`matches` (see the module documentation).

    A pattern with a maximum length is searched in windows of start
    positions; each window computes the viability over the window plus the
    maximum length and keeps the choice arrays for the walks.  The window
    shrinks as the number of choices grows, so the arrays stay near
    WINDOW_MEMORY bytes, but it covers at least the maximum length while the
    arrays fit MAX_MEMORY (a pattern that would need more than MAX_MEMORY
    even with the smallest window is rejected).

    A pattern with unbounded top-level jumps (``[-]``, ``[N-]``) is split at
    them into stretches.  The backward pass over the buffer keeps only the
    viability after each unbounded jump; the walk recomputes the choice
    arrays of a stretch over the bytes that stretch can span.  A buffer for
    which those kept arrays would exceed MAX_MEMORY is rejected.
    """

    def __init__(self, elements: Sequence[Element]) -> None:
        elements = tuple(elements)
        if not elements:
            raise ParseError("empty pattern")
        self.slots = 0
        self.min_length, self.max_length = length_bounds(elements)
        groups: List[List[Element]] = [[]]
        lows = [0]
        for element in elements:
            if isinstance(element, Jump) and element.high is None:
                groups.append([])
                lows.append(element.low)
            else:
                groups[-1].append(element)
        stretches = []
        for items in groups:
            before = self.slots
            stretches.append(self._sequence(tuple(items)))
            if length_bounds(items)[1] is None and self.slots - before > MAX_OPEN_SLOTS:
                raise ParseError("the pattern has too many alternatives around an unbounded jump inside an "
                                 "alternation to be matched exactly (%d; at most %d)"
                                 % (self.slots - before, MAX_OPEN_SLOTS))
        self.stretches: Tuple[Tuple[Any, ...], ...] = tuple(stretches)
        self.lows: Tuple[int, ...] = tuple(lows)
        self.highs: Tuple[Optional[int], ...] = tuple(length_bounds(items)[1] for items in groups)
        self.fixed: Tuple[Optional[int], ...] = tuple(
            sum(node[1] for node in nodes) if all(node[0] == _FIXED for node in nodes) else None
            for nodes in self.stretches
        )
        self.window = 0
        if self.max_length is None:
            if len(lows) - 1 > MAX_UNBOUNDED_JUMPS:
                raise ParseError("the pattern has too many unbounded jumps to be matched exactly together with its "
                                 "jumps inside alternations (%d; at most %d)" % (len(lows) - 1, MAX_UNBOUNDED_JUMPS))
            return
        if (self.slots + 1) * (self.max_length + MIN_WINDOW + 1) > MAX_MEMORY:
            raise ParseError("the pattern is too long and has too many choices to be matched exactly "
                             "(%d choices over up to %d bytes)" % (self.slots, self.max_length))
        # Near WINDOW_MEMORY of arrays per window; for a long pattern the window still reaches its maximum
        # length while the arrays and the cached masks fit MAX_MEMORY, so a buffer is not read again and again.
        self.window = max(MIN_WINDOW, WINDOW_MEMORY // (self.slots + 1) - self.max_length,
                          min(self.max_length, MAX_MEMORY // (self.slots + 1 + MASK_CACHE) - self.max_length))

    # -- compilation ---------------------------------------------------------
    def _slot(self) -> int:
        self.slots += 1
        return self.slots - 1

    def _sequence(self, elements: Sequence[Element]) -> Tuple[Any, ...]:
        nodes: List[Any] = []
        run: List[Element] = []

        def flush() -> None:
            if run:
                length = length_bounds(run)[0]
                if length:
                    nodes.append((_FIXED, length, _fixed_mask(run)))
                run.clear()

        for element in elements:
            if _is_fixed(element):
                run.append(element)
                continue
            flush()
            if isinstance(element, Jump):
                nodes.append((_JUMP, element.low, element.high, self._slot()))
            else:
                assert isinstance(element, Alternation)
                options = tuple(self._sequence(option) for option in element.options)
                groups = tuple(
                    (first, min(OPTION_GROUP, len(options) - first), self._slot())
                    for first in range(0, len(options), OPTION_GROUP)
                )
                nodes.append((_CHOICE, options, groups))
        flush()
        return tuple(nodes)

    # -- searching ---------------------------------------------------------
    def matches(self, data: bytes, start: int, stop: int, overlapping: bool,
                cancelled: Optional[CancelFunc]) -> Iterator[Tuple[int, int]]:
        """``(begin, end)`` of the matches beginning in ``[start, stop)``, as the backtracking regex reports them.

        Non-overlapping mode resumes at the end of each match, overlapping
        mode one byte after its start.  Raises :class:`Cancelled` when
        ``cancelled()`` returns True (or fails).
        """
        poller = _Poller(cancelled)
        if self.max_length is None:
            yield from self._open_matches(data, start, stop, overlapping, poller)
            return
        size = len(data)
        root = self.stretches[0]
        position = start
        while position < stop:
            window_end = min(stop, position + self.window)
            run = _Run(data[position : min(size, window_end + self.max_length)], poller, True)
            starts = run.array(run.viable(root, run.everywhere()))
            run.release()
            limit = window_end - position
            local = 0
            while local < limit:
                begin = starts.find(1, local, limit)
                if begin < 0:
                    break
                end = run.walk(root, begin)
                poller.match()
                yield position + begin, position + end
                local = begin + 1 if overlapping else max(end, begin + 1)
            position = max(window_end, position + local)

    def check_reach(self, size: int) -> None:
        """Raise :class:`ParseError` when searching ``size`` bytes at once would need more than MAX_MEMORY.

        Only a pattern with unbounded top-level jumps depends on the size (one
        array of the searched region's size is kept after every unbounded
        jump); a scan calls this with its largest read before reading
        anything, so the search fails at the start instead of part-way.
        """
        count = len(self.stretches)
        if self.max_length is None and (count - 1) * (max(0, size) + 1) > MAX_MEMORY:
            raise ParseError("the pattern has too many unbounded jumps for the reach setting (%d jumps over %d bytes "
                             "at once); lower deep_search.unboundedOverlapKiB or use fewer [-] jumps"
                             % (count - 1, size))

    def _open_matches(self, data: bytes, start: int, stop: int, overlapping: bool,
                      poller: "_Poller") -> Iterator[Tuple[int, int]]:
        count = len(self.stretches)
        self.check_reach(len(data) - start)
        region = data[start:]
        run = _Run(region, poller, False)
        viable = run.everywhere()
        after: List[bytes] = [b""] * count
        lasts = [-1] * count
        for index in range(count - 1, -1, -1):
            viable = run.viable(self.stretches[index], viable)
            if index:
                after[index] = run.array(viable)
                lasts[index] = _last(viable)
                viable = run.jump(viable, self.lows[index], None)
        starts = run.array(viable)
        run.release()
        del viable
        limit = stop - start
        local = 0
        while local < limit:
            begin = starts.find(1, local, limit)
            if begin < 0:
                break
            end = self._open_end(region, begin, after, lasts, poller)
            poller.match()
            yield start + begin, start + end
            local = begin + 1 if overlapping else max(end, begin + 1)

    def _open_end(self, region: bytes, begin: int, after: List[bytes], lasts: List[int], poller: "_Poller") -> int:
        """Walk of a pattern with unbounded top-level jumps, stretch by stretch."""
        size = len(region)
        final = len(self.stretches) - 1
        position = begin
        for index, nodes in enumerate(self.stretches):
            if index:
                position = after[index].find(1, position + self.lows[index])
                if position < 0:  # pragma: no cover - the start was checked to be viable
                    raise AssertionError("no viable jump length")
            fixed = self.fixed[index]
            if fixed is not None:
                position += fixed
                continue
            high = self.highs[index]
            local = region[position : size if high is None else min(size, position + high)]
            reach = len(local) if index == final else min(len(local), lasts[index + 1] - self.lows[index + 1] - position)
            run = _Run(local, poller, True)
            run.viable(nodes, run.ones(reach + 1))
            run.release()
            position += run.walk(nodes, 0)
        return position


def _last(value: int) -> int:
    """The highest position in the set ``value`` (-1 when it is empty)."""
    return (value.bit_length() - 1) // 8 if value else -1


class _Poller:
    """Polls the cancel callback after enough work or matches."""

    __slots__ = ("cancelled", "work", "found")

    def __init__(self, cancelled: Optional[CancelFunc]) -> None:
        self.cancelled = cancelled
        self.work = 0
        self.found = 0

    def poll(self) -> None:
        if self.cancelled is None:
            return
        try:
            stop = bool(self.cancelled())
        except Exception:
            stop = True
        if stop:
            raise Cancelled()

    def add(self, amount: int) -> None:
        self.work += amount
        if self.work >= POLL_WORK:
            self.work = 0
            self.poll()

    def match(self) -> None:
        self.found += 1
        if self.found % POLL_MATCHES == 0:
            self.poll()


class _Run:
    """The viability sets (and, with ``store``, the choice arrays) of one plan over one buffer."""

    def __init__(self, data: bytes, poller: _Poller, store: bool) -> None:
        self.data = data
        self.size = len(data)
        self.poller = poller
        self.store = store
        self.masks: Dict[bytes, int] = {}
        self.arrays: Dict[int, bytes] = {}

    # -- sets --------------------------------------------------------------------
    @staticmethod
    def ones(count: int) -> int:
        """The positions ``0 .. count - 1``."""
        return int.from_bytes(b"\x01" * count, "little") if count > 0 else 0

    def everywhere(self) -> int:
        return self.ones(self.size + 1)

    def array(self, value: int) -> bytes:
        return value.to_bytes(self.size + 1, "little")

    def release(self) -> None:
        self.masks = {}

    def _work(self) -> None:
        self.poller.add(self.size + 1)

    def _byte_mask(self, table: bytes) -> int:
        mask = self.masks.get(table)
        if mask is None:
            self._work()
            mask = int.from_bytes(self.data.translate(table), "little")
            if len(self.masks) >= MASK_CACHE:
                self.masks.pop(next(iter(self.masks)))
            self.masks[table] = mask
        return mask

    def _mask(self, tree: Any) -> int:
        kind = tree[0]
        if kind == _BYTES:
            return self._byte_mask(tree[1])
        if kind == _SEQUENCE:
            result = -1
            for offset, part in tree[1]:
                self._work()
                result &= self._mask(part) >> (8 * offset)
                if not result:
                    break
            return result
        result = 0
        for part in tree[1]:
            self._work()
            result |= self._mask(part)
        return result

    # -- backward pass -------------------------------------------------------
    def viable(self, sequence: Tuple[Any, ...], after: int) -> int:
        """Positions from which ``sequence`` followed by a position in ``after`` matches."""
        viable = after
        for node in reversed(sequence):
            self._work()
            kind = node[0]
            if kind == _FIXED:
                viable >>= 8 * node[1]
                if viable and node[2] is not None:
                    viable &= self._mask(node[2])
            elif kind == _JUMP:
                if self.store:
                    self.arrays[node[3]] = self.array(viable)
                viable = self.jump(viable, node[1], node[2])
            else:
                # One alternative's set at a time, folded into the choice array of its group and the union, so
                # only a few buffer-sized sets are alive however many alternatives there are.  Each set depends
                # only on its alternative and on ``viable``, and the groups are disjoint, so the arrays and the
                # union are the same as when every set is computed first.
                union = 0
                for first, count, slot in node[2]:
                    choice = 0
                    for index in range(first + count - 1, first - 1, -1):
                        option = self.viable(node[1][index], viable)
                        if option:
                            union |= option
                            if self.store:
                                self._work()
                                choice = (choice & ~(option * 0xFF)) | (option * (index - first + 1))
                    if self.store:
                        self.arrays[slot] = self.array(choice)
                viable = union
        return viable

    def jump(self, viable: int, low: int, high: Optional[int]) -> int:
        """Positions ``i`` with a position of ``viable`` in ``i + low .. i + high`` (no upper limit for ``None``)."""
        if not viable:
            return 0
        if high is None:
            return self.ones(_last(viable) - low + 1)
        width = high - low + 1
        covered = 1
        spread = viable
        while covered * 2 <= width:
            self._work()
            spread |= spread >> (8 * covered)
            covered *= 2
        if covered < width:
            spread |= spread >> (8 * (width - covered))
        return spread >> (8 * low)

    # -- forward walk ----------------------------------------------------------
    def walk(self, sequence: Tuple[Any, ...], begin: int) -> int:
        """End of the path the backtracking regex takes through ``sequence`` from the viable position ``begin``."""
        position = begin
        arrays = self.arrays
        pending: List[Tuple[Tuple[Any, ...], int]] = []
        index = 0
        while True:
            if index == len(sequence):
                if not pending:
                    return position
                sequence, index = pending.pop()
                continue
            node = sequence[index]
            index += 1
            kind = node[0]
            if kind == _FIXED:
                position += node[1]
            elif kind == _JUMP:
                array = arrays[node[3]]
                end = len(array) if node[2] is None else position + node[2] + 1
                position = array.find(1, position + node[1], end)
                if position < 0:  # pragma: no cover - the start was checked to be viable
                    raise AssertionError("no viable jump length")
            else:
                chosen = -1
                for first, _count, slot in node[2]:
                    value = arrays[slot][position]
                    if value:
                        chosen = first + value - 1
                        break
                if chosen < 0:  # pragma: no cover - the start was checked to be viable
                    raise AssertionError("no viable alternative")
                pending.append((sequence, index))
                sequence, index = node[1][chosen], 0


def has_nested_variable_jump(elements: Sequence[Element], inside: bool = False) -> bool:
    """True when a jump of variable length lies inside an alternation."""
    for element in elements:
        if isinstance(element, Jump):
            if inside and element.low != element.high:
                return True
        elif isinstance(element, Alternation):
            if any(has_nested_variable_jump(option, True) for option in element.options):
                return True
    return False


def _deterministic(alternation: Alternation) -> bool:
    """True when at most one alternative can match at a position, so a regex never retries the others."""
    options = alternation.options
    if all(len(option) == 1 and isinstance(option[0], ByteMatch) for option in options):
        return True  # compiled to one character class
    literals = []
    for option in options:
        if not all(isinstance(element, ByteMatch) and element.is_exact for element in option):
            return False
        literals.append(bytes(element.value for element in option))
    literals.sort()
    # in sorted order a string that has a prefix among the others directly follows one that is its prefix
    return all(not following.startswith(previous) for previous, following in zip(literals, literals[1:]))


def element_count(elements: Sequence[Element]) -> int:
    """Number of elements, counting those inside alternations."""
    total = 0
    for element in elements:
        total += 1
        if isinstance(element, Alternation):
            total += sum(element_count(option) for option in element.options)
    return total


def backtrack_bound(elements: Sequence[Element], follow: int = 1, cap: int = 1 << 40) -> int:
    """An upper bound of the steps a backtracking regex spends on ``elements`` at one start position.

    ``follow`` is the bound for whatever comes after.  A jump of ``k``
    possible lengths retries what follows ``k`` times; an alternation whose
    alternatives can overlap retries it once per alternative.  The result is
    capped at ``cap``.
    """
    work = follow
    for element in reversed(elements):
        if isinstance(element, ByteMatch):
            work += 1
        elif isinstance(element, Jump):
            if element.high is None:
                return cap
            work = work * (element.high - element.low + 1) + 1
        elif _deterministic(element):
            work += element_count((element,))
        else:
            work = sum(backtrack_bound(option, work, cap) for option in element.options)
        if work >= cap:
            return cap
    return work
