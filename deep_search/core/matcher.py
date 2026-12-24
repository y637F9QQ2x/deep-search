"""Compiled patterns and their matches.

Hex, YARA-hex and string patterns are compiled from their elements into a
bytes regular expression built only from ``\\xNN`` escapes:

* an exact byte becomes ``\\x4d``,
* ``??`` becomes ``.`` (a run of them ``.{n}``; every pattern uses ``re.DOTALL``),
* masks and ``~`` negations become character classes such as
  ``[\\x40-\\x4f]``, ``[\\x0d\\x1d...\\xfd]`` or ``[^\\x00]``,
* a jump ``[N-M]`` becomes ``.{N,M}?`` (the non-greedy form of ``.{N,M}``),
  so a jump spans as few bytes as possible,
* an alternation becomes a non-capturing group ``(?:...|...)``.

That regex is the reference for what a pattern matches, but it is only
used to search when its backtracking is bounded.  Four engines exist:

* **regex** - for patterns without variable jumps whose alternations cannot
  make the regex retry much (:func:`exact.backtrack_bound`); every search
  call covers a window of start positions, so cancelling is polled often.
* **join** (:class:`_JoinPlan`) - for variable jumps at the top level only
  (``01 [-] 02``, which the regex would search in quadratic time): the
  pattern is split at those jumps into jump-free segments, each segment is
  found with its own regex, and the segments are joined through memoized
  "next viable position" queries.  That is linear in the number of
  segment hits.
* **exact** (:class:`exact.ExactPlan`) - for everything else: a variable
  jump inside an alternation (``( 01 [0-200] 02 | 03 )``, exponential in
  the nesting depth for the regex), alternations whose retries multiply,
  and top-level jumps the join cannot take.  Big-integer bit sets give the
  viable start positions in time linear in the data.
* **delta** (:class:`delta.DeltaPlan`) - for an alternation of many fixed
  byte strings of one length that share few XOR deltas (the single-byte
  XOR forms of a text string): one substring search per distinct delta
  over the delta of the data finds every alternative at once.

All four report exactly the matches the regex would (same starts, same
ends: the shortest jumps and the leftmost alternatives win).
"""

from __future__ import annotations

import functools
import re
import threading
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, Iterator, List, Optional, Sequence, Tuple, Union

from .delta import DeltaPlan
from .elements import Alternation, ByteMatch, Element, Jump, length_bounds
from .errors import CompileCancelled, ParseError
from .exact import Cancelled as _Cancelled
from .exact import ExactPlan, backtrack_bound, element_count, has_nested_variable_jump

MAX_KEPT_BYTES = 4096  # bytes of each match kept in Match.matched_bytes
MAX_GROUPS = 16  # capture groups of a regex kept per match
MAX_JOIN_SEGMENTS = 128  # more top-level jump segments than this fall back to the plain regex
CANCEL_INTERVAL = 4096  # work steps between two polls of the cancel callback
SEARCH_WINDOW = 1 << 16  # start positions one regex search call covers (patterns with a maximum length)
BACKTRACK_FACTOR = 4  # the regex is used while its retries per start stay below this many steps per element
BACKTRACK_SLACK = 256  # ... plus this many
COMPILE_POLL_SECONDS = 0.05  # how often a cancellable compile_regex polls the cancel callback

BytesLike = Union[bytes, bytearray, memoryview]
CancelFunc = Callable[[], bool]
GroupSpan = Optional[Tuple[int, int]]


@dataclass(frozen=True)
class Match:
    """A match at ``offset``; ``matched_bytes`` keeps at most MAX_KEPT_BYTES of it.

    ``groups`` holds the span of each capture group of a regular expression
    (relative to ``offset``; ``None`` for a group that did not take part).
    """

    offset: int
    length: int
    matched_bytes: bytes
    groups: Tuple[GroupSpan, ...] = ()

    @property
    def end(self) -> int:
        return self.offset + self.length

    @property
    def complete(self) -> bool:
        """True when ``matched_bytes`` holds the whole match."""
        return len(self.matched_bytes) == self.length


# --------------------------------------------------------------------------
# element -> regex compilation
# --------------------------------------------------------------------------
def _escape(value: int) -> bytes:
    return b"\\x%02x" % value


def _class_body(values: Sequence[int]) -> bytes:
    """Ranges of consecutive values as a character-class body (``\\x40-\\x4f``)."""
    parts = []
    index = 0
    count = len(values)
    while index < count:
        start = values[index]
        end = start
        while index + 1 < count and values[index + 1] == end + 1:
            index += 1
            end = values[index]
        if end - start >= 2:
            parts.append(_escape(start) + b"-" + _escape(end))
        else:
            parts.extend(_escape(value) for value in range(start, end + 1))
        index += 1
    return b"".join(parts)


def byte_class(values: Sequence[int]) -> bytes:
    """The shortest regex matching exactly one byte from ``values``."""
    accepted = tuple(sorted({value for value in values if isinstance(value, int) and 0 <= value <= 0xFF}))
    if not accepted:
        raise ParseError("empty byte set")
    return _byte_class(accepted)


@functools.lru_cache(maxsize=4096)
def _byte_class(accepted: Tuple[int, ...]) -> bytes:
    """:func:`byte_class` of a sorted, non-empty tuple of byte values (memoised: a long text
    string with ignore case and XOR repeats the same few hundred classes hundreds of thousands
    of times)."""
    if len(accepted) == 256:
        return b"."
    if len(accepted) == 1:
        return _escape(accepted[0])
    positive = _class_body(accepted)
    rejected = sorted(set(range(256)) - set(accepted))
    negative = _class_body(rejected)
    if len(negative) < len(positive):
        return b"[^" + negative + b"]"
    return b"[" + positive + b"]"


def _jump_regex(jump: Jump) -> bytes:
    if jump.high is None:
        return b".*?" if jump.low == 0 else b".{%d,}?" % jump.low
    if jump.low == jump.high:
        return b"" if jump.low == 0 else b".{%d}" % jump.low
    return b".{%d,%d}?" % (jump.low, jump.high)


def _alternation_regex(alternation: Alternation) -> bytes:
    options = alternation.options
    if all(len(option) == 1 and isinstance(option[0], ByteMatch) for option in options):
        # every alternative is one byte long, so their order cannot matter
        values = set()
        for option in options:
            element = option[0]
            assert isinstance(element, ByteMatch)
            values.update(element.accepted())
        return byte_class(sorted(values))
    return b"(?:" + b"|".join(compile_elements(option) for option in options) + b")"


def compile_elements(elements: Sequence[Element]) -> bytes:
    """Regex source (bytes) for a sequence of elements."""
    parts: List[bytes] = []
    wildcards = 0
    for element in elements:
        if isinstance(element, ByteMatch) and element.is_wildcard:
            wildcards += 1
            continue
        if wildcards:
            parts.append(b"." if wildcards == 1 else b".{%d}" % wildcards)
            wildcards = 0
        if isinstance(element, ByteMatch):
            parts.append(byte_class(element.accepted()))
        elif isinstance(element, Jump):
            parts.append(_jump_regex(element))
        elif isinstance(element, Alternation):
            parts.append(_alternation_regex(element))
        else:
            raise ParseError("invalid pattern element: %r" % (element,))
    if wildcards:
        parts.append(b"." if wildcards == 1 else b".{%d}" % wildcards)
    return b"".join(parts)


def check_cancelled(cancelled: Optional[CancelFunc]) -> None:
    """Raise :class:`CompileCancelled` when ``cancelled()`` asks to stop; a callback that fails counts as a request."""
    if cancelled is None:
        return
    try:
        stop = bool(cancelled())
    except Exception:
        stop = True  # a broken callback must not leave a compile running unattended
    if stop:
        raise CompileCancelled("cancelled while the pattern was compiled")


def compile_regex(source: bytes, flags: int, cancelled: Optional[CancelFunc] = None) -> "re.Pattern[bytes]":
    """``re.compile`` that reports every failure as :class:`ParseError`.

    With a ``cancelled`` callback the compile runs on a helper thread while
    the caller polls ``cancelled()`` every COMPILE_POLL_SECONDS: ``re.compile``
    cannot be interrupted, and the regex of a long text string with XOR
    keys takes seconds to compile.  On a cancel :class:`CompileCancelled`
    is raised at once; the helper finishes on its own and its result is
    dropped.  The regex returned is the same either way.
    """
    if cancelled is None:
        return _compile_regex(source, flags)
    check_cancelled(cancelled)
    outcome: List[Any] = []
    done = threading.Event()

    def work() -> None:
        try:
            outcome.append((True, _compile_regex(source, flags)))
        except BaseException as exc:  # handed to the waiting caller
            outcome.append((False, exc))
        finally:
            done.set()

    try:
        threading.Thread(target=work, name="deep-search regex compile", daemon=True).start()
    except RuntimeError:  # no thread can be started: compile here, without polling
        return _compile_regex(source, flags)
    while not done.wait(COMPILE_POLL_SECONDS):
        check_cancelled(cancelled)
    finished, value = outcome[0]
    if not finished:
        raise value
    return value


def _compile_regex(source: bytes, flags: int) -> "re.Pattern[bytes]":
    try:
        return re.compile(source, flags)
    except re.error as exc:
        message = getattr(exc, "msg", None) or str(exc)
        raise ParseError("invalid regular expression: %s" % message, getattr(exc, "pos", None)) from None
    except (OverflowError, RecursionError, MemoryError, ValueError, TypeError, IndexError, AssertionError) as exc:
        raise ParseError("regular expression rejected: %s" % (exc or type(exc).__name__)) from None


def first_bytes(elements: Sequence[Element]) -> frozenset:
    """Every byte value a match of ``elements`` can start with (all 256 if unknown)."""
    if not elements:
        return frozenset(range(256))
    element = elements[0]
    if isinstance(element, ByteMatch):
        return frozenset(element.accepted())
    if isinstance(element, Alternation):
        result: set = set()
        for option in element.options:
            result |= first_bytes(option)
        return frozenset(result)
    return frozenset(range(256))  # a leading jump: anything


# --------------------------------------------------------------------------
# linear-time matching of patterns with top-level jumps
# --------------------------------------------------------------------------
class _Program:
    """Preference-ordered end positions of a variable-length segment without variable jumps.

    A depth-first search with an explicit stack visits the alternatives and
    jump lengths in the order the backtracking regex tries them; each end
    is reported once, in the order it is first reached.  Visited states
    are remembered, so the work is polynomial even for nested alternations.
    """

    def __init__(self, elements: Tuple[Element, ...]) -> None:
        self.sequences: List[Tuple[Any, ...]] = []
        self.root = self._add(elements)

    def _add(self, elements: Sequence[Element]) -> int:
        index = len(self.sequences)
        self.sequences.append(())
        compiled: List[Any] = []
        for element in elements:
            if isinstance(element, ByteMatch):
                compiled.append(("b", element.table()))
            elif isinstance(element, Jump):
                if element.high is None:
                    raise ParseError("an unbounded jump inside a segment")  # excluded by _JoinPlan.build
                compiled.append(("j", element.low, element.high))
            else:
                compiled.append(("a", tuple(self._add(option) for option in element.options)))
        self.sequences[index] = tuple(compiled)
        return index

    def ends(self, data: bytes, position: int) -> List[int]:
        size = len(data)
        sequences = self.sequences
        stack: List[Tuple[int, int, int, Any]] = [(self.root, 0, position, None)]
        visited = set()
        seen = set()
        result: List[int] = []
        while stack:
            state = stack.pop()
            if state in visited:
                continue
            visited.add(state)
            sequence_id, index, pos, cont = state
            sequence = sequences[sequence_id]
            while True:
                if index == len(sequence):
                    if cont is None:
                        if pos not in seen:
                            seen.add(pos)
                            result.append(pos)
                        break
                    sequence_id, index, cont = cont
                    sequence = sequences[sequence_id]
                    continue
                item = sequence[index]
                kind = item[0]
                if kind == "b":
                    if pos < size and item[1][data[pos]]:
                        pos += 1
                        index += 1
                        continue
                    break
                if kind == "j":
                    for gap in range(item[2], item[1] - 1, -1):  # pushed in reverse: the shortest is tried first
                        if pos + gap <= size:
                            stack.append((sequence_id, index + 1, pos + gap, cont))
                    break
                after = (sequence_id, index + 1, cont)
                for option in reversed(item[1]):
                    stack.append((option, 0, pos, after))
                break
        return result


class _Segment:
    __slots__ = ("elements", "regex", "low", "high", "program")

    def __init__(self, elements: Tuple[Element, ...]) -> None:
        self.elements = elements
        self.regex = compile_regex(compile_elements(elements), re.DOTALL)
        low, high = length_bounds(elements)
        assert high is not None
        self.low = low
        self.high = high
        self.program = None if low == high else _Program(elements)

    def ends(self, data: bytes, position: int) -> Sequence[int]:
        if self.program is None:
            return (position + self.low,)
        return self.program.ends(data, position)


class _JoinPlan:
    """A pattern split at its variable top-level jumps: ``S0 J1 S1 ... Jk Sk``."""

    def __init__(self, segments: List[_Segment], gaps: List[Tuple[int, Optional[int]]]) -> None:
        self.segments = segments
        self.gaps = gaps

    @classmethod
    def build(cls, elements: Sequence[Element]) -> Optional["_JoinPlan"]:
        """The plan for ``elements``, or ``None`` when the plain regex is the right engine."""
        merged: List[Element] = []
        for element in elements:
            if isinstance(element, Jump) and merged and isinstance(merged[-1], Jump):
                previous = merged[-1]
                high = None if previous.high is None or element.high is None else previous.high + element.high
                merged[-1] = Jump(previous.low + element.low, high)
            else:
                merged.append(element)
        if not merged or isinstance(merged[0], Jump) or isinstance(merged[-1], Jump):
            return None
        runs: List[List[Element]] = [[]]
        gaps: List[Tuple[int, Optional[int]]] = []
        for element in merged:
            if isinstance(element, Jump) and element.low != element.high:
                gaps.append((element.low, element.high))
                runs.append([])
            else:
                runs[-1].append(element)
        if not gaps or len(runs) > MAX_JOIN_SEGMENTS:
            return None
        for run in runs:
            if length_bounds(run)[1] is None:
                return None  # an unbounded jump inside an alternation (only possible through the API)
        return cls([_Segment(tuple(run)) for run in runs], gaps)

    def matches(self, data: bytes, start: int, stop: int, overlapping: bool,
                cancelled: Optional[CancelFunc]) -> Iterator[Tuple[int, int]]:
        search = _JoinSearch(self, data, cancelled)
        position = start
        while position < stop:
            begin = search.next_viable(0, position)
            if begin is None or begin >= stop:
                return
            end = search.path_end(begin)
            yield begin, end
            position = begin + 1 if overlapping else end


class _JoinSearch:
    """Memoized "next hit" and "next viable start" queries of one plan over one buffer."""

    def __init__(self, plan: _JoinPlan, data: bytes, cancelled: Optional[CancelFunc]) -> None:
        self.plan = plan
        self.data = data
        self.cancelled = cancelled
        self.steps = 0
        count = len(plan.segments)
        self.hit_memo: List[Optional[Tuple[int, Optional[int]]]] = [None] * count
        self.viable_memo: List[Optional[Tuple[int, Optional[int]]]] = [None] * count

    def _tick(self) -> None:
        self.steps += 1
        if self.cancelled is not None and self.steps % CANCEL_INTERVAL == 0:
            try:
                stop = bool(self.cancelled())
            except Exception:
                stop = True
            if stop:
                raise _Cancelled()

    @staticmethod
    def _recall(memo: Optional[Tuple[int, Optional[int]]], position: int) -> Tuple[bool, Optional[int]]:
        # (asked_at, answer) holds for every position in [asked_at, answer] (to the end when answer is None)
        if memo is not None and position >= memo[0] and (memo[1] is None or position <= memo[1]):
            return True, memo[1]
        return False, None

    def _poll(self) -> None:
        if self.cancelled is not None:
            self.steps = CANCEL_INTERVAL - 1
            self._tick()

    def next_hit(self, index: int, position: int) -> Optional[int]:
        """Smallest address >= ``position`` where segment ``index`` matches."""
        known, answer = self._recall(self.hit_memo[index], position)
        if known:
            return answer
        self._tick()
        segment = self.plan.segments[index]
        found = windowed_search(segment.regex, self.data, position, len(self.data), segment.high, self._poll)
        answer = None if found is None else found.start()
        self.hit_memo[index] = (position, answer)
        return answer

    def _fits(self, index: int, end: int) -> Optional[int]:
        """Where segment ``index + 1`` continues a path whose segment ``index`` ends at ``end``."""
        low, high = self.plan.gaps[index]
        following = self.next_viable(index + 1, end + low)
        if following is None or (high is not None and following > end + high):
            return None
        return following

    def next_viable(self, index: int, position: int) -> Optional[int]:
        """Smallest address >= ``position`` where segments ``index``.. can all match in turn."""
        known, answer = self._recall(self.viable_memo[index], position)
        if known:
            return answer
        answer = self._find_viable(index, position)
        self.viable_memo[index] = (position, answer)
        return answer

    def _find_viable(self, index: int, position: int) -> Optional[int]:
        segment = self.plan.segments[index]
        last = index == len(self.plan.segments) - 1
        while True:
            self._tick()
            begin = self.next_hit(index, position)
            if begin is None or last:
                return begin
            for end in segment.ends(self.data, begin):
                if self._fits(index, end) is not None:
                    return begin
            # No path through this hit.  A later hit ends at begin + 1 + segment.low or later, so the
            # next segment must start at a viable address from there on; skip the hits that cannot reach it.
            low, high = self.plan.gaps[index]
            following = self.next_viable(index + 1, begin + 1 + segment.low + low)
            if following is None:
                return None
            position = begin + 1 if high is None else max(begin + 1, following - segment.high - high)

    def path_end(self, begin: int) -> int:
        """End of the match the backtracking regex reports for the viable start ``begin``."""
        position = begin
        segments = self.plan.segments
        for index, segment in enumerate(segments):
            ends = segment.ends(self.data, position)
            if index == len(segments) - 1:
                return ends[0]
            for end in ends:
                following = self._fits(index, end)
                if following is not None:
                    position = following
                    break
            else:  # pragma: no cover - begin was checked to be viable
                raise AssertionError("no path from a viable start")
        raise AssertionError("empty plan")  # pragma: no cover


def windowed_search(regex: "re.Pattern[bytes]", data: bytes, position: int, stop: int, reach: Optional[int],
                    poll: Callable[[], None]) -> Optional["re.Match[bytes]"]:
    """``regex.search(data, position)`` restricted to matches that begin before ``stop``.

    With ``reach`` (the most bytes a match and the assertions after it can
    span; ``None`` when unknown) each call covers SEARCH_WINDOW start
    positions, or ``reach`` of them when that is more, and sees ``reach``
    bytes past them, and ``poll()`` runs between the calls.  That is exact
    for a regex whose matches do not depend on where the buffer ends (no
    ``$``, ``\\Z`` or lookahead), whatever the window; a window of at least
    ``reach`` positions keeps the bytes a call reads at most twice the
    positions it covers.
    """
    size = len(data)
    if reach is None:
        found = regex.search(data, position)
        return found if found is not None and found.start() < stop else None
    span = max(SEARCH_WINDOW, reach)
    first = True
    while position < stop:
        if not first:
            poll()
        first = False
        window_end = min(stop, position + span)
        found = regex.search(data, position, min(size, window_end + reach))
        if found is not None and found.start() < window_end:
            return found
        position = window_end
    return None


# --------------------------------------------------------------------------
# engine choice
# --------------------------------------------------------------------------
def _regex_is_safe(elements: Sequence[Element]) -> bool:
    """True when the backtracking regex retries little at each start position of ``elements``."""
    limit = BACKTRACK_FACTOR * element_count(elements) + BACKTRACK_SLACK
    return backtrack_bound(elements, 1, limit + 1) <= limit


def _has_variable_jump(elements: Sequence[Element]) -> bool:
    return any(isinstance(element, Jump) and element.low != element.high for element in elements)


def choose_plan(elements: Sequence[Element]) -> Union[None, _JoinPlan, ExactPlan, DeltaPlan]:
    """The engine for ``elements``: ``None`` for the regex, else a join, exact or delta plan (see the module notes)."""
    elements = tuple(elements)
    if not elements:
        return None
    delta = DeltaPlan.build(elements)
    if delta is not None:
        return delta
    if has_nested_variable_jump(elements):
        return ExactPlan(elements)
    join = _JoinPlan.build(elements)
    if join is not None:
        if all(_regex_is_safe(segment.elements) for segment in join.segments):
            return join
        return ExactPlan(elements)
    if _has_variable_jump(elements) or not _regex_is_safe(elements):
        return ExactPlan(elements)
    return None


# --------------------------------------------------------------------------
# compiled pattern
# --------------------------------------------------------------------------
def _is_int(value: object) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


@dataclass(frozen=True)
class Variant:
    """One alternative form of a text string (an XOR key, a base64 offset, ...).

    ``elements`` is the form itself; its regular expression is compiled on
    first use (:meth:`Pattern.variant_of` only needs the few forms a match
    can start with, and compiling hundreds of forms up front would repeat
    the work of compiling the whole pattern).
    """

    label: str
    elements: Tuple[Element, ...]
    first: frozenset

    @functools.cached_property
    def regex(self) -> "re.Pattern[bytes]":
        return compile_regex(compile_elements(self.elements), re.DOTALL)


@dataclass(frozen=True)
class Pattern:
    """A compiled search pattern.

    ``min_length``/``max_length`` bound the length of any match
    (``max_length`` is ``None`` when it is unbounded or unknown).
    ``lookbehind`` is how many bytes before a match start the regex may
    inspect; the chunked scanner keeps that much context.  ``lookahead`` is
    how many bytes past its longest match the regex may inspect (lookahead
    assertions, ``$``); the scanner reads that much further for patterns
    with a maximum length.

    ``start_anchored`` / ``end_anchored`` are set for a regex whose every
    alternative begins with ``^``/``\\A`` or ends with ``$``/``\\Z``; such a
    regex only matches at the start or end of the searched range, so it is
    not run over a buffer that does not reach that start or end.
    ``end_sensitive`` is set for a regex whose matches can depend on where
    the buffer ends (``$``, ``\\Z``, lookahead, or a structure the parser
    could not inspect); other patterns with a maximum length are searched a
    window of start positions per call, so cancelling is polled often.
    ``group_names`` names the capture groups of a regex whose spans each
    match keeps; ``variants`` lists the alternative forms of a text string
    so :meth:`variant_of` can tell which one a match is.  ``plan`` is the
    join or exact engine chosen for element patterns (see the module notes).
    """

    kind: str
    source: str
    regex: "re.Pattern[bytes]"
    min_length: int
    max_length: Optional[int]
    canonical: str
    elements: Optional[Tuple[Element, ...]] = None
    overlapping: bool = False
    lookbehind: int = 0
    lookahead: int = 0
    start_anchored: bool = False
    end_anchored: bool = False
    group_names: Tuple[Optional[str], ...] = ()
    variants: Tuple[Variant, ...] = ()
    end_sensitive: bool = False
    plan: Union[None, _JoinPlan, ExactPlan, DeltaPlan] = field(default=None, init=False, compare=False, repr=False)

    def __post_init__(self) -> None:
        if self.elements is not None:
            object.__setattr__(self, "plan", choose_plan(self.elements))

    @property
    def regex_source(self) -> bytes:
        return self.regex.pattern

    @property
    def bounded(self) -> bool:
        return self.max_length is not None

    @property
    def uses_join(self) -> bool:
        """True when the linear-time segment join is used instead of the regex."""
        return isinstance(self.plan, _JoinPlan)

    @property
    def engine(self) -> str:
        """``"regex"``, ``"join"``, ``"exact"`` or ``"delta"``: what searches this pattern."""
        if isinstance(self.plan, _JoinPlan):
            return "join"
        if isinstance(self.plan, DeltaPlan):
            return "delta"
        return "regex" if self.plan is None else "exact"

    @property
    def windowed(self) -> bool:
        """True when each regex search call covers only SEARCH_WINDOW start positions."""
        return self.max_length is not None and not self.end_sensitive

    def iter_matches(
        self,
        buffer: bytes,
        start: int = 0,
        stop: Optional[int] = None,
        *,
        at_start: bool = True,
        at_end: bool = True,
        cancelled: Optional[CancelFunc] = None,
    ) -> Iterator[Tuple[int, int, Tuple[GroupSpan, ...]]]:
        """``(begin, end, groups)`` of the matches in ``buffer`` that begin in ``[start, stop)``.

        Non-overlapping mode follows ``re.finditer`` (leftmost matches, the
        search resumes at the end of each match); overlapping mode reports
        the leftmost match at every position (the search resumes one byte
        after each match start).  Empty matches are never reported.
        ``at_start``/``at_end`` tell whether the buffer begins/ends where the
        searched range does (anchored regexes match nowhere else).
        ``cancelled()`` is polled while searching; when it returns True the
        iteration ends early.  Group spans are relative to ``begin``.
        """
        size = len(buffer)
        stop = size if stop is None else max(0, min(stop, size))
        start = max(0, start)
        if start >= stop:
            return
        if (self.start_anchored and not at_start) or (self.end_anchored and not at_end):
            return
        try:
            if self.plan is not None:
                for begin, end in self.plan.matches(buffer, start, stop, self.overlapping, cancelled):
                    yield begin, end, ()
                return
            yield from self._regex_matches(buffer, start, stop, cancelled)
        except _Cancelled:
            return

    def _groups(self, found: "re.Match[bytes]") -> Tuple[GroupSpan, ...]:
        count = len(self.group_names)
        if not count:
            return ()
        begin = found.start()
        spans: List[GroupSpan] = []
        for number in range(1, count + 1):
            low, high = found.span(number)
            spans.append(None if low < 0 else (low - begin, high - begin))
        return tuple(spans)

    def _regex_matches(self, buffer: bytes, start: int, stop: int,
                       cancelled: Optional[CancelFunc]) -> Iterator[Tuple[int, int, Tuple[GroupSpan, ...]]]:
        steps = 0

        def tick() -> None:
            nonlocal steps
            steps += 1
            if cancelled is not None and steps % 256 == 0:
                try:
                    stop_now = bool(cancelled())
                except Exception:
                    stop_now = True
                if stop_now:
                    raise _Cancelled()

        def poll() -> None:
            nonlocal steps
            steps = 255
            tick()

        if self.windowed or self.overlapping:
            reach = self.max_length + self.lookahead if self.windowed else None  # type: ignore[operator]
            position = start
            while position < stop:
                tick()
                found = windowed_search(self.regex, buffer, position, stop, reach, poll)
                if found is None:
                    return
                begin, end = found.span()
                if end > begin:
                    yield begin, end, self._groups(found)
                position = begin + 1 if self.overlapping else max(end, begin + 1)
            return
        for found in self.regex.finditer(buffer, start):
            tick()
            begin, end = found.span()
            if begin >= stop:
                return
            if end > begin:
                yield begin, end, self._groups(found)

    def iter_spans(self, buffer: bytes, start: int = 0, stop: Optional[int] = None) -> Iterator[Tuple[int, int]]:
        """``(begin, end)`` of the matches in ``buffer`` that begin in ``[start, stop)`` (see :meth:`iter_matches`)."""
        for begin, end, _groups in self.iter_matches(buffer, start, stop):
            yield begin, end

    def find_all(self, data: BytesLike, *, base: int = 0, max_results: Optional[int] = None) -> List[Match]:
        """Every match in ``data``; offsets are relative to ``data`` plus ``base``."""
        if isinstance(data, (bytearray, memoryview)):
            data = bytes(data)
        if not isinstance(data, bytes):
            raise TypeError("find_all() needs bytes, not %s" % type(data).__name__)
        if not _is_int(base):
            raise TypeError("base must be an int")
        if max_results is not None and (not _is_int(max_results) or max_results < 1):
            raise ValueError("max_results must be a positive int or None")
        matches: List[Match] = []
        for begin, end, groups in self.iter_matches(data):
            matches.append(Match(base + begin, end - begin, data[begin : min(end, begin + MAX_KEPT_BYTES)], groups))
            if max_results is not None and len(matches) >= max_results:
                break
        return matches

    def variant_of(self, match: Match) -> str:
        """Label of the variant (XOR key, base64 form, ...) that ``match`` is; ``""`` if there are none."""
        if not self.variants or not match.matched_bytes:
            return ""
        data = match.matched_bytes
        candidates = [variant for variant in self.variants if data[0] in variant.first]
        if not match.complete:
            return candidates[0].label if len(candidates) == 1 else ""
        for variant in candidates:
            if variant.regex.fullmatch(data) is not None:
                return variant.label
        return ""


def group_label_map(regex: "re.Pattern[bytes]") -> Tuple[Optional[str], ...]:
    """Names of the first MAX_GROUPS capture groups of ``regex`` (``None`` for unnamed ones)."""
    names: Dict[int, str] = {number: name for name, number in regex.groupindex.items()}
    return tuple(names.get(number) for number in range(1, min(regex.groups, MAX_GROUPS) + 1))
