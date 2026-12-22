"""Search queries and the JSON document stored in a database.

One small document is kept in the Binary Ninja database as a metadata
string, the state of the view:

``{"version": 1, "queries": [...], "highlights": [[function_start, address], ...]}``

``queries`` is the search history (newest first) and ``highlights`` lists
the instructions highlighted by the plugin, so they can be cleared again.
Earlier versions stored the two lists as separate documents,
``{"version": 1, "queries": [...]}`` and ``{"version": 1, "highlights":
[...]}``; :func:`history_from_json` and :func:`highlights_from_json` still
read them, so the adapter can carry them over into the state document.

Every document is parsed defensively (size cap, integer-length cap, no NaN
or Infinity, nesting errors reported as :class:`ParseError`).  Query fields
added in later versions are optional, so older histories still load, and a
missing or malformed list of the state document counts as empty.  A
document whose version is newer than FORMAT_VERSION raises
:class:`NewerFormatError` (a :class:`ParseError`), so the caller can leave
it untouched instead of replacing it.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from types import MappingProxyType
from typing import Any, Callable, Dict, Iterable, List, Optional, Sequence, Tuple

from .errors import NewerFormatError, ParseError
from .matcher import Pattern
from .pattern import (
    ENDIANS,
    KIND_STRING,
    KIND_VALUE,
    KINDS,
    MAX_PATTERN_CHARS,
    STRING_VARIANTS,
    VALUE_WIDTHS,
    check_pattern,
    compile_pattern,
    normalize_encodings,
    normalize_kind,
    parse_xor_keys,
)
from .text_search import MATCH_MODES, MAX_QUERY_CHARS, line_matcher
from .textutil import has_lone_surrogate, printable, truncate

KIND_IL = "il"
QUERY_KINDS = KINDS + (KIND_IL,)
IL_LEVELS = ("disassembly", "llil", "mlil", "hlil", "pseudo_c", "llil_ssa", "mlil_ssa", "hlil_ssa")
SCOPES = ("segments", "executable", "data", "view", "selection", "raw")
SCOPE_LABELS = MappingProxyType({
    "segments": "All segments",
    "executable": "Executable segments",
    "data": "Non-executable segments",
    "view": "Whole view",
    "selection": "Selection",
    "raw": "Raw file",
})
IL_SCOPES = ("all", "function", "selection")
DEFAULT_XOR_KEYS = (1, 255)
MAX_FUNCTION_FILTER = 256

FORMAT_VERSION = 1
MAX_HISTORY = 50
MAX_HIGHLIGHTS = 100_000
MAX_STORED_JSON = 1 << 22  # size cap of the separate history and highlight documents of earlier versions
MAX_STATE_JSON = 1 << 24  # size cap of the state document: a full history and MAX_HIGHLIGHTS records fit
MAX_JSON_INT_DIGITS = 24
MAX_KEPT_ENTRY_JSON = 1 << 17  # size cap of a stored query entry that cannot be read but is kept for a later version
ADDRESS_LIMIT = 1 << 64


def _is_int(value: object) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


# --------------------------------------------------------------------------
# safe JSON
# --------------------------------------------------------------------------
def _parse_int(text: str) -> int:
    if len(text.lstrip("-")) > MAX_JSON_INT_DIGITS:
        raise ParseError("integer with more than %d digits" % MAX_JSON_INT_DIGITS)
    return int(text)


def _reject_constant(name: str) -> Any:
    raise ParseError("%s is not allowed" % name)


def load_json(text: Any, what: str = "document", limit: Optional[int] = None) -> Any:
    """``json.loads`` with a size cap (``limit``, default MAX_STORED_JSON) that raises only :class:`ParseError`."""
    cap = MAX_STORED_JSON if limit is None else limit
    if isinstance(text, (bytes, bytearray)):
        if len(text) > cap:
            raise ParseError("%s is too large" % what)
        try:
            text = bytes(text).decode("utf-8")
        except UnicodeDecodeError:
            raise ParseError("%s is not UTF-8 text" % what) from None
    if not isinstance(text, str):
        raise ParseError("%s must be text, not %s" % (what, type(text).__name__))
    if len(text) > cap:
        raise ParseError("%s is too large" % what)
    try:
        return json.loads(text, parse_int=_parse_int, parse_constant=_reject_constant)
    except ParseError:
        raise
    except (ValueError, TypeError, RecursionError, OverflowError, MemoryError) as exc:
        raise ParseError("%s is not valid JSON: %s" % (what, type(exc).__name__)) from None


def dump_json(payload: Any) -> str:
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def _has_version(data: Any) -> bool:
    """True for an object whose ``version`` is exactly FORMAT_VERSION (``true`` does not count)."""
    return isinstance(data, dict) and _is_int(data.get("version")) and data["version"] == FORMAT_VERSION


def _check_version(data: Any, what: str) -> None:
    """Raise :class:`NewerFormatError` for a newer version, :class:`ParseError` for any other unsupported one."""
    if isinstance(data, dict) and _is_int(data.get("version")) and data["version"] > FORMAT_VERSION:
        raise NewerFormatError("the stored %s document was written by a newer Deep Search (format version %d; this "
                               "version reads %d)" % (what, data["version"], FORMAT_VERSION))
    if not _has_version(data):
        raise ParseError("unsupported %s format" % what)


def _valid_address(value: Any) -> bool:
    return _is_int(value) and 0 <= value < ADDRESS_LIMIT


def _address_range(value: Any, message: str) -> Tuple[int, int]:
    if isinstance(value, list):
        value = tuple(value)
    if (
        not isinstance(value, tuple)
        or len(value) != 2
        or not all(_valid_address(item) for item in value)
        or value[0] >= value[1]
    ):
        raise ParseError(message)
    return value[0], value[1]


# --------------------------------------------------------------------------
# queries
# --------------------------------------------------------------------------
@dataclass(frozen=True)
class SearchQuery:
    """Everything needed to repeat a search.

    ``kind`` is a pattern kind (``hex``, ``yara_hex``, ``regex``,
    ``string``, ``value``) or ``il`` for a text search over listing lines.
    Aliases are normalized on construction, and options that do not apply
    to the kind are reset to their defaults, so equal searches compare equal.

    Byte searches use ``scope`` (and ``selection`` for a selection search);
    text strings use ``encoding``, ``ignore_case``, ``variant``,
    ``xor_keys`` and ``null_terminated``; values use ``width`` and
    ``endian``.  IL searches use ``il_level``, ``match_mode``,
    ``il_scope`` (``all`` functions, the ``function`` containing
    ``il_range[0]``, or the functions overlapping the ``selection``
    ``il_range``) and ``function_filter`` (a case-insensitive part of the
    function name).
    """

    kind: str
    text: str
    encoding: str = "ascii"
    ignore_case: bool = False
    overlapping: bool = False
    scope: str = "segments"
    il_level: str = "hlil"
    selection: Optional[Tuple[int, int]] = None
    match_mode: str = "substring"
    il_scope: str = "all"
    il_range: Optional[Tuple[int, int]] = None
    function_filter: str = ""
    variant: str = "plain"
    xor_keys: Tuple[int, int] = DEFAULT_XOR_KEYS
    null_terminated: bool = False
    width: int = 4
    endian: str = "little"

    def __post_init__(self) -> None:
        if not isinstance(self.kind, str):
            raise ParseError("query kind must be a string")
        kind = self.kind.strip().lower()
        kind = KIND_IL if kind == KIND_IL else normalize_kind(kind)
        object.__setattr__(self, "kind", kind)
        if not isinstance(self.text, str) or not self.text:
            raise ParseError("query text must be a non-empty string")
        limit = MAX_QUERY_CHARS if kind == KIND_IL else MAX_PATTERN_CHARS
        if len(self.text) > limit:
            raise ParseError("query text longer than %d characters" % limit)
        if has_lone_surrogate(self.text):  # cannot be typed, encoded or shown; a stored entry stays kept as unread
            raise ParseError("query text contains a lone surrogate code point")
        if not all(isinstance(flag, bool) for flag in (self.ignore_case, self.overlapping, self.null_terminated)):
            raise ParseError("ignore_case, overlapping and null_terminated must be booleans")
        # Options that do not apply to this kind are reset, so equivalent searches compare equal.
        self._normalize_string_options(kind)
        self._normalize_value_options(kind)
        if kind in ("hex", "yara_hex", KIND_VALUE):
            object.__setattr__(self, "ignore_case", False)
        if kind == KIND_IL:
            self._normalize_il_options()
            return
        for name, default in (("il_level", "hlil"), ("match_mode", "substring"), ("il_scope", "all"),
                              ("il_range", None), ("function_filter", "")):
            object.__setattr__(self, name, default)
        if self.scope not in SCOPES:
            raise ParseError("unknown scope %r" % (self.scope,))
        if self.scope == "selection":
            selection = _address_range(self.selection, "a selection search needs a (start, end) address range")
            object.__setattr__(self, "selection", selection)
        elif self.selection is not None:
            raise ParseError("only a selection search has a selection range")

    def _normalize_string_options(self, kind: str) -> None:
        if kind != KIND_STRING:
            object.__setattr__(self, "encoding", "ascii")
            object.__setattr__(self, "variant", "plain")
            object.__setattr__(self, "xor_keys", DEFAULT_XOR_KEYS)
            object.__setattr__(self, "null_terminated", False)
            return
        if not isinstance(self.encoding, str):
            raise ParseError("encoding must be a string")
        object.__setattr__(self, "encoding", "+".join(normalize_encodings(self.encoding)))
        if self.variant not in STRING_VARIANTS:
            raise ParseError("unknown string variant %r" % (self.variant,))
        keys = parse_xor_keys(self.xor_keys) if self.variant == "xor" else DEFAULT_XOR_KEYS
        object.__setattr__(self, "xor_keys", keys)

    def _normalize_value_options(self, kind: str) -> None:
        if kind != KIND_VALUE:
            object.__setattr__(self, "width", 4)
            object.__setattr__(self, "endian", "little")
            return
        if not _is_int(self.width) or self.width not in VALUE_WIDTHS:
            raise ParseError("value width must be one of %s bytes" % ", ".join(map(str, VALUE_WIDTHS)))
        if self.endian not in ENDIANS:
            raise ParseError("unknown byte order %r" % (self.endian,))
        if self.width == 1:
            object.__setattr__(self, "endian", "little")  # a single byte has no byte order

    def _normalize_il_options(self) -> None:
        if self.il_level not in IL_LEVELS:
            raise ParseError("unknown IL level %r" % (self.il_level,))
        if self.match_mode not in MATCH_MODES:
            raise ParseError("unknown match mode %r" % (self.match_mode,))
        if self.il_scope not in IL_SCOPES:
            raise ParseError("unknown IL search scope %r" % (self.il_scope,))
        if self.il_scope == "all":
            if self.il_range is not None:
                raise ParseError("an IL search of all functions has no address range")
        else:
            object.__setattr__(self, "il_range", _address_range(self.il_range, "this IL search needs an address range"))
        if not isinstance(self.function_filter, str) or len(self.function_filter) > MAX_FUNCTION_FILTER:
            raise ParseError("the function name filter must be text of at most %d characters" % MAX_FUNCTION_FILTER)
        if has_lone_surrogate(self.function_filter):
            raise ParseError("the function name filter contains a lone surrogate code point")
        object.__setattr__(self, "function_filter", self.function_filter.strip())
        object.__setattr__(self, "overlapping", False)
        object.__setattr__(self, "scope", "segments")
        object.__setattr__(self, "selection", None)

    @property
    def is_byte_search(self) -> bool:
        return self.kind != KIND_IL

    def compile(self, cancelled: Optional[Callable[[], bool]] = None) -> Pattern:
        """The compiled pattern of a byte search.

        ``cancelled`` is polled while a text string is compiled (see
        :func:`compile_pattern`, which raises :class:`CompileCancelled`).
        """
        if not self.is_byte_search:
            raise ParseError("an IL text query has no byte pattern")
        return compile_pattern(
            self.text,
            self.kind,
            encoding=self.encoding,
            ignore_case=self.ignore_case,
            overlapping=self.overlapping,
            variant=self.variant,
            xor_keys=self.xor_keys,
            null_terminated=self.null_terminated,
            width=self.width,
            endian=self.endian,
            cancelled=cancelled,
        )

    def check(self) -> None:
        """Raise :class:`ParseError` when the query cannot be run (an invalid pattern or IL query)."""
        if self.is_byte_search:
            self.compile()
        else:
            line_matcher(self.text, not self.ignore_case, self.match_mode)

    def validate(self) -> None:
        """:meth:`check` without building a text string's forms: cheap enough for an input form.

        A text string is checked with :func:`check_pattern` (encodings, XOR
        keys and the projected size of its forms); the search compiles it
        once when it runs.
        """
        if not self.is_byte_search:
            line_matcher(self.text, not self.ignore_case, self.match_mode)
            return
        check_pattern(
            self.text,
            self.kind,
            encoding=self.encoding,
            ignore_case=self.ignore_case,
            overlapping=self.overlapping,
            variant=self.variant,
            xor_keys=self.xor_keys,
            null_terminated=self.null_terminated,
            width=self.width,
            endian=self.endian,
        )

    def label(self, limit: int = 120) -> str:
        """One-line human description of what is searched, at most ``limit`` characters."""
        text = " ".join(self.text.split()) if self.kind in ("hex", "yara_hex", KIND_VALUE, KIND_IL) else self.text
        text = printable(text)
        if self.kind == "string":
            extra = [self.encoding] + (["ignore case"] if self.ignore_case else [])
            if self.null_terminated:
                extra.append("NUL-terminated")
            if self.variant == "xor":
                low, high = self.xor_keys
                extra.append("xor 0x%02x" % low if low == high else "xor 0x%02x-0x%02x" % (low, high))
            elif self.variant != "plain":
                extra.append("base64 and base64 wide" if self.variant == "base64wide" else "base64")
            body = 'string "%s" (%s)' % (text, ", ".join(extra))
        elif self.kind == "regex":
            body = "regex /%s/%s" % (text, "i" if self.ignore_case else "")
        elif self.kind == KIND_VALUE:
            order = {"little": "LE", "big": "BE", "both": "LE+BE"}[self.endian]
            body = "value %s (%d-bit %s)" % (text, 8 * self.width, order)
        elif self.kind == KIND_IL:
            if self.match_mode == "regex":
                shown = "regex /%s/" % text
            else:
                shown = "%s '%s'" % ("word" if self.match_mode == "word" else "text", text)
            body = "%s %s%s" % (self.il_level, shown, "" if self.ignore_case else " (case-sensitive)")
        else:
            body = "%s %s" % ("YARA hex" if self.kind == "yara_hex" else "hex", text)
        return truncate(body, limit)

    def scope_text(self) -> str:
        """Where the search looks, or ``""`` for the default (all segments / all functions)."""
        parts = []
        if self.kind == KIND_IL:
            if self.il_scope == "function" and self.il_range:
                parts.append("in the function at 0x%x" % self.il_range[0])
            elif self.il_scope == "selection" and self.il_range:
                parts.append("in functions overlapping 0x%x-0x%x" % self.il_range)
            if self.function_filter:
                parts.append("named *%s*" % printable(self.function_filter))
            return " ".join(parts)
        if self.scope == "selection" and self.selection:
            parts.append("in 0x%x-0x%x" % self.selection)
        elif self.scope != "segments":
            name = SCOPE_LABELS[self.scope]
            parts.append("in " + name[0].lower() + name[1:])
        if self.overlapping:
            parts.append("[overlapping]")
        return " ".join(parts)

    def history_label(self, limit: int = 120) -> str:
        """:meth:`label` plus where the search looks, so similar history entries can be told apart."""
        where = self.scope_text()
        if not where:
            return self.label(limit)
        budget = max(limit - len(where) - 1, min(limit, 20))
        return truncate("%s %s" % (self.label(budget), where), limit)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "kind": self.kind,
            "text": self.text,
            "encoding": self.encoding,
            "ignore_case": self.ignore_case,
            "overlapping": self.overlapping,
            "scope": self.scope,
            "il_level": self.il_level,
            "selection": None if self.selection is None else list(self.selection),
            "match_mode": self.match_mode,
            "il_scope": self.il_scope,
            "il_range": None if self.il_range is None else list(self.il_range),
            "function_filter": self.function_filter,
            "variant": self.variant,
            "xor_keys": list(self.xor_keys),
            "null_terminated": self.null_terminated,
            "width": self.width,
            "endian": self.endian,
        }

    @classmethod
    def from_dict(cls, data: Any) -> "SearchQuery":
        """Inverse of :meth:`to_dict`; unknown keys are ignored and missing ones take their defaults."""
        if not isinstance(data, dict):
            raise ParseError("a query must be an object")
        values: Dict[str, Any] = {}
        for key, kind in (
            ("kind", str),
            ("text", str),
            ("encoding", str),
            ("ignore_case", bool),
            ("overlapping", bool),
            ("scope", str),
            ("il_level", str),
            ("match_mode", str),
            ("il_scope", str),
            ("function_filter", str),
            ("variant", str),
            ("null_terminated", bool),
            ("endian", str),
        ):
            if key in data:
                value = data[key]
                if not isinstance(value, kind):
                    raise ParseError("query field %r has the wrong type" % key)
                values[key] = value
        if "width" in data:
            if not _is_int(data["width"]):
                raise ParseError("query field 'width' has the wrong type")
            values["width"] = data["width"]
        if "kind" not in values or "text" not in values:
            raise ParseError("a query needs 'kind' and 'text'")
        for key in ("selection", "il_range", "xor_keys"):
            value = data.get(key)
            if value is not None:
                if not isinstance(value, list):
                    raise ParseError("query field %r has the wrong type" % key)
                values[key] = tuple(value)
        return cls(**values)


# --------------------------------------------------------------------------
# history
# --------------------------------------------------------------------------
def forget(history: Sequence[SearchQuery], query: SearchQuery) -> List[SearchQuery]:
    """``history`` without ``query``."""
    return [item for item in history if isinstance(item, SearchQuery) and item != query]


def remember(history: Sequence[SearchQuery], query: SearchQuery, limit: int = MAX_HISTORY) -> List[SearchQuery]:
    """``history`` with ``query`` moved (or added) to the front, at most ``limit`` long."""
    if not isinstance(query, SearchQuery):
        raise TypeError("query must be a SearchQuery")
    limit = max(0, min(limit, MAX_HISTORY)) if _is_int(limit) else MAX_HISTORY
    items = [query] + forget(history, query)
    return items[:limit]


def _query_dicts(history: Iterable[SearchQuery]) -> List[Dict[str, Any]]:
    queries = []
    for query in history:
        if not isinstance(query, SearchQuery):
            raise TypeError("history items must be SearchQuery objects")
        if len(queries) < MAX_HISTORY:
            queries.append(query.to_dict())
    return queries


def _queries_from(items: List[Any], rejected: Optional[List[Any]] = None) -> List[SearchQuery]:
    """The valid, distinct queries of a stored list (at most MAX_HISTORY).

    Entries that cannot be read are appended to ``rejected`` (when given),
    so the caller can count them and keep them.
    """
    result: List[SearchQuery] = []
    for item in items:
        if len(result) >= MAX_HISTORY:
            break
        try:
            query = SearchQuery.from_dict(item)
        except ParseError:
            if rejected is not None:
                rejected.append(item)
            continue
        if query not in result:
            result.append(query)
    return result


def _keepable(item: Any) -> bool:
    """True for an unreadable stored query entry that is worth writing back: an object of a bounded size."""
    if not isinstance(item, dict):
        return False
    try:
        return len(dump_json(item)) <= MAX_KEPT_ENTRY_JSON
    except (ValueError, TypeError, RecursionError, OverflowError):
        return False


def history_to_json(history: Iterable[SearchQuery]) -> str:
    """A separate history document, as earlier versions stored it (see :func:`state_to_json`)."""
    return dump_json({"version": FORMAT_VERSION, "queries": _query_dicts(history)})


def history_from_json(text: Any, rejected: Optional[List[Any]] = None) -> List[SearchQuery]:
    """Parse a separate history document; invalid entries are left out (and added to ``rejected``), duplicates removed."""
    data = load_json(text, "search history")
    _check_version(data, "search history")
    items = data.get("queries")
    if not isinstance(items, list):
        raise ParseError("search history has no query list")
    return _queries_from(items, rejected)


# --------------------------------------------------------------------------
# highlight records
# --------------------------------------------------------------------------
def _record_lists(records: Iterable[Tuple[int, int]]) -> List[List[int]]:
    """``(function_start, instruction_address)`` pairs as sorted, unique lists (at most MAX_HIGHLIGHTS)."""
    unique = set()
    for record in records:
        if not isinstance(record, (tuple, list)) or len(record) != 2:
            raise TypeError("highlight records are (function_start, address) pairs")
        function_start, address = record
        if not _valid_address(function_start) or not _valid_address(address):
            raise ValueError("invalid highlight record %r" % (record,))
        unique.add((function_start, address))
    return [list(item) for item in sorted(unique)[:MAX_HIGHLIGHTS]]


def _records_from(items: List[Any], rejected: Optional[List[Any]] = None) -> List[Tuple[int, int]]:
    """The well-formed, distinct records of a stored list, sorted (at most MAX_HIGHLIGHTS).

    Malformed records are appended to ``rejected`` (when given).
    """
    unique = set()
    for item in items:
        if len(unique) >= MAX_HIGHLIGHTS:
            break
        if isinstance(item, list) and len(item) == 2 and _valid_address(item[0]) and _valid_address(item[1]):
            unique.add((item[0], item[1]))
        elif rejected is not None:
            rejected.append(item)
    return sorted(unique)


def highlights_to_json(records: Iterable[Tuple[int, int]]) -> str:
    """A separate highlight document, as earlier versions stored it (see :func:`state_to_json`)."""
    return dump_json({"version": FORMAT_VERSION, "highlights": _record_lists(records)})


def highlights_from_json(text: Any, rejected: Optional[List[Any]] = None) -> List[Tuple[int, int]]:
    """Parse a separate highlight document; malformed entries are left out (and added to ``rejected``)."""
    data = load_json(text, "highlight records")
    _check_version(data, "highlight record")
    items = data.get("highlights")
    if not isinstance(items, list):
        raise ParseError("highlight records have no list")
    return _records_from(items, rejected)


# --------------------------------------------------------------------------
# the state document
# --------------------------------------------------------------------------
@dataclass(frozen=True)
class StoredState:
    """What a database keeps for Deep Search: the search history (newest first) and the highlighted instructions.

    ``unread_queries`` holds the stored query entries this version cannot
    read (for example a codec this Python does not have) that are worth
    keeping: :func:`state_to_json` writes them back.  ``dropped_queries``
    and ``dropped_highlights`` count every entry that could not be read
    (kept or not).
    """

    history: Tuple[SearchQuery, ...] = ()
    highlights: Tuple[Tuple[int, int], ...] = ()
    # bookkeeping of what could not be read: not part of the state's value (equality)
    unread_queries: Tuple[Any, ...] = field(default=(), compare=False)
    dropped_queries: int = field(default=0, compare=False)
    dropped_highlights: int = field(default=0, compare=False)

    @property
    def dropped(self) -> int:
        """How many stored entries could not be read."""
        return self.dropped_queries + self.dropped_highlights


def state_to_json(history: Iterable[SearchQuery], highlights: Iterable[Tuple[int, int]],
                  unread_queries: Iterable[Any] = ()) -> str:
    """The state document of ``history`` (at most MAX_HISTORY queries) and ``highlights`` (sorted, unique).

    ``unread_queries`` (raw entries of :attr:`StoredState.unread_queries`)
    follow the history, as its oldest entries, while it has fewer than
    MAX_HISTORY entries.
    """
    queries = _query_dicts(history)
    for item in unread_queries:
        if len(queries) >= MAX_HISTORY:
            break
        if _keepable(item) and item not in queries:
            queries.append(item)
    return dump_json({"version": FORMAT_VERSION, "queries": queries, "highlights": _record_lists(highlights)})


def state_from_json(text: Any) -> StoredState:
    """Parse a state document.

    A missing or malformed ``queries`` or ``highlights`` list counts as
    empty; invalid entries are left out of the history and the records
    and counted (see :class:`StoredState`); text that is not a state
    document raises :class:`ParseError`, and a newer format
    :class:`NewerFormatError`.
    """
    data = load_json(text, "Deep Search state", MAX_STATE_JSON)
    _check_version(data, "Deep Search state")
    queries = data.get("queries")
    records = data.get("highlights")
    bad_queries: List[Any] = []
    bad_records: List[Any] = []
    history = _queries_from(queries if isinstance(queries, list) else [], bad_queries)
    highlights = _records_from(records if isinstance(records, list) else [], bad_records)
    return StoredState(tuple(history), tuple(highlights), tuple(item for item in bad_queries if _keepable(item)),
                       len(bad_queries), len(bad_records))
