"""Search over text lines (disassembly, IL and Pseudo C listings).

Three match modes are supported:

``substring`` (the default)
    The query is a substring of the line.  Line and query are both
    normalized before comparing:

    1. every run of whitespace becomes a single space and the ends are trimmed,
    2. a space next to a character that is neither a word character nor a
       space (``,``, ``[``, ``+``, ``=`` ...) is dropped,
    3. unless the search is case-sensitive, the text is case-folded.

    So ``mov eax,[ebp-4]`` finds ``mov     eax, [ebp - 4]``, while ``mov eax``
    does not find ``moveax`` (the space between two words is kept).

``word``
    Like ``substring``, but a query that begins (ends) with a word
    character must not be preceded (followed) by another word character:
    ``eax`` finds ``mov eax, 1`` but not ``eax_1`` or ``reax``.

``regex``
    A Python regular expression searched in the line after its runs of
    whitespace were collapsed to single spaces and its ends trimmed (spaces
    around punctuation are kept, so the expression sees the text as it is
    shown).  Case is ignored unless the search is case-sensitive.
"""

from __future__ import annotations

import re
from typing import Any, Callable, Dict, Iterable, List, Optional, Tuple

from .errors import ParseError

MAX_QUERY_CHARS = 4096
MAX_LINE_CHARS = 65536  # longer lines are only searched in their first MAX_LINE_CHARS characters
MATCH_MODES = ("substring", "word", "regex")
MAX_REGEX_NESTING = 64

_WHITESPACE = re.compile(r"\s+")
_LOOSE_SPACE = re.compile(r"(?<=[^\w ]) | (?=[^\w ])")
_WORD = re.compile(r"\w")


def _is_int(value: object) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def collapse_text(text: str) -> str:
    """``text`` with runs of whitespace collapsed to one space and the ends trimmed."""
    return _WHITESPACE.sub(" ", text).strip()


def normalize_text(text: str, case_sensitive: bool = False) -> str:
    """The normalized form of ``text`` used for substring and word matching (see the module docs)."""
    compact = _LOOSE_SPACE.sub("", collapse_text(text))
    return compact if case_sensitive else compact.casefold()


def _regex_nesting_ok(query: str) -> bool:
    depth = 0
    escaped = False
    for char in query:
        if escaped:
            escaped = False
        elif char == "\\":
            escaped = True
        elif char == "(":
            depth += 1
            if depth > MAX_REGEX_NESTING:
                return False
        elif char == ")" and depth:
            depth -= 1
    return True


def compile_line_regex(query: str, case_sensitive: bool) -> "re.Pattern[str]":
    """The compiled regex of a ``regex`` mode query; raises :class:`ParseError` when it is invalid."""
    if not _regex_nesting_ok(query):
        raise ParseError("regular expression nested deeper than %d groups" % MAX_REGEX_NESTING)
    try:
        regex = re.compile(query, 0 if case_sensitive else re.IGNORECASE)
    except re.error as exc:
        raise ParseError("invalid regular expression: %s" % (getattr(exc, "msg", None) or exc),
                         getattr(exc, "pos", None)) from None
    except (OverflowError, RecursionError, MemoryError, ValueError, TypeError, IndexError, AssertionError) as exc:
        raise ParseError("regular expression rejected: %s" % (exc or type(exc).__name__)) from None
    if regex.search("") is not None:
        raise ParseError("the regular expression matches an empty line, so it would match every line")
    return regex


def line_matcher(query: str, case_sensitive: bool = False, mode: str = "substring") -> Callable[[str], bool]:
    """A predicate telling whether a line matches ``query`` in ``mode``; validates the query."""
    if not isinstance(query, str):
        raise ParseError("query must be a string")
    if len(query) > MAX_QUERY_CHARS:
        raise ParseError("query longer than %d characters" % MAX_QUERY_CHARS)
    if not isinstance(case_sensitive, bool):
        raise ParseError("case_sensitive must be a boolean")
    if mode not in MATCH_MODES:
        raise ParseError("unknown match mode %r; expected one of %s" % (mode, ", ".join(MATCH_MODES)))
    if mode == "regex":
        if not query.strip():
            raise ParseError("empty query")
        search = compile_line_regex(query, case_sensitive).search
        return lambda line: search(collapse_text(line)) is not None
    needle = normalize_text(query, case_sensitive)
    if not needle:
        raise ParseError("empty query")
    if mode == "substring":
        return lambda line: needle in normalize_text(line, case_sensitive)
    before = r"(?<!\w)" if _WORD.match(needle[0]) else ""
    after = r"(?!\w)" if _WORD.match(needle[-1]) else ""
    word = re.compile(before + re.escape(needle) + after)
    return lambda line: word.search(normalize_text(line, case_sensitive)) is not None


def cut_lines_note(count: int) -> str:
    """The note for ``count`` lines that were searched only in their first MAX_LINE_CHARS characters."""
    return ("%d line(s) longer than %d characters were searched only in their first %d characters; a match after "
            "that point is not found." % (count, MAX_LINE_CHARS, MAX_LINE_CHARS))


def search_il_text(
    lines: Iterable[Any],
    query: str,
    case_sensitive: bool = False,
    *,
    max_results: Optional[int] = None,
    mode: str = "substring",
    stats: Optional[Dict[str, int]] = None,
) -> List[Tuple[int, str]]:
    """``(address, text)`` items of ``lines`` that match the query (see the module docs for ``mode``).

    ``lines`` holds ``(address, text)`` pairs; malformed items (wrong shape,
    non-integer or negative address, non-string text) are skipped.  Results
    keep the input order and the original, un-normalized text.  A line is
    searched in its first MAX_LINE_CHARS characters; when ``stats`` is a
    dict, ``stats["cut_lines"]`` is set to the number of searched lines that
    were longer (see :func:`cut_lines_note`).
    """
    matches = line_matcher(query, case_sensitive, mode)
    if max_results is not None and (not _is_int(max_results) or max_results < 1):
        raise ValueError("max_results must be a positive int or None")
    results: List[Tuple[int, str]] = []
    cut = 0
    for item in lines:
        if not isinstance(item, (tuple, list)) or len(item) != 2:
            continue
        address, text = item
        if not _is_int(address) or address < 0 or not isinstance(text, str):
            continue
        if len(text) > MAX_LINE_CHARS:
            cut += 1
        if matches(text[:MAX_LINE_CHARS]):
            results.append((address, text))
            if max_results is not None and len(results) >= max_results:
                break
    if stats is not None:
        stats["cut_lines"] = cut
    return results
