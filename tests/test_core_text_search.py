from __future__ import annotations

import pytest

from deep_search.core.errors import ParseError
from deep_search.core.text_search import MAX_LINE_CHARS, MAX_QUERY_CHARS, normalize_text, search_il_text

LINES = [
    (0x401000, "push    ebp"),
    (0x401001, "mov     ebp, esp"),
    (0x401003, "mov     eax, dword [ebp+0x8]"),
    (0x401006, "CALL    GetProcAddress"),
    (0x40100B, "eax = [ebp - 4].d"),
    (0x40100E, "if (eax == 0x5a4d) then 3 @ 0x401020 else 5 @ 0x401030"),
    (0x401010, "return  GetProcAddress(hModule, \"VirtualAlloc\")"),
]


@pytest.mark.parametrize(
    "text, expected",
    [
        ("  mov     eax,   ebx  ", "mov eax,ebx"),
        ("eax = [ebp - 4].d", "eax=[ebp-4].d"),
        ("a\tb\n c", "a b c"),
        ("call sub_401000", "call sub_401000"),
        ("x ,y", "x,y"),
        ("", ""),
        ("   ", ""),
    ],
)
def test_normalize_text(text, expected):
    assert normalize_text(text, case_sensitive=True) == expected


def test_normalize_text_case_folding():
    assert normalize_text("MOV EAX") == "mov eax"
    assert normalize_text("Stra\xdfe") == "strasse"  # casefold, not lower
    assert normalize_text("MOV EAX", case_sensitive=True) == "MOV EAX"


def test_case_insensitive_search_by_default():
    assert search_il_text(LINES, "call getprocaddress") == [(0x401006, "CALL    GetProcAddress")]
    assert search_il_text(LINES, "GETPROCADDRESS") == [LINES[3], LINES[6]]


def test_case_sensitive_search():
    assert search_il_text(LINES, "GetProcAddress", case_sensitive=True) == [LINES[3], LINES[6]]
    assert search_il_text(LINES, "getprocaddress", case_sensitive=True) == []
    assert search_il_text(LINES, "CALL", case_sensitive=True) == [LINES[3]]
    assert search_il_text(LINES, "call", case_sensitive=True) == []


def test_whitespace_is_normalized():
    assert search_il_text(LINES, "mov ebp,esp") == [LINES[1]]
    assert search_il_text(LINES, "mov   ebp ,  esp") == [LINES[1]]
    assert search_il_text(LINES, "[ebp-4]") == [LINES[4]]
    assert search_il_text(LINES, "eax=[ebp - 4]") == [LINES[4]]
    assert search_il_text(LINES, "dword [ ebp + 0x8 ]") == [LINES[2]]
    assert search_il_text(LINES, "== 0x5a4d") == [LINES[5]]


def test_spaces_between_words_still_matter():
    assert search_il_text(LINES, "movebp") == []
    assert search_il_text(LINES, "push ebp") == [LINES[0]]
    assert search_il_text(LINES, "pushebp") == []


def test_results_keep_order_and_original_text():
    found = search_il_text(LINES, "ebp")
    assert found == [LINES[0], LINES[1], LINES[2], LINES[4]]
    assert search_il_text(LINES, "ebp", max_results=2) == [LINES[0], LINES[1]]


def test_malformed_lines_are_skipped():
    lines = [
        (0x10, "mov eax"),
        ("0x20", "mov eax"),
        (True, "mov eax"),
        (-1, "mov eax"),
        (0x30, None),
        (0x40, b"mov eax"),
        (0x50,),
        "mov eax",
        None,
        [0x60, "MOV EAX"],
    ]
    assert search_il_text(lines, "mov eax") == [(0x10, "mov eax"), (0x60, "MOV EAX")]
    assert search_il_text(iter([(1, "abc")]), "B") == [(1, "abc")]


def test_long_lines_are_searched_up_to_the_limit():
    line = "x" * (MAX_LINE_CHARS - 6) + " needle" + " far" * 10
    assert search_il_text([(1, line)], "needle") == []
    near = "x" * 10 + " needle " + "y" * MAX_LINE_CHARS
    assert search_il_text([(2, near)], "needle") == [(2, near)]



def test_long_lines_that_were_cut_are_counted():
    from deep_search.core.text_search import cut_lines_note

    long_line = "x" * (MAX_LINE_CHARS - 6) + " needle"
    exact = "y" * MAX_LINE_CHARS  # exactly the limit: searched whole
    stats = {}
    assert search_il_text([(1, long_line), (2, exact), (3, "needle"), (4, long_line)], "needle", stats=stats) == [
        (3, "needle")]
    assert stats == {"cut_lines": 2}
    stats = {}
    assert search_il_text([(1, "needle")], "needle", stats=stats) == [(1, "needle")] and stats == {"cut_lines": 0}
    assert cut_lines_note(2) == ("2 line(s) longer than %d characters were searched only in their first %d "
                                 "characters; a match after that point is not found." % (MAX_LINE_CHARS, MAX_LINE_CHARS))


@pytest.mark.parametrize("query", ["", "   ", "\t\n"])
def test_empty_query_is_an_error(query):
    with pytest.raises(ParseError):
        search_il_text(LINES, query)


def test_argument_errors():
    with pytest.raises(ParseError):
        search_il_text(LINES, None)
    with pytest.raises(ParseError):
        search_il_text(LINES, b"mov")
    with pytest.raises(ParseError):
        search_il_text(LINES, "x" * (MAX_QUERY_CHARS + 1))
    with pytest.raises(ParseError):
        search_il_text(LINES, "mov", case_sensitive="yes")
    for bad in (0, -3, True, 2.0):
        with pytest.raises(ValueError):
            search_il_text(LINES, "mov", max_results=bad)


def test_unicode_text():
    lines = [(1, "call \xc9CRIRE"), (2, "\u65e5\u672c\u8a9e = 1")]
    assert search_il_text(lines, "\xe9crire") == [lines[0]]
    assert search_il_text(lines, "\u65e5\u672c\u8a9e=1") == [lines[1]]
