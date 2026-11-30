from __future__ import annotations

import pytest

from deep_search.core.elements import (
    MAX_DEPTH,
    Alternation,
    ByteMatch,
    Jump,
    format_elements,
    iter_bytes,
    length_bounds,
    nesting_depth,
    validate_elements,
)
from deep_search.core.errors import ParseError


def test_byte_match_semantics():
    exact = ByteMatch(0x4D)
    assert exact.is_exact and not exact.is_wildcard
    assert exact.accepts(0x4D) and not exact.accepts(0x4C)
    assert exact.accepted() == (0x4D,)
    high = ByteMatch(0xA0, 0xF0)
    assert high.accepted() == tuple(range(0xA0, 0xB0))
    low = ByteMatch(0x0F, 0x0F)
    assert low.accepted() == tuple(range(0x0F, 0x100, 0x10))
    anything = ByteMatch(0, 0)
    assert anything.is_wildcard and len(anything.accepted()) == 256
    negated = ByteMatch(0x00, 0xFF, True)
    assert not negated.is_exact and negated.accepted() == tuple(range(1, 256))
    negated_nibble = ByteMatch(0x00, 0x0F, True)
    assert 0x10 not in negated_nibble.accepted() and 0x11 in negated_nibble.accepted()
    assert len(negated_nibble.accepted()) == 240


@pytest.mark.parametrize(
    "element, text",
    [
        (ByteMatch(0x4D), "4D"),
        (ByteMatch(0, 0), "??"),
        (ByteMatch(0xA0, 0xF0), "A?"),
        (ByteMatch(0x0B, 0x0F), "?B"),
        (ByteMatch(0x00, 0xFF, True), "~00"),
        (ByteMatch(0x40, 0xF0, True), "~4?"),
        (ByteMatch(0x05, 0x0F, True), "~?5"),
        (Jump(4, 6), "[4-6]"),
        (Jump(6, 6), "[6]"),
        (Jump(0, 0), "[0-0]"),
        (Jump(0, 8), "[0-8]"),
        (Jump(10, None), "[10-]"),
        (Jump(0, None), "[-]"),
        (Alternation(((ByteMatch(0x62), ByteMatch(0xB4)), (ByteMatch(0x56),))), "( 62 B4 | 56 )"),
    ],
)
def test_canonical_text(element, text):
    assert element.to_text() == text


@pytest.mark.parametrize(
    "args",
    [(256,), (-1,), (True,), (0x4D, 0x0E), (0x4D, 0xF0), (0x01, 0x00), (0, 0, True), (0x4D, 0xFF, 1), ("4D",)],
)
def test_invalid_byte_match(args):
    with pytest.raises(ParseError):
        ByteMatch(*args)


@pytest.mark.parametrize("low, high", [(-1, 2), (5, 4), (True, 2), (1, -1), (1, 2.5), ("1", 2)])
def test_invalid_jump(low, high):
    with pytest.raises(ParseError):
        Jump(low, high)


def test_invalid_alternations():
    with pytest.raises(ParseError):
        Alternation(())
    with pytest.raises(ParseError):
        Alternation(((),))
    with pytest.raises(ParseError):
        Alternation([(ByteMatch(1),)])
    with pytest.raises(ParseError):
        Alternation(((ByteMatch(1), "x"),))
    with pytest.raises(ParseError):
        Alternation((ByteMatch(1),))


def test_alternation_depth_is_limited():
    element = Alternation(((ByteMatch(1),),))
    assert element.depth == 1
    for _ in range(MAX_DEPTH - 1):
        element = Alternation(((element,),))
    assert element.depth == MAX_DEPTH
    assert nesting_depth((element, ByteMatch(2))) == MAX_DEPTH
    with pytest.raises(ParseError):
        Alternation(((element,),))


def test_depth_does_not_affect_equality():
    a = Alternation(((ByteMatch(1),), (ByteMatch(2),)))
    b = Alternation(((ByteMatch(1),), (ByteMatch(2),)))
    assert a == b and hash(a) == hash(b)


def test_length_bounds():
    assert length_bounds(()) == (0, 0)
    assert length_bounds((ByteMatch(1), ByteMatch(0, 0))) == (2, 2)
    assert length_bounds((ByteMatch(1), Jump(2, 4), ByteMatch(2))) == (4, 6)
    assert length_bounds((ByteMatch(1), Jump(3, None), ByteMatch(2))) == (5, None)
    alternation = Alternation(((ByteMatch(1), ByteMatch(2), ByteMatch(3)), (ByteMatch(4),)))
    assert length_bounds((ByteMatch(0), alternation)) == (2, 4)
    unbounded_option = Alternation(((ByteMatch(1), Jump(0, None), ByteMatch(2)), (ByteMatch(3),)))
    assert length_bounds((unbounded_option,)) == (1, None)
    with pytest.raises(ParseError):
        length_bounds(("nope",))


def test_format_and_iterate_and_validate():
    elements = (ByteMatch(0xF4), Alternation(((ByteMatch(0x62), ByteMatch(0xB4)), (ByteMatch(0x56),))), Jump(1, 2),
                ByteMatch(0x45))
    assert format_elements(elements) == "F4 ( 62 B4 | 56 ) [1-2] 45"
    assert [b.value for b in iter_bytes(elements)] == [0xF4, 0x62, 0xB4, 0x56, 0x45]
    assert Jump(1, 2).bounded and not Jump(1, None).bounded
    assert validate_elements(list(elements)) == elements
    with pytest.raises(ParseError):
        validate_elements([ByteMatch(1), 2])
    assert nesting_depth(elements) == 1 and nesting_depth((ByteMatch(1),)) == 0
