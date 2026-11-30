from __future__ import annotations

import pytest

from deep_search.core.errors import DeepSearchError, ParseError
from deep_search.core.reader import ByteReader


def test_reads_advance_and_report_position():
    reader = ByteReader(b"\x01\x02\x03\x04")
    assert (reader.position, reader.size, reader.remaining) == (0, 4, 4)
    assert reader.read_u8() == 1
    assert reader.read(2) == b"\x02\x03"
    assert reader.position == 3 and reader.remaining == 1 and not reader.at_end()
    reader.skip(1)
    assert reader.at_end() and reader.remaining == 0


def test_accepts_bytearray_and_memoryview_and_copies():
    source = bytearray(b"ab")
    reader = ByteReader(source)
    source[0] = 0x7A
    assert reader.read(2) == b"ab"
    assert ByteReader(memoryview(b"xy")).read(2) == b"xy"


@pytest.mark.parametrize("data", ["text", 5, None, [1, 2]])
def test_rejects_non_bytes(data):
    with pytest.raises(ParseError):
        ByteReader(data)


@pytest.mark.parametrize("position", [-1, 4, True, 1.0, "0"])
def test_rejects_bad_start_position(position):
    with pytest.raises(ParseError):
        ByteReader(b"abc", position)


def test_start_position_and_seek():
    reader = ByteReader(b"abcdef", 2)
    assert reader.read(1) == b"c"
    reader.seek(0)
    assert reader.read(1) == b"a"
    reader.seek(6)
    assert reader.at_end()
    for bad in (-1, 7, None, False):
        with pytest.raises(ParseError):
            reader.seek(bad)


def test_out_of_range_reads_raise_parse_error_not_index_error():
    reader = ByteReader(b"\xff")
    reader.read_u8()
    with pytest.raises(ParseError) as info:
        reader.read_u8()
    assert info.value.position == 1
    with pytest.raises(ParseError):
        reader.read(1)
    with pytest.raises(ParseError):
        ByteReader(b"ab").read(3)
    for bad in (-1, None, 1.5, True):
        with pytest.raises(ParseError):
            ByteReader(b"ab").read(bad)
    assert issubclass(ParseError, DeepSearchError) and issubclass(ParseError, ValueError)


def test_peek_never_raises():
    reader = ByteReader(b"ab", 1)
    assert reader.peek() == ord("b")
    assert reader.peek(-1) == ord("a")
    assert reader.peek(1) is None
    assert reader.peek(-2) is None
    assert reader.peek("x") is None
    assert reader.position == 1


def test_startswith_expect_and_take_while():
    reader = ByteReader(b"/*x*/123abc")
    assert reader.startswith(b"/*")
    reader.expect(ord("/"), "'/'")
    with pytest.raises(ParseError) as info:
        reader.expect(ord("/"), "'/'")
    assert "found '*'" in str(info.value) and info.value.position == 1
    reader.seek(5)
    assert reader.take_while(lambda c: 0x30 <= c <= 0x39, 2) == b"12"
    assert reader.take_while(lambda c: 0x30 <= c <= 0x39, 10) == b"3"
    assert reader.take_while(lambda c: True, 100) == b"abc"
    with pytest.raises(ParseError) as info:
        reader.expect(0x41, "'A'")
    assert "end of input" in str(info.value)
    with pytest.raises(ParseError):
        reader.take_while(lambda c: True, -1)


def test_expect_shows_unprintable_bytes_escaped():
    with pytest.raises(ParseError) as info:
        ByteReader(b"\x00").expect(0x41, "'A'")
    assert "\\x00" in str(info.value)


def test_parse_error_message_and_position():
    error = ParseError("bad thing", 7)
    assert error.message == "bad thing" and error.position == 7
    assert str(error) == "bad thing (at offset 7)"
    assert str(ParseError("plain")) == "plain" and ParseError("plain").position is None
