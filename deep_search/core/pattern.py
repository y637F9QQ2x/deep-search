"""Pattern parsers and :func:`compile_pattern`.

Five kinds of pattern are supported:

``hex``
    Hex bytes: ``4D 5A 90 00``, ``4d5a9000``, ``\\x4D\\x5A``, ``0x4D, 0x5A`` or
    ``4D-5A``.  ``??`` (or a lone ``?``, IDA style) matches any byte; ``4?``
    and ``?D`` fix one nibble; ``b0100????`` fixes single bits and
    ``48&F8`` compares a byte under a mask.  A last token made of ``x`` and
    ``?`` (``xx??x``) is a code-style mask: ``?`` turns that byte into a
    wildcard.

``yara_hex``
    YARA hex-string syntax, optionally wrapped in ``{ }``: plain hex bytes
    with nibble wildcards (no lone ``?``, bit masks or other notations), plus
    jumps ``[N]``, ``[N-M]``, ``[N-]`` and ``[-]``, alternations
    ``( 4D 5A | 90 )``, negations ``~00``/``~4?`` and ``//`` or ``/* */``
    comments.  YARA's structural rules are enforced: a string or an
    alternative cannot start or end with a jump, ``[0]`` is invalid, and jumps
    inside alternations must be bounded and at most 200 bytes.

``regex``
    A Python ``re`` bytes regular expression.  The text may only contain
    characters U+0000-U+00FF (each becomes one byte); use ``\\xNN`` for
    anything else.  ``.`` matches any byte (``re.DOTALL``).

``string``
    Literal text encoded with one or more text encodings (``"ascii+utf16le"``,
    any stateless Python codec such as ``cp932``), optionally ignoring case,
    optionally followed by a NUL terminator, and optionally searched in
    every single-byte XOR form or in its base64 forms.

``value``
    An integer (``0x401000``, ``-1``, ``4198400``) searched as a 1, 2, 4 or 8
    byte little- or big-endian value (or both).
"""

from __future__ import annotations

import base64
import codecs
import functools
import re
from types import MappingProxyType
from typing import Dict, List, Mapping, Optional, Sequence, Tuple, Union

from .elements import Alternation, ByteMatch, Element, Jump, format_elements, length_bounds
from .errors import ParseError
from .exact import element_count
from .matcher import (
    CancelFunc,
    Match,
    Pattern,
    Variant,
    check_cancelled,
    compile_elements,
    compile_regex,
    first_bytes,
    group_label_map,
)
from .reader import ByteReader
from .textutil import printable

__all__ = [
    "ENCODINGS",
    "ENDIANS",
    "KINDS",
    "KIND_HEX",
    "KIND_REGEX",
    "KIND_STRING",
    "KIND_VALUE",
    "KIND_YARA",
    "Match",
    "Pattern",
    "STRING_VARIANTS",
    "VALUE_WIDTHS",
    "check_pattern",
    "codec_name",
    "compile_pattern",
    "hidden_by_line_comment",
    "normalize_encodings",
    "normalize_kind",
    "parse_hex",
    "parse_value",
    "parse_xor_keys",
    "parse_yara_hex",
    "slow_regex_warning",
    "string_elements",
]

KIND_HEX = "hex"
KIND_YARA = "yara_hex"
KIND_REGEX = "regex"
KIND_STRING = "string"
KIND_VALUE = "value"
KINDS = (KIND_HEX, KIND_YARA, KIND_REGEX, KIND_STRING, KIND_VALUE)

_KIND_ALIASES = MappingProxyType({
    "hex": KIND_HEX,
    "bytes": KIND_HEX,
    "yara_hex": KIND_YARA,
    "yara-hex": KIND_YARA,
    "yarahex": KIND_YARA,
    "yara": KIND_YARA,
    "regex": KIND_REGEX,
    "regexp": KIND_REGEX,
    "re": KIND_REGEX,
    "string": KIND_STRING,
    "str": KIND_STRING,
    "text": KIND_STRING,
    "value": KIND_VALUE,
    "integer": KIND_VALUE,
    "int": KIND_VALUE,
    "constant": KIND_VALUE,
})

# Named encodings; any other stateless Python text codec (cp932, euc_jp, cp037, ...) is accepted too.
ENCODINGS = ("ascii", "utf8", "utf16le", "utf16be", "utf32le", "utf32be", "latin1", "cp1252")
CODECS = MappingProxyType({
    "ascii": "ascii",
    "utf8": "utf-8",
    "utf16le": "utf-16-le",
    "utf16be": "utf-16-be",
    "utf32le": "utf-32-le",
    "utf32be": "utf-32-be",
    "latin1": "latin-1",
    "cp1252": "cp1252",
})
_ENCODING_ALIASES = MappingProxyType({
    "ascii": "ascii",
    "utf8": "utf8",
    "utf-8": "utf8",
    "utf_8": "utf8",
    "utf16le": "utf16le",
    "utf-16le": "utf16le",
    "utf-16-le": "utf16le",
    "utf_16_le": "utf16le",
    "wide": "utf16le",
    "utf16be": "utf16be",
    "utf-16be": "utf16be",
    "utf-16-be": "utf16be",
    "utf_16_be": "utf16be",
    "utf32le": "utf32le",
    "utf-32le": "utf32le",
    "utf-32-le": "utf32le",
    "utf_32_le": "utf32le",
    "utf32be": "utf32be",
    "utf-32be": "utf32be",
    "utf-32-be": "utf32be",
    "utf_32_be": "utf32be",
    "latin1": "latin1",
    "latin-1": "latin1",
    "latin_1": "latin1",
    "iso-8859-1": "latin1",
    "iso8859-1": "latin1",
    "iso8859_1": "latin1",
    "cp1252": "cp1252",
    "windows-1252": "cp1252",
    "windows1252": "cp1252",
})
# Codecs whose output for a text is not the concatenation of the output for each character.
_STATEFUL_CODECS = frozenset({"utf-16", "utf-32", "utf-8-sig", "utf-7", "idna", "punycode", "hz"})
_CODEC_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,39}")

STRING_VARIANTS = ("plain", "xor", "base64", "base64wide")
VALUE_WIDTHS = (1, 2, 4, 8)
ENDIANS = ("little", "big", "both")

MAX_PATTERN_CHARS = 16384  # length limit of any pattern text
MAX_NESTING = 32  # alternation nesting limit of the YARA parser
MAX_JUMP = 1 << 20  # largest jump bound
MAX_JUMP_DIGITS = 8
MAX_JUMP_IN_ALTERNATION = 200  # YARA's limit for jumps inside ( | )
MAX_SPAN = 1 << 24  # largest possible match length of a bounded pattern
MAX_REGEX_NESTING = 64  # group nesting limit for regular expressions
REGEX_LOOKBEHIND = 1024  # context bytes kept before each scan window for regexes
REGEX_LOOKAHEAD = 1024  # bytes read past the longest match of a regex, for (?=...), (?!...) and $
MAX_ENCODING_NAMES = 16  # names in one encoding list
MAX_ENCODING_TEXT = 256  # characters of an encoding list given as text
MAX_VARIANT_BYTES = 1 << 21  # total size of the alternatives a text string may expand to
# compile cost (see _compile_cost) the XOR forms of a text string may have together: as much as the longest XOR
# search without ignore case, whose cost is its size in bytes
MAX_VARIANT_COST = 1 << 21
MAX_VALUE_CHARS = 80

_SPACE = frozenset(b" \t\r\n\v\f")
_HEX_SEPARATORS = _SPACE | frozenset(b",-\"'")
_HEX_DIGITS = frozenset(b"0123456789abcdefABCDEF")
_DIGITS = frozenset(b"0123456789")
_YARA_ONLY = frozenset(b"[]()|~{}")
_Q = ord("?")

_ANY_BYTE = ByteMatch(0, 0)
_EXACT = tuple(ByteMatch(value) for value in range(256))  # shared elements of the 256 exact bytes (immutable)
_TOO_MANY_VARIANTS = "the text has too many variants to search at once; shorten it or narrow the XOR keys"


def _is_bool(value: object) -> bool:
    return isinstance(value, bool)


def _is_int(value: object) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


# --------------------------------------------------------------------------
# names
# --------------------------------------------------------------------------
def normalize_kind(kind: object) -> str:
    """Canonical kind name for ``kind`` (accepts aliases such as ``"yara"``)."""
    if not isinstance(kind, str):
        raise ParseError("pattern kind must be a string")
    name = _KIND_ALIASES.get(kind.strip().lower())
    if name is None:
        raise ParseError("unknown pattern kind %r; expected one of %s" % (kind, ", ".join(KINDS)))
    return name


def _concatenative(codec: str, sample: str) -> bool:
    """True when encoding ``sample`` equals encoding each of its characters and joining the results."""
    try:
        whole = sample.encode(codec)
        parts = b"".join(char.encode(codec) for char in sample)
    except (UnicodeError, LookupError, ValueError, TypeError):
        return True  # characters the codec cannot represent are reported later, per character
    return whole == parts


def _lookup_codec(name: str) -> str:
    """Canonical name of an arbitrary Python text codec usable for per-character encoding."""
    if not _CODEC_NAME.fullmatch(name):
        raise ParseError("invalid encoding name %r" % name[:40])
    try:
        info = codecs.lookup(name)
    except (LookupError, ValueError, TypeError):
        raise ParseError("unknown encoding %r; expected one of %s or a Python codec name such as cp932"
                         % (name[:40], ", ".join(ENCODINGS))) from None
    canonical = info.name
    if not getattr(info, "_is_text_encoding", True):
        raise ParseError("%r is not a text encoding" % name[:40])
    if canonical in _STATEFUL_CODECS or canonical.startswith("iso2022") or not _concatenative(canonical, "aZ09-"):
        raise ParseError(
            "encoding %r adds a byte order mark or keeps state between characters; use an encoding with a "
            "fixed byte order such as utf16le" % name[:40]
        )
    return canonical


def codec_name(name: str) -> str:
    """The Python codec used for the canonical encoding ``name``."""
    return CODECS.get(name, name)


def normalize_encodings(encoding: Union[str, Sequence[str]]) -> Tuple[str, ...]:
    """Canonical encoding names; ``"ascii+utf16le"`` or a list select several."""
    if isinstance(encoding, str):
        if len(encoding) > MAX_ENCODING_TEXT:
            raise ParseError("encoding list too long")
        names: Sequence[object] = re.split(r"[+,|\s]+", encoding.strip())
    elif isinstance(encoding, (list, tuple)):
        names = encoding
    else:
        raise ParseError("encoding must be a string or a list of strings")
    if len(names) > MAX_ENCODING_NAMES:
        raise ParseError("too many encoding names")
    result: List[str] = []
    for name in names:
        if not isinstance(name, str):
            raise ParseError("encoding names must be strings")
        name = name.strip()
        if not name:
            continue
        canonical = _ENCODING_ALIASES.get(name.lower())
        if canonical is None:
            canonical = _lookup_codec(name)
            canonical = _ENCODING_ALIASES.get(canonical, canonical)
        if canonical not in result:
            result.append(canonical)
    if not result:
        raise ParseError("no encoding given")
    return tuple(result)


# --------------------------------------------------------------------------
# shared lexing helpers
# --------------------------------------------------------------------------
def _ascii(text: str, what: str) -> bytes:
    try:
        return text.encode("ascii")
    except UnicodeEncodeError as exc:
        raise ParseError("%s may only contain ASCII characters" % what, exc.start) from None


def _nibble(char: int) -> Optional[int]:
    if char == _Q:
        return None
    return int(chr(char), 16)


def _byte_from_pair(high: int, low: int, position: int, negated: bool = False) -> ByteMatch:
    high_value = _nibble(high)
    low_value = _nibble(low)
    mask = (0xF0 if high_value is not None else 0) | (0x0F if low_value is not None else 0)
    value = ((high_value or 0) << 4) | (low_value or 0)
    if negated and mask == 0:
        raise ParseError("~?? is not allowed: a negated wildcard can never match", position)
    return ByteMatch(value, mask, negated)


def _shown(char: int) -> str:
    return chr(char) if 0x20 < char < 0x7F else "\\x%02x" % char


def _unexpected(char: int, position: int, yara_hint: bool) -> ParseError:
    if yara_hint and char in _YARA_ONLY:
        return ParseError("'%s' is YARA hex syntax; use the YARA hex pattern type" % _shown(char), position)
    return ParseError("invalid character '%s' in hex pattern" % _shown(char), position)


def _is_pattern_char(char: int) -> bool:
    return char in _HEX_DIGITS or char == _Q


# --------------------------------------------------------------------------
# plain hex
# --------------------------------------------------------------------------
def _pairs(group: bytes, start: int) -> List[ByteMatch]:
    """Bytes of a run of hex digit pairs with nibble wildcards (``4D5A??``)."""
    for index, char in enumerate(group):
        if not _is_pattern_char(char):
            raise _unexpected(char, start + index, True)
    if len(group) % 2:
        raise ParseError("incomplete byte: hex bytes need two digits", start + len(group) - 1)
    return [_byte_from_pair(group[index], group[index + 1], start + index) for index in range(0, len(group), 2)]


def _escapes(group: bytes, start: int) -> List[ByteMatch]:
    r"""Bytes of C-style escapes: ``\x48\x8B\x??``."""
    result: List[ByteMatch] = []
    index = 0
    while index < len(group):
        if group[index : index + 2] not in (b"\\x", b"\\X"):
            raise ParseError("expected \\x followed by two hex digits", start + index)
        pair = group[index + 2 : index + 4]
        if len(pair) < 2 or not all(_is_pattern_char(char) for char in pair):
            raise ParseError("\\x needs two hex digits", start + index)
        result.append(_byte_from_pair(pair[0], pair[1], start + index + 2))
        index += 4
    return result


def _prefixed(group: bytes, start: int) -> ByteMatch:
    """One byte written as ``0x4D`` or ``0x5``."""
    digits = group[2:]
    if not 1 <= len(digits) <= 2:
        raise ParseError("0x must be followed by one or two hex digits (one byte per 0x)", start)
    if len(digits) == 1:
        digits = b"0" + digits
    for index, char in enumerate(digits):
        if not _is_pattern_char(char):
            raise _unexpected(char, start + 2 + index, True)
    return _byte_from_pair(digits[0], digits[1], start + 2)


def _bits(group: bytes, start: int) -> ByteMatch:
    """One byte written bit by bit, most significant first: ``b0100????``."""
    value = mask = 0
    for index, char in enumerate(group[1:]):
        bit = 0x80 >> index
        if char == ord("1"):
            value |= bit
            mask |= bit
        elif char == ord("0"):
            mask |= bit
        elif char != _Q:
            raise ParseError("a bit pattern holds only 0, 1 and ?", start + 1 + index)
    return ByteMatch(value, mask)


def _masked(group: bytes, start: int) -> ByteMatch:
    """One byte compared under a mask: ``48&F8``."""
    value_text, _sep, mask_text = group.partition(b"&")
    if len(value_text) != 2 or len(mask_text) != 2 or not all(c in _HEX_DIGITS for c in value_text + mask_text):
        raise ParseError("a masked byte is written as two hex digits, '&' and a two-digit mask (48&F8)", start)
    mask = int(mask_text, 16)
    return ByteMatch(int(value_text, 16) & mask, mask)


def _is_mask_token(group: bytes) -> bool:
    lowered = group.lower()
    return b"x" in lowered and all(char in b"x?" for char in lowered)


def parse_hex(text: str) -> Tuple[ByteMatch, ...]:
    """Parse a plain hex pattern into byte elements (see the module documentation for the notations)."""
    if not isinstance(text, str):
        raise ParseError("pattern text must be a string")
    if len(text) > MAX_PATTERN_CHARS:
        raise ParseError("pattern longer than %d characters" % MAX_PATTERN_CHARS)
    reader = ByteReader(_ascii(text, "a hex pattern"))
    elements: List[ByteMatch] = []
    mask: Optional[Tuple[bytes, int]] = None
    while True:
        reader.take_while(lambda char: char in _HEX_SEPARATORS, MAX_PATTERN_CHARS)
        if reader.at_end():
            break
        start = reader.position
        group = reader.take_while(lambda char: char not in _HEX_SEPARATORS, MAX_PATTERN_CHARS)
        if mask is not None:
            raise ParseError("a code-style mask (xx??) must be the last part of the pattern", mask[1])
        if group == b"?":
            elements.append(_ANY_BYTE)
        elif elements and _is_mask_token(group):
            mask = (group.lower(), start)
        elif group[:2] in (b"\\x", b"\\X"):
            elements.extend(_escapes(group, start))
        elif group[:2] in (b"0x", b"0X"):
            elements.append(_prefixed(group, start))
        elif b"&" in group:
            elements.append(_masked(group, start))
        elif len(group) == 9 and group[:1] in (b"b", b"B") and all(char in b"01?" for char in group[1:]):
            elements.append(_bits(group, start))
        else:
            elements.extend(_pairs(group, start))
    if not elements:
        raise ParseError("empty hex pattern")
    if mask is not None:
        letters, position = mask
        if len(letters) != len(elements):
            raise ParseError(
                "the mask has %d characters but the pattern has %d bytes" % (len(letters), len(elements)), position
            )
        elements = [_ANY_BYTE if letter == _Q else element for letter, element in zip(letters, elements)]
    return tuple(elements)


# --------------------------------------------------------------------------
# YARA hex strings
# --------------------------------------------------------------------------
def _skip_layout(reader: ByteReader) -> None:
    """Skip whitespace and comments."""
    while True:
        reader.take_while(lambda char: char in _SPACE, MAX_PATTERN_CHARS)
        if reader.startswith(b"//"):
            reader.take_while(lambda char: char != 0x0A, MAX_PATTERN_CHARS)
            continue
        if reader.startswith(b"/*"):
            start = reader.position
            reader.skip(2)
            while not reader.startswith(b"*/"):
                if reader.at_end():
                    raise ParseError("unterminated comment", start)
                reader.skip(1)
            reader.skip(2)
            continue
        return


def _read_number(reader: ByteReader) -> Optional[int]:
    start = reader.position
    digits = reader.take_while(lambda char: char in _DIGITS, MAX_JUMP_DIGITS + 1)
    if not digits:
        return None
    if len(digits) > MAX_JUMP_DIGITS:
        raise ParseError("jump length too large (maximum %d)" % MAX_JUMP, start)
    value = int(digits)
    if value > MAX_JUMP:
        raise ParseError("jump length %d exceeds the maximum of %d" % (value, MAX_JUMP), start)
    return value


def _parse_jump(reader: ByteReader, inside_alternation: bool) -> Jump:
    start = reader.position
    reader.expect(ord("["), "'['")
    reader.take_while(lambda char: char in _SPACE, MAX_PATTERN_CHARS)
    low = _read_number(reader)
    reader.take_while(lambda char: char in _SPACE, MAX_PATTERN_CHARS)
    char = reader.peek()
    high: Optional[int]
    if char == ord("]"):
        reader.skip(1)
        if low is None:
            raise ParseError("empty jump []", start)
        if low == 0:
            raise ParseError("invalid jump length [0]", start)
        high = low
    elif char == ord("-"):
        reader.skip(1)
        reader.take_while(lambda char: char in _SPACE, MAX_PATTERN_CHARS)
        high = _read_number(reader)
        reader.take_while(lambda char: char in _SPACE, MAX_PATTERN_CHARS)
        if reader.peek() != ord("]"):
            if reader.at_end():
                raise ParseError("unterminated jump: missing ']'", start)
            raise ParseError("invalid character in jump", reader.position)
        reader.skip(1)
        if low is None:
            if high is not None:
                raise ParseError("invalid jump [-%d]; write [0-%d]" % (high, high), start)
            low = 0
    elif char is None:
        raise ParseError("unterminated jump: missing ']'", start)
    else:
        raise ParseError("invalid character in jump", reader.position)
    if high is not None and high < low:
        raise ParseError("invalid jump range [%d-%d]" % (low, high), start)
    if inside_alternation:
        if high is None:
            raise ParseError("unbounded jumps are not allowed inside an alternation", start)
        if high > MAX_JUMP_IN_ALTERNATION:
            raise ParseError(
                "jumps over %d bytes are not allowed inside an alternation" % MAX_JUMP_IN_ALTERNATION, start
            )
    return Jump(low, high)


def _parse_byte(reader: ByteReader) -> ByteMatch:
    start = reader.position
    negated = reader.peek() == ord("~")
    if negated:
        reader.skip(1)
    first = reader.peek()
    second = reader.peek(1)
    if first is None:
        raise ParseError("expected a byte after '~'", reader.position)
    if not _is_pattern_char(first):
        if negated:
            raise ParseError("expected a byte after '~'", reader.position)
        raise _unexpected(first, reader.position, False)
    if second is None or not _is_pattern_char(second):
        raise ParseError("incomplete byte: hex bytes need two digits", reader.position)
    reader.skip(2)
    return _byte_from_pair(first, second, start, negated)


def _parse_sequence(reader: ByteReader, depth: int, inside_alternation: bool) -> Tuple[Element, ...]:
    items: List[Tuple[Element, int]] = []
    while True:
        _skip_layout(reader)
        char = reader.peek()
        if char is None or char in (ord("|"), ord(")"), ord("}")):
            break
        position = reader.position
        if char == ord("["):
            items.append((_parse_jump(reader, inside_alternation), position))
        elif char == ord("("):
            items.append((_parse_alternation(reader, depth + 1), position))
        else:
            items.append((_parse_byte(reader), position))
    if not items:
        raise ParseError("empty alternative" if inside_alternation else "empty hex string", reader.position)
    if isinstance(items[0][0], Jump):
        raise ParseError("a hex string or alternative cannot start with a jump", items[0][1])
    if isinstance(items[-1][0], Jump):
        raise ParseError("a hex string or alternative cannot end with a jump", items[-1][1])
    return tuple(element for element, _position in items)


def _parse_alternation(reader: ByteReader, depth: int) -> Alternation:
    start = reader.position
    if depth > MAX_NESTING:
        raise ParseError("alternations nested deeper than %d levels" % MAX_NESTING, start)
    reader.expect(ord("("), "'('")
    options: List[Tuple[Element, ...]] = []
    while True:
        options.append(_parse_sequence(reader, depth, True))
        _skip_layout(reader)
        char = reader.peek()
        if char == ord("|"):
            reader.skip(1)
            continue
        if char == ord(")"):
            reader.skip(1)
            return Alternation(tuple(options))
        if char is None:
            raise ParseError("unterminated alternation: missing ')'", start)
        raise ParseError("unexpected '%s' inside an alternation" % _shown(char), reader.position)


def parse_yara_hex(text: str) -> Tuple[Element, ...]:
    """Parse a YARA hex string (with or without the surrounding braces)."""
    if not isinstance(text, str):
        raise ParseError("pattern text must be a string")
    if len(text) > MAX_PATTERN_CHARS:
        raise ParseError("pattern longer than %d characters" % MAX_PATTERN_CHARS)
    reader = ByteReader(_ascii(text, "a YARA hex string"))
    _skip_layout(reader)
    braced = reader.peek() == ord("{")
    if braced:
        reader.skip(1)
    elements = _parse_sequence(reader, 0, False)
    _skip_layout(reader)
    char = reader.peek()
    if braced:
        if char != ord("}"):
            if char is None:
                raise ParseError("missing closing '}'", reader.position)
            raise ParseError("unexpected '%s'" % _shown(char), reader.position)
        reader.skip(1)
        _skip_layout(reader)
        char = reader.peek()
    if char is not None:
        raise ParseError("unexpected '%s'" % _shown(char), reader.position)
    return elements


_HEXISH = re.compile(r"(?<![0-9A-Za-z])[0-9A-Fa-f?]{2}(?![0-9A-Za-z])")


def hidden_by_line_comment(text: str) -> Optional[str]:
    """The hex-looking text a ``//`` comment hides in a one-line YARA string, or ``None``.

    ``//`` comments run to the end of the line, so in a pattern typed or
    pasted as a single line they swallow everything after them; ``4D 5A //
    MZ 90 00`` then searches only ``4D 5A``.  Returns the hidden part so the
    caller can warn about it.
    """
    if not isinstance(text, str) or "\n" in text:
        return None
    index = text.find("//")
    while index >= 0:
        if text.rfind("/*", 0, index) <= text.rfind("*/", 0, index):  # not inside a /* */ comment
            hidden = text[index + 2 :].strip()
            return hidden if _HEXISH.search(hidden) else None
        index = text.find("//", index + 2)
    return None


# --------------------------------------------------------------------------
# text strings
# --------------------------------------------------------------------------
@functools.lru_cache(maxsize=1)
def _fold_classes() -> Mapping[int, Tuple[str, ...]]:
    """Case-equivalence classes of every code point that has another case form.

    Two characters are equivalent when one is the single-character
    ``lower()``, ``upper()`` or ``casefold()`` of the other, closed
    transitively: ``k``/``K``/KELVIN SIGN, ``s``/``S``/LONG S,
    sigma/SIGMA/final sigma.  Built once, on first use (about 0.3 s).
    """
    parent: Dict[int, int] = {}

    def find(code: int) -> int:
        root = code
        while parent.get(root, root) != root:
            root = parent[root]
        while code != root:
            parent[code], code = root, parent[code]
        return root

    for code in range(0x110000):
        if 0xD800 <= code < 0xE000:
            continue
        char = chr(code)
        for other in (char.lower(), char.upper(), char.casefold()):
            if len(other) == 1 and other != char:
                first, second = find(code), find(ord(other))
                parent.setdefault(first, first)
                parent.setdefault(second, second)
                if first != second:
                    parent[max(first, second)] = min(first, second)
    members: Dict[int, List[int]] = {}
    for code in parent:
        members.setdefault(find(code), []).append(code)
    classes: Dict[int, Tuple[str, ...]] = {}
    for group in members.values():
        chars = tuple(chr(code) for code in sorted(group))
        for code in group:
            classes[code] = chars
    return MappingProxyType(classes)


def _case_variants(char: str) -> Tuple[str, ...]:
    """``char`` followed by every other member of its case-equivalence class."""
    members = _fold_classes().get(ord(char), ())
    return (char,) + tuple(member for member in members if member != char)


def _literal(data: bytes) -> Tuple[ByteMatch, ...]:
    return tuple(_EXACT[value] for value in data)


def _variants(encoded: Sequence[bytes]) -> Tuple[Element, ...]:
    """Elements matching any of the byte strings ``encoded`` (the case variants of one character).

    Variants that differ in a single byte position (``48 00`` / ``68 00``)
    share their common bytes and become one byte set, which compiles to a
    character class instead of a slower regex alternation.
    """
    first = encoded[0]
    if len(encoded) == 1:
        return _literal(first)
    if all(len(data) == len(first) for data in encoded):
        differing = [index for index in range(len(first)) if len({data[index] for data in encoded}) > 1]
        if len(differing) == 1:
            index = differing[0]
            # distinct variants that agree everywhere else differ at ``index``
            choice = Alternation(tuple((_EXACT[data[index]],) for data in encoded))
            return _literal(first[:index]) + (choice,) + _literal(first[index + 1 :])
    return (Alternation(tuple(_literal(data) for data in encoded)),)


def _check_text(text: object) -> str:
    if not isinstance(text, str):
        raise ParseError("search text must be a string")
    if not text:
        raise ParseError("empty search string")
    if len(text) > MAX_PATTERN_CHARS:
        raise ParseError("search text longer than %d characters" % MAX_PATTERN_CHARS)
    return text


def _encode_char(char: str, codec: str, name: str, index: int) -> bytes:
    try:
        data = char.encode(codec)
    except (UnicodeError, LookupError, ValueError):
        raise ParseError("character %r cannot be encoded as %s" % (char, name), index) from None
    if not data:
        raise ParseError("character %r encodes to nothing in %s" % (char, name), index)
    return data


def _encoded_sequence(text: str, name: str, ignore_case: bool, null_terminated: bool) -> Tuple[Element, ...]:
    codec = codec_name(name)
    if not _concatenative(codec, text):
        raise ParseError("encoding %s keeps state between characters, so this text cannot be searched with it" % name)
    sequence: List[Element] = []
    for index, char in enumerate(text):
        encoded = [_encode_char(char, codec, name, index)]
        if ignore_case:
            for variant in _case_variants(char)[1:]:
                try:
                    data = variant.encode(codec)
                except (UnicodeError, LookupError, ValueError):
                    continue
                if data and data not in encoded:
                    encoded.append(data)
        sequence.extend(_variants(encoded))
    if null_terminated:
        sequence.extend(_literal(_encode_char("\0", codec, name, len(text))))
    return tuple(sequence)


def string_elements(
    text: str,
    encoding: Union[str, Sequence[str]] = "ascii",
    ignore_case: bool = False,
    *,
    null_terminated: bool = False,
) -> Tuple[Element, ...]:
    """Elements matching ``text`` in each of the requested encodings."""
    text = _check_text(text)
    sequences: List[Tuple[Element, ...]] = []
    for name in normalize_encodings(encoding):
        sequence = _encoded_sequence(text, name, ignore_case, null_terminated)
        if sequence not in sequences:
            sequences.append(sequence)
    if len(sequences) == 1:
        return sequences[0]
    return (Alternation(tuple(sequences)),)


def _xor_element(element: Element, key: int) -> Element:
    """``element`` for data that was XORed with ``key``."""
    if isinstance(element, ByteMatch):
        if element.is_exact:
            return _EXACT[element.value ^ key]
        return ByteMatch(element.value ^ (key & element.mask), element.mask, element.negated)
    if isinstance(element, Alternation):
        return Alternation(tuple(tuple(_xor_element(item, key) for item in option) for option in element.options))
    return element


def _base64_forms(data: bytes) -> List[bytes]:
    """The base64 text of ``data`` at each of the three alignments, cut to the characters it fully determines."""
    forms: List[bytes] = []
    for shift, drop in ((0, 0), (1, 2), (2, 3)):
        encoded = base64.b64encode(b"\0" * shift + data).rstrip(b"=")
        if (shift + len(data)) % 3:
            encoded = encoded[:-1]  # the last character also depends on the following bytes
        encoded = encoded[drop:]
        if encoded and encoded not in forms:
            forms.append(encoded)
    return forms


def parse_xor_keys(keys: object) -> Tuple[int, int]:
    """``(low, high)`` from ``(low, high)``, ``"1-255"``, ``"0x20"`` or ``"0x01-0x7f"``."""
    if isinstance(keys, (tuple, list)) and len(keys) == 2 and all(_is_int(key) for key in keys):
        low, high = keys
    elif isinstance(keys, str) and len(keys) <= 40:
        low_text, separator, high_text = keys.strip().partition("-")
        try:
            low = int(low_text.strip(), 0)
            high = int(high_text.strip(), 0) if separator else low
        except ValueError:
            raise ParseError("XOR keys are a number or a range such as 1-255 or 0x01-0x7f") from None
    else:
        raise ParseError("XOR keys are a number or a range such as 1-255")
    if not 0 <= low <= high <= 0xFF:
        raise ParseError("XOR keys must be a range within 0-255")
    return low, high


def _compile_cost(sequence: Tuple[Element, ...], size: int) -> int:
    """How long ``sequence`` (``size`` bytes long at least) takes to compile, in literal bytes.

    A literal byte is one element and costs 1.  Each element that ignore
    case adds (a case alternation and its options) costs 2 more: ``[Aa]``
    is 3 elements for 1 byte, and compiling it takes about as long as 5
    literal bytes.  Without ignore case the cost is the size.
    """
    return 2 * element_count(sequence) - size


def _string_plan(
    text: str,
    encodings: Sequence[str],
    ignore_case: bool,
    variant: str,
    xor_keys: Tuple[int, int],
    null_terminated: bool,
    cancelled: Optional[CancelFunc] = None,
) -> Tuple[List[Tuple[str, Tuple[Element, ...]]], List[Tuple[str, bytes]]]:
    """Check a text string and the size of all its forms without building any XOR or base64 form.

    Returns the distinct plain sequences ``(encoding, elements)`` and, for the
    base64 variants, ``(label, bytes)`` of every base64 form.  Raises
    :class:`ParseError` for a character an encoding cannot represent, for
    ignore case with base64, and - before anything big is built - when the
    forms would together be longer than MAX_VARIANT_BYTES (the same total
    :func:`_compile_string` checks once they exist, so the accepted inputs
    are the same) or, for XOR forms, would together cost more than
    MAX_VARIANT_COST to compile (:func:`_compile_cost`: with ignore case a
    byte costs more).  ``cancelled()`` is polled between the encodings.
    """
    several = len(encodings) > 1
    capped = variant in ("plain", "xor")  # a XOR form is as long as its plain form
    plain: List[Tuple[str, Tuple[Element, ...]]] = []
    size = 0
    cost = 0
    for name in encodings:
        check_cancelled(cancelled)
        sequence = _encoded_sequence(text, name, ignore_case, null_terminated)
        if all(sequence != existing for _label, existing in plain):
            plain.append((name, sequence))
            length = length_bounds(sequence)[0]
            size += length
            if capped and size > MAX_VARIANT_BYTES:
                raise ParseError(_TOO_MANY_VARIANTS)
            if variant == "xor":
                cost += _compile_cost(sequence, length)
    if variant == "xor":
        low, high = xor_keys
        keys = high - low + 1
        if size * keys > MAX_VARIANT_BYTES or cost * keys > MAX_VARIANT_COST:
            raise ParseError(_TOO_MANY_VARIANTS)
    if capped:
        return plain, []
    if ignore_case:
        raise ParseError("ignore case cannot be combined with base64 (the case changes every base64 character)")
    encoded: List[Tuple[str, bytes]] = []
    total = 0
    for name in encodings:
        codec = codec_name(name)
        data = b"".join(_encode_char(char, codec, name, index) for index, char in enumerate(text))
        if null_terminated:
            data += _encode_char("\0", codec, name, len(text))
        for form in _base64_forms(data):
            label = "base64" + (" " + name if several else "")
            encoded.append((label, form))
            total += len(form)
            if variant == "base64wide":
                wide = form.decode("ascii").encode("utf-16-le")
                encoded.append((label + " wide", wide))
                total += len(wide)
    if total > MAX_VARIANT_BYTES:
        raise ParseError(_TOO_MANY_VARIANTS)
    if not encoded:
        raise ParseError("the text is too short to have a base64 form")  # pragma: no cover - 1 byte gives one
    return plain, encoded


def _string_variants(
    text: str,
    encodings: Sequence[str],
    ignore_case: bool,
    variant: str,
    xor_keys: Tuple[int, int],
    null_terminated: bool,
    cancelled: Optional[CancelFunc] = None,
) -> List[Tuple[str, Tuple[Element, ...]]]:
    """``(label, elements)`` of every alternative form of a text string, in matching order.

    ``cancelled()`` is polled between the encodings and the XOR keys
    (:class:`CompileCancelled` is raised when it asks to stop).
    """
    several = len(encodings) > 1
    plain, encoded = _string_plan(text, encodings, ignore_case, variant, xor_keys, null_terminated, cancelled)
    if variant == "plain":
        return plain if several else [("", plain[0][1])]
    if variant == "xor":
        result: List[Tuple[str, Tuple[Element, ...]]] = []
        low, high = xor_keys
        for key in range(low, high + 1):
            check_cancelled(cancelled)
            for name, sequence in plain:
                label = "xor 0x%02x" % key + (" " + name if several else "")
                result.append((label, tuple(_xor_element(element, key) for element in sequence)))
        return result
    return [(label, _literal(data)) for label, data in encoded]


# --------------------------------------------------------------------------
# integer values
# --------------------------------------------------------------------------
_PREFIXES = (("0x", 16), ("0b", 2), ("0o", 8))


def parse_value(text: object) -> int:
    """An integer written in decimal, ``0x`` hex, ``0b`` binary or ``0o`` octal, optionally negative."""
    if not isinstance(text, str):
        raise ParseError("the value must be text")
    body = text.strip().replace("_", "")
    if not body or len(body) > MAX_VALUE_CHARS:
        raise ParseError("enter an integer such as 0x401000, 4198400 or -1")
    negative = body[0] == "-"
    if body[0] in "+-":
        body = body[1:]
    base = 10
    for prefix, prefix_base in _PREFIXES:
        if body.lower().startswith(prefix):
            body, base = body[2:], prefix_base
            break
    digits = "0123456789abcdef"[:base]
    if not body or any(char not in digits for char in body.lower()):
        raise ParseError("%r is not an integer; write it as 0x401000, 4198400 or -1" % text.strip()[:40])
    value = int(body, base)
    return -value if negative else value


def value_bytes(value: int, width: int, endian: str) -> List[Tuple[str, bytes]]:
    """``(label, bytes)`` of ``value`` stored in ``width`` bytes with the requested byte order(s)."""
    if width not in VALUE_WIDTHS:
        raise ParseError("value width must be one of %s bytes" % ", ".join(map(str, VALUE_WIDTHS)))
    if endian not in ENDIANS:
        raise ParseError("byte order must be one of %s" % ", ".join(ENDIANS))
    bits = 8 * width
    if not -(1 << (bits - 1)) <= value < (1 << bits):
        raise ParseError("%d does not fit in %d bits" % (value, bits))
    unsigned = value % (1 << bits)
    forms = []
    for order in (("little", "big") if endian == "both" else (endian,)):
        data = unsigned.to_bytes(width, order)
        if all(data != existing for _label, existing in forms):
            forms.append((order + " endian", data))
    return forms


# --------------------------------------------------------------------------
# regular expressions
# --------------------------------------------------------------------------
def _check_regex_nesting(source: bytes) -> None:
    """Reject group nesting deeper than MAX_REGEX_NESTING before ``re`` recurses into it."""
    depth = 0
    index = 0
    size = len(source)
    in_class = False
    while index < size:
        char = source[index]
        if char == 0x5C:  # backslash escape
            index += 2
            continue
        if in_class:
            if char == 0x5D:
                in_class = False
            index += 1
            continue
        if char == 0x5B:
            in_class = True
            index += 1
            if index < size and source[index] == 0x5E:
                index += 1
            if index < size and source[index] == 0x5D:
                index += 1  # a leading ']' is literal
            continue
        if char == 0x28:
            depth += 1
            if depth > MAX_REGEX_NESTING:
                raise ParseError("regular expression nested deeper than %d groups" % MAX_REGEX_NESTING, index)
        elif char == 0x29 and depth:
            depth -= 1
        index += 1


def _parser_module():
    """``re._parser`` (Python 3.11+) or ``sre_parse`` (Python 3.10); both are private."""
    return getattr(re, "_parser", None) or getattr(re, "sre_parse", None)


def _regex_width(source: bytes, flags: int) -> Tuple[Optional[int], Optional[int]]:
    """``(min, max)`` match length from the standard library's regex parser.

    Any failure of the private parser just means "unknown" (``(None, None)``).
    """
    parser = _parser_module()
    if parser is None:
        return None, None
    try:
        low, high = parser.parse(source, flags).getwidth()
        low, high = int(low), int(high)
    except Exception:
        return None, None
    if low < 0 or high < low:
        return None, None
    return low, (high if high <= MAX_SPAN else None)


def _edge_anchor(parser, subpattern, first: bool, depth: int = 0) -> bool:
    """True when every way through ``subpattern`` begins (``first``) or ends with a range anchor."""
    try:
        items = list(subpattern.data if hasattr(subpattern, "data") else subpattern)
    except Exception:
        return False
    if not items or depth > 2 * MAX_REGEX_NESTING:
        return False
    op, argument = items[0] if first else items[-1]
    if op == parser.AT:
        wanted = (parser.AT_BEGINNING, parser.AT_BEGINNING_STRING) if first else (parser.AT_END, parser.AT_END_STRING)
        return argument in wanted
    if op == parser.SUBPATTERN:
        add_flags = argument[1] if len(argument) == 4 else 0
        return not add_flags & re.MULTILINE and _edge_anchor(parser, argument[-1], first, depth + 1)
    if op == parser.BRANCH:
        branches = argument[1]
        return bool(branches) and all(_edge_anchor(parser, branch, first, depth + 1) for branch in branches)
    atomic = getattr(parser, "ATOMIC_GROUP", None)
    if atomic is not None and op == atomic:
        return _edge_anchor(parser, argument, first, depth + 1)
    return False


def _regex_anchors(source: bytes, flags: int) -> Tuple[bool, bool]:
    """``(start_anchored, end_anchored)`` of a regex (``(False, False)`` when unknown)."""
    parser = _parser_module()
    if parser is None:
        return False, False
    try:
        tree = parser.parse(source, flags)
        if tree.state.flags & re.MULTILINE:
            return False, False
        return _edge_anchor(parser, tree, True), _edge_anchor(parser, tree, False)
    except Exception:
        return False, False


def _items(subpattern) -> list:
    return list(subpattern.data if hasattr(subpattern, "data") else subpattern)


def _children(parser, op, argument) -> List[Tuple[object, bool]]:
    """The sub-sequences of one parsed regex item, each with whether it repeats (is followed by itself)."""
    repeats = [getattr(parser, name, None) for name in ("MAX_REPEAT", "MIN_REPEAT", "POSSESSIVE_REPEAT")]
    if op == parser.SUBPATTERN:
        return [(argument[-1], False)]
    if op == parser.BRANCH:
        return [(branch, False) for branch in argument[1]]
    if op in repeats:
        return [(argument[2], argument[1] > 1)]
    if op == getattr(parser, "ATOMIC_GROUP", None):
        return [(argument, False)]
    if op in (parser.ASSERT, parser.ASSERT_NOT):
        return [(argument[1], False)]
    if op == parser.GROUPREF_EXISTS:
        return [(branch, False) for branch in argument[1:] if branch is not None]
    return []


def _end_sensitive_items(parser, subpattern, depth: int = 0) -> bool:
    if depth > 2 * MAX_REGEX_NESTING:
        return True
    ends = (parser.AT_END, parser.AT_END_LINE, parser.AT_END_STRING)
    for op, argument in _items(subpattern):
        if op == parser.AT and argument in ends:
            return True
        if op in (parser.ASSERT, parser.ASSERT_NOT) and argument[0] == 1:
            return True  # a lookahead may look past any window
        if any(_end_sensitive_items(parser, child, depth + 1) for child, _repeats in _children(parser, op, argument)):
            return True
    return False


def _regex_end_sensitive(source: bytes, flags: int) -> bool:
    """True when a match may depend on where the searched buffer ends (``$``, ``\\Z``, lookahead, or unknown)."""
    parser = _parser_module()
    if parser is None:
        return True
    try:
        return _end_sensitive_items(parser, parser.parse(source, flags))
    except Exception:
        return True


def _unbounded_items(parser, subpattern, followed: bool, overlapping: bool, depth: int = 0) -> bool:
    if depth > 2 * MAX_REGEX_NESTING:
        return False
    repeats = [getattr(parser, name, None) for name in ("MAX_REPEAT", "MIN_REPEAT", "POSSESSIVE_REPEAT")]
    unbounded = getattr(parser, "MAXREPEAT", None)
    items = _items(subpattern)
    for index, (op, argument) in enumerate(items):
        after = followed or index + 1 < len(items)
        if op in repeats and argument[1] == unbounded and (after or overlapping):
            return True
        for child, repeats_itself in _children(parser, op, argument):
            if _unbounded_items(parser, child, after or repeats_itself, overlapping, depth + 1):
                return True
    return False


def slow_regex_warning(text: str, overlapping: bool = False) -> Optional[str]:
    """A warning when a regular expression can take time quadratic in a run of bytes, else ``None``.

    An unbounded repeat (``*``, ``+``, ``{n,}``) that is followed by more
    pattern - ``[\\x20-\\x7e]{8,}\\x00``, ``.*PE`` - rescans a long run of
    the bytes it accepts from every start position inside the run when the
    rest does not match.  In overlapping mode any unbounded repeat does.
    """
    if not isinstance(text, str):
        return None
    parser = _parser_module()
    if parser is None:
        return None
    try:
        tree = parser.parse(text.encode("latin-1"), re.DOTALL)
        slow = _unbounded_items(parser, tree, False, overlapping)
    except Exception:
        return None
    if not slow:
        return None
    where = "an unbounded repeat (*, + or {n,})" + ("" if overlapping else " followed by more pattern")
    return ("The regular expression has %s. Over a long run of bytes that the repeat accepts, the search restarts "
            "at every byte of the run and rescans it, so it slows down with the square of the run length (minutes "
            "per megabyte for runs of 100 KB) and a cancel only takes effect when Python's regex engine returns. "
            "A bounded repeat such as {8,256} avoids this." % where)


def _compile_regex_pattern(text: str, ignore_case: bool, overlapping: bool) -> Pattern:
    if not text:
        raise ParseError("empty regular expression")
    try:
        source = text.encode("latin-1")
    except UnicodeEncodeError as exc:
        raise ParseError(
            "regular expressions may only contain characters U+0000-U+00FF; write other bytes as \\xNN", exc.start
        ) from None
    _check_regex_nesting(source)
    flags = re.DOTALL | (re.IGNORECASE if ignore_case else 0)
    regex = compile_regex(source, flags)
    low, high = _regex_width(source, flags)
    if low == 0:
        raise ParseError("the regular expression can match an empty string; it must match at least one byte")
    start_anchored, end_anchored = _regex_anchors(source, flags)
    return Pattern(
        kind=KIND_REGEX,
        source=text,
        regex=regex,
        min_length=low if low is not None else 1,
        max_length=high,
        canonical=text,
        elements=None,
        overlapping=overlapping,
        lookbehind=REGEX_LOOKBEHIND,
        lookahead=REGEX_LOOKAHEAD,
        start_anchored=start_anchored,
        end_anchored=end_anchored,
        group_names=group_label_map(regex),
        end_sensitive=_regex_end_sensitive(source, flags),
    )


# --------------------------------------------------------------------------
# entry point
# --------------------------------------------------------------------------
def pattern_from_elements(
    kind: str,
    source: str,
    elements: Sequence[Element],
    overlapping: bool = False,
    canonical: Optional[str] = None,
    variants: Sequence[Tuple[str, Sequence[Element]]] = (),
    cancelled: Optional[CancelFunc] = None,
) -> Pattern:
    """Compile already-parsed elements (checked against the span limit).

    ``cancelled()`` is polled between the steps and while the regex is
    compiled (:class:`CompileCancelled` is raised when it asks to stop).
    """
    elements = tuple(elements)
    if not elements:
        raise ParseError("empty pattern")
    low, high = length_bounds(elements)
    if low < 1:
        raise ParseError("the pattern can match an empty string")
    if low > MAX_SPAN or (high is not None and high > MAX_SPAN):
        raise ParseError("the pattern can span more than %d bytes" % MAX_SPAN)
    check_cancelled(cancelled)
    regex = compile_regex(compile_elements(elements), re.DOTALL, cancelled)
    compiled = tuple(Variant(label, tuple(items), first_bytes(tuple(items))) for label, items in variants)
    return Pattern(
        kind=kind,
        source=source,
        regex=regex,
        min_length=low,
        max_length=high,
        canonical=format_elements(elements) if canonical is None else canonical,
        elements=elements,
        overlapping=overlapping,
        lookbehind=0,
        lookahead=0,
        variants=compiled,
    )


def _string_label(text: str, encodings: Sequence[str], ignore_case: bool, variant: str = "plain",
                  xor_keys: Tuple[int, int] = (1, 255), null_terminated: bool = False) -> str:
    extra = ["+".join(encodings)]
    if ignore_case:
        extra.append("ignore case")
    if null_terminated:
        extra.append("NUL-terminated")
    if variant == "xor":
        extra.append("xor 0x%02x-0x%02x" % xor_keys if xor_keys[0] != xor_keys[1] else "xor 0x%02x" % xor_keys[0])
    elif variant != "plain":
        extra.append("base64 and base64 wide" if variant == "base64wide" else "base64")
    return '"%s" (%s)' % (printable(text), ", ".join(extra))


def _compile_string(text: str, encoding: Union[str, Sequence[str]], ignore_case: bool, overlapping: bool,
                    variant: str, xor_keys: Tuple[int, int], null_terminated: bool,
                    cancelled: Optional[CancelFunc] = None) -> Pattern:
    text = _check_text(text)
    encodings = normalize_encodings(encoding)
    # _string_variants checks the projected size first (_string_plan, shared with check_pattern); this
    # total of the built forms is only a safety net
    forms = _string_variants(text, encodings, ignore_case, variant, xor_keys, null_terminated, cancelled)
    check_cancelled(cancelled)
    total = sum(length_bounds(items)[0] for _label, items in forms)
    if total > MAX_VARIANT_BYTES:  # pragma: no cover - _string_plan rejects these before they are built
        raise ParseError(_TOO_MANY_VARIANTS)
    if len(forms) == 1:
        elements: Tuple[Element, ...] = forms[0][1]
    else:
        elements = (Alternation(tuple(items for _label, items in forms)),)
    labelled = [(label, items) for label, items in forms if label] if len(forms) > 1 else []
    label = _string_label(text, encodings, ignore_case, variant, xor_keys, null_terminated)
    check_cancelled(cancelled)
    return pattern_from_elements(KIND_STRING, text, elements, overlapping, label, labelled, cancelled)


def _compile_value(text: str, width: int, endian: str, overlapping: bool) -> Pattern:
    value = parse_value(text)
    forms = value_bytes(value, width, endian)
    shown = ("-0x%x" % -value) if value < 0 else ("0x%x" % value)
    orders = "little and big endian" if len(forms) > 1 or endian == "both" else forms[0][0]
    canonical = "%s (%d-bit, %s): %s" % (shown, 8 * width, orders,
                                         " / ".join(format_elements(_literal(data)) for _label, data in forms))
    if len(forms) == 1:
        elements: Tuple[Element, ...] = _literal(forms[0][1])
        variants: List[Tuple[str, Tuple[Element, ...]]] = []
    else:
        elements = (Alternation(tuple(_literal(data) for _label, data in forms)),)
        variants = [(label, _literal(data)) for label, data in forms]
    return pattern_from_elements(KIND_VALUE, text, elements, overlapping, canonical, variants)


def _checked_kind(text: object, kind: object, ignore_case: object, overlapping: object, variant: object,
                  null_terminated: object) -> str:
    """The canonical kind of a pattern after the checks that every kind shares."""
    if not isinstance(text, str):
        raise ParseError("pattern text must be a string, not %s" % type(text).__name__)
    if len(text) > MAX_PATTERN_CHARS:
        raise ParseError("pattern longer than %d characters" % MAX_PATTERN_CHARS)
    name = normalize_kind(kind)
    if not _is_bool(ignore_case) or not _is_bool(overlapping) or not _is_bool(null_terminated):
        raise ParseError("ignore_case, overlapping and null_terminated must be booleans")
    if variant not in STRING_VARIANTS:
        raise ParseError("unknown string variant %r; expected one of %s" % (variant, ", ".join(STRING_VARIANTS)))
    if name != KIND_STRING and (variant != "plain" or null_terminated):
        raise ParseError("XOR, base64 and NUL-terminated forms apply only to text strings")
    return name


def check_pattern(
    text: str,
    kind: str,
    *,
    encoding: Union[str, Sequence[str]] = "ascii",
    ignore_case: bool = False,
    overlapping: bool = False,
    variant: str = "plain",
    xor_keys: object = (1, 255),
    null_terminated: bool = False,
    width: int = 4,
    endian: str = "little",
) -> None:
    """Raise :class:`ParseError` for the inputs :func:`compile_pattern` rejects, without its cost for text strings.

    A text string is checked as :func:`compile_pattern` checks it - the
    options, the text, the encodings, the XOR keys and the projected size of
    all its forms - but none of its XOR or base64 forms, its combined
    alternation or its regular expressions is built, so even the longest
    accepted text takes a fraction of a second.  Every other kind is
    compiled; its cost is bounded by the MAX_PATTERN_CHARS limit of the text.
    The arguments are those of :func:`compile_pattern`.
    """
    name = _checked_kind(text, kind, ignore_case, overlapping, variant, null_terminated)
    if name != KIND_STRING:
        compile_pattern(text, name, encoding=encoding, ignore_case=ignore_case, overlapping=overlapping,
                        variant=variant, xor_keys=xor_keys, null_terminated=null_terminated, width=width,
                        endian=endian)
        return
    keys = parse_xor_keys(xor_keys)
    _string_plan(_check_text(text), normalize_encodings(encoding), ignore_case, variant, keys, null_terminated)


def compile_pattern(
    text: str,
    kind: str,
    *,
    encoding: Union[str, Sequence[str]] = "ascii",
    ignore_case: bool = False,
    overlapping: bool = False,
    variant: str = "plain",
    xor_keys: object = (1, 255),
    null_terminated: bool = False,
    width: int = 4,
    endian: str = "little",
    cancelled: Optional[CancelFunc] = None,
) -> Pattern:
    """Parse and compile ``text`` as a pattern of the given ``kind``.

    ``encoding``, ``variant`` (``plain``, ``xor``, ``base64``, ``base64wide``),
    ``xor_keys`` and ``null_terminated`` only apply to string patterns,
    ``ignore_case`` only to string and regex patterns, and ``width``
    (1, 2, 4 or 8 bytes) and ``endian`` (``little``, ``big``, ``both``) only to
    value patterns.  Raises :class:`ParseError` for any invalid input
    (:func:`check_pattern` finds the same problems more cheaply).

    ``cancelled`` is an optional callback polled while a text string (the
    kind whose XOR forms can take seconds to compile) is compiled; when it
    returns True (or fails) :class:`CompileCancelled` is raised.  The
    pattern compiled is the same with or without it.
    """
    name = _checked_kind(text, kind, ignore_case, overlapping, variant, null_terminated)
    if name == KIND_REGEX:
        return _compile_regex_pattern(text, ignore_case, overlapping)
    if name == KIND_STRING:
        keys = parse_xor_keys(xor_keys)
        return _compile_string(text, encoding, ignore_case, overlapping, variant, keys, null_terminated, cancelled)
    if ignore_case:
        raise ParseError("ignore_case applies only to string and regex patterns")
    if name == KIND_VALUE:
        if not _is_int(width):
            raise ParseError("value width must be an integer number of bytes")
        if not isinstance(endian, str):
            raise ParseError("byte order must be a string")
        return _compile_value(text, width, endian, overlapping)
    elements = parse_hex(text) if name == KIND_HEX else parse_yara_hex(text)
    return pattern_from_elements(name, text, elements, overlapping)
