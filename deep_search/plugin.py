"""Binary Ninja integration: settings, commands, input forms and background tasks."""

from __future__ import annotations

import dataclasses
import json
import threading
import traceback
import weakref
from collections import OrderedDict
from dataclasses import dataclass
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

import binaryninja as bn

from . import bn_adapter
from .core.errors import ParseError
from .core.models import SearchSummary
from .core.pattern import KIND_VALUE, hidden_by_line_comment, normalize_encodings, slow_regex_warning
from .core.query import KIND_IL, MAX_HISTORY, SearchQuery
from .core.report import (
    SAVE_COMMAND,
    byte_summary,
    il_summary,
    render_byte_markdown,
    render_byte_text,
    render_export,
    render_il_markdown,
    render_il_text,
    scan_json,
)
from .core.scanner import DEFAULT_MAX_RESULTS, MAX_OVERLAP, MAX_RESULTS_LIMIT
from .core.textutil import latin1_label, mark_position, utf8_safe

LOGGER_NAME = "DeepSearch"
MENU = "Deep Search"

SETTINGS_GROUP = "deep_search"
KEY_MAX_RESULTS = SETTINGS_GROUP + ".maxResults"
KEY_TAG_RESULTS = SETTINGS_GROUP + ".tagResults"
KEY_MAX_TAGS = SETTINGS_GROUP + ".maxTags"
KEY_HIGHLIGHT = SETTINGS_GROUP + ".highlightInstructions"
KEY_UNBOUNDED_OVERLAP = SETTINGS_GROUP + ".unboundedOverlapKiB"
KEY_HISTORY_SIZE = SETTINGS_GROUP + ".historySize"
KEY_FIND_REFS = SETTINGS_GROUP + ".findReferences"

# Earlier versions registered the same settings in the group "deepSearch".  Each key lists its old name under
# "aliases" (Binary Ninja's property for renamed settings, "Array of deprecated setting key(s)"): a value the user
# set under the old name is read for the new key, and Binary Ninja rewrites it under the new name, so no setting
# is lost on upgrade.
LEGACY_SETTINGS_GROUP = "deepSearch"


def legacy_key(key: str) -> str:
    """The name ``key`` had in earlier versions (``deep_search.maxResults`` -> ``deepSearch.maxResults``)."""
    return LEGACY_SETTINGS_GROUP + key[len(SETTINGS_GROUP):]


MAX_TAGS_LIMIT = 100_000
MAX_OVERLAP_KIB = MAX_OVERLAP // 1024

_IGNORE = ["SettingsProjectScope", "SettingsResourceScope"]
SETTINGS = (
    (KEY_MAX_RESULTS, {
        "title": "Maximum results",
        "type": "number",
        "default": DEFAULT_MAX_RESULTS,
        "minValue": 1,
        "maxValue": MAX_RESULTS_LIMIT,
        "description": "A search stops after this many matches.",
        "ignore": _IGNORE,
        "aliases": [legacy_key(KEY_MAX_RESULTS)],
    }),
    (KEY_TAG_RESULTS, {
        "title": "Tag results",
        "type": "boolean",
        "default": True,
        "description": "Add a 'Deep Search' tag at every match (up to 'Maximum tags per search'). "
                       "This is the switch that turns tagging on or off.",
        "ignore": _IGNORE,
        "aliases": [legacy_key(KEY_TAG_RESULTS)],
    }),
    (KEY_MAX_TAGS, {
        "title": "Maximum tags per search",
        "type": "number",
        "default": 1000,
        "minValue": 1,
        "maxValue": MAX_TAGS_LIMIT,
        "description": "Only the first matches of a search get tags. To turn tagging off, clear 'Tag results'.",
        "ignore": _IGNORE,
        "aliases": [legacy_key(KEY_MAX_TAGS)],
    }),
    (KEY_HIGHLIGHT, {
        "title": "Highlight matching instructions",
        "type": "boolean",
        "default": False,
        "description": "Highlight (cyan) the instructions that contain a byte match or an IL text match.",
        "ignore": _IGNORE,
        "aliases": [legacy_key(KEY_HIGHLIGHT)],
    }),
    (KEY_FIND_REFS, {
        "title": "Show references to matches",
        "type": "boolean",
        "default": True,
        "description": "List up to three code and data references to each byte match in the report and the "
                       "saved results.",
        "ignore": _IGNORE,
        "aliases": [legacy_key(KEY_FIND_REFS)],
    }),
    (KEY_UNBOUNDED_OVERLAP, {
        "title": "Reach of open-ended patterns (KiB)",
        "type": "number",
        "default": 64,
        "minValue": 1,
        "maxValue": MAX_OVERLAP_KIB,
        "description": "Bytes are searched in blocks of 1 MiB, or of this reach when that is larger. A match of a "
                       "pattern without a maximum length (unbounded jump [-], regex * or +) is found only if it "
                       "ends within this many KiB after the block it starts in.",
        "ignore": _IGNORE,
        "aliases": [legacy_key(KEY_UNBOUNDED_OVERLAP)],
    }),
    (KEY_HISTORY_SIZE, {
        "title": "Search history size",
        "type": "number",
        "default": 20,
        "minValue": 0,
        "maxValue": MAX_HISTORY,
        "description": "Number of searches remembered per database for 'Repeat Last Search' and "
                       "'Search History'; 0 turns the history off.",
        "ignore": _IGNORE,
        "aliases": [legacy_key(KEY_HISTORY_SIZE)],
    }),
)

CMD_HEX = MENU + "\\Hex Pattern..."
CMD_YARA = MENU + "\\YARA Hex String..."
CMD_REGEX = MENU + "\\Regular Expression..."
CMD_STRING = MENU + "\\Text String..."
CMD_VALUE = MENU + "\\Integer Value..."
CMD_IL = MENU + "\\IL Text..."
CMD_SELECTION = MENU + "\\Search Within Selection..."
CMD_SELECTED_BYTES = MENU + "\\Find Selected Bytes..."
CMD_IL_SELECTION = MENU + "\\IL Text in Selection..."
CMD_NEXT = MENU + "\\Find Next Match"
CMD_PREVIOUS = MENU + "\\Find Previous Match"
CMD_REPEAT = MENU + "\\Repeat Last Search"
CMD_HISTORY = MENU + "\\Search History..."
CMD_SAVE = MENU + "\\" + SAVE_COMMAND
CMD_CLEAR = MENU + "\\Clear Tags and Highlights..."
COMMAND_NAMES = (CMD_HEX, CMD_YARA, CMD_REGEX, CMD_STRING, CMD_VALUE, CMD_IL, CMD_SELECTION, CMD_SELECTED_BYTES,
                 CMD_IL_SELECTION, CMD_NEXT, CMD_PREVIOUS, CMD_REPEAT, CMD_HISTORY, CMD_SAVE, CMD_CLEAR)

KIND_CHOICES = (
    ("hex", "Hex bytes"),
    ("yara_hex", "YARA hex string"),
    ("regex", "Regular expression"),
    ("string", "Text string"),
    (KIND_VALUE, "Integer value"),
)
SCOPE_CHOICES = (
    ("segments", "All segments"),
    ("executable", "Executable segments"),
    ("data", "Non-executable segments"),
    ("view", "Whole view (every segment, also those not marked readable)"),
    ("raw", "Raw file (file offsets, including unmapped bytes)"),
)
OTHER_ENCODING = "other"
ENCODING_CHOICES = (
    ("ascii", "ASCII"),
    ("utf16le", "UTF-16LE (wide)"),
    ("utf16be", "UTF-16BE"),
    ("utf8", "UTF-8"),
    ("ascii+utf16le", "ASCII and UTF-16LE"),
    ("utf16le+utf16be", "UTF-16LE and UTF-16BE"),
    ("ascii+utf8+utf16le+utf16be", "All of ASCII, UTF-8, UTF-16LE and UTF-16BE"),
    ("utf32le", "UTF-32LE"),
    ("utf32be", "UTF-32BE"),
    ("latin1", "Latin-1 (ISO-8859-1)"),
    ("cp1252", "Windows-1252"),
    (OTHER_ENCODING, "Other: the codec names typed below"),
)
VARIANT_CHOICES = (
    ("plain", "As typed"),
    ("xor", "XOR-encoded with each key in 'XOR keys'"),
    ("base64", "Base64-encoded"),
    ("base64wide", "Base64-encoded, also as UTF-16LE"),
)
VALUE_CHOICES = (
    ("4:little", "32-bit, little endian"),
    ("8:little", "64-bit, little endian"),
    ("2:little", "16-bit, little endian"),
    ("1:little", "8-bit"),
    ("4:big", "32-bit, big endian"),
    ("8:big", "64-bit, big endian"),
    ("2:big", "16-bit, big endian"),
    ("4:both", "32-bit, either byte order"),
    ("8:both", "64-bit, either byte order"),
    ("2:both", "16-bit, either byte order"),
)
IL_CHOICES = (
    ("hlil", "High Level IL"),
    ("pseudo_c", "Pseudo C"),
    ("mlil", "Medium Level IL"),
    ("llil", "Low Level IL"),
    ("disassembly", "Disassembly"),
    ("hlil_ssa", "High Level IL (SSA form)"),
    ("mlil_ssa", "Medium Level IL (SSA form)"),
    ("llil_ssa", "Low Level IL (SSA form)"),
)
MATCH_CHOICES = (
    ("substring", "Text (extra spaces and spaces around punctuation ignored)"),
    ("word", "Whole word (eax does not find eax_1)"),
    ("regex", "Python regular expression"),
)
HISTORY_ACTIONS = (
    ("run", "Run it again"),
    ("edit", "Change it, then run"),
    ("remove", "Remove it from the history"),
    ("clear", "Clear the whole history"),
)
TITLES = {
    "hex": "Hex Pattern",
    "yara_hex": "YARA Hex String",
    "regex": "Regular Expression",
    "string": "Text String",
    KIND_VALUE: "Integer Value",
    KIND_IL: "IL Text",
}
HINTS = {
    "hex": "Hex bytes such as 4D 5A ?? 00 4? ?F, \\x4D\\x5A or 0x4D, 0x5A  (?? or ? = any byte, 4? / ?F = one "
           "nibble, b0100???? = bits, 48&F8 = masked byte, a final xx?x token = code-style mask)",
    "yara_hex": "YARA hex string such as { 4D 5A [2-4] ( 50 45 | 4E 45 ) ~00 }; several lines and // or /* */ "
                "comments are fine",
    "regex": "Python bytes regular expression such as MZ.{58}PE\\x00\\x00  (. matches any byte; ^ and $ mean the "
             "start and end of the searched range; when more pattern follows a repeat, prefer a bounded one such "
             "as {8,256} to *, + or {8,}: it stays fast on long runs of bytes)",
    "string": "Literal text, encoded as selected",
    KIND_VALUE: "An integer such as 0x401000, 4198400 or -1, searched as bytes of the chosen size and byte order",
    KIND_IL: "Text to find in each line; extra spaces and spaces around punctuation are ignored",
}
PATTERN_PROMPT = "Pattern"
EXPORT_FILTER = "CSV (*.csv);;JSON (*.json)"
SAVE_PROMPT = "Save results to (optional)"
MAX_FORM_ATTEMPTS = 50  # a safety net only: the form is shown again until it is valid or cancelled
MAX_REMEMBERED_VIEWS = 8

_REGISTERED = False
_LOCK = threading.Lock()


# --------------------------------------------------------------------------
# logging and messages
# --------------------------------------------------------------------------
def _log(level: str, message: str) -> None:
    function = getattr(bn, "log_" + level, None)
    if function is None:
        return
    try:
        function(message, LOGGER_NAME)
    except TypeError:
        function(message)


def _message(text: str, error: bool = False) -> None:
    _log("error" if error else "info", MENU + ": " + text)
    try:
        icon = bn.MessageBoxIcon.ErrorIcon if error else bn.MessageBoxIcon.InformationIcon
        bn.show_message_box(MENU, text, bn.MessageBoxButtonSet.OKButtonSet, icon)
    except Exception:
        pass


def _confirm(text: str) -> bool:
    """Ask a yes/no question; anything but an explicit Yes counts as No."""
    try:
        answer = bn.show_message_box(MENU, text, bn.MessageBoxButtonSet.YesNoButtonSet, bn.MessageBoxIcon.QuestionIcon)
        return int(answer) == int(bn.MessageBoxButtonResult.YesButton)
    except Exception:
        return False


# --------------------------------------------------------------------------
# configuration
# --------------------------------------------------------------------------
@dataclass(frozen=True)
class Config:
    max_results: int = DEFAULT_MAX_RESULTS
    tag_results: bool = True
    max_tags: int = 1000
    highlight: bool = False
    unbounded_overlap: int = 64 * 1024
    history_size: int = 20
    find_refs: bool = True


_DEFAULTS = {key: properties["default"] for key, properties in SETTINGS}


def _read_setting(getter: str, key: str) -> Any:
    """A setting's value, or its declared default when it cannot be read."""
    try:
        settings = bn.Settings()
        if not settings.contains(key):
            return _DEFAULTS[key]
        return getattr(settings, getter)(key)
    except Exception:
        return _DEFAULTS[key]


def _clamp(value: Any, low: int, high: int, default: int) -> int:
    if isinstance(value, bool):
        return default
    try:
        number = int(value)
    except (TypeError, ValueError, OverflowError):
        return default
    return max(low, min(high, number))


def load_config() -> Config:
    """Read the settings, clamping out-of-range values.

    A stored ``maxTags`` of 0 (allowed by earlier versions) still turns
    tagging off.
    """
    return Config(
        max_results=_clamp(_read_setting("get_integer", KEY_MAX_RESULTS), 1, MAX_RESULTS_LIMIT, DEFAULT_MAX_RESULTS),
        tag_results=bool(_read_setting("get_bool", KEY_TAG_RESULTS)),
        max_tags=_clamp(_read_setting("get_integer", KEY_MAX_TAGS), 0, MAX_TAGS_LIMIT, 1000),
        highlight=bool(_read_setting("get_bool", KEY_HIGHLIGHT)),
        unbounded_overlap=_clamp(_read_setting("get_integer", KEY_UNBOUNDED_OVERLAP), 1, MAX_OVERLAP_KIB, 64) * 1024,
        history_size=_clamp(_read_setting("get_integer", KEY_HISTORY_SIZE), 0, MAX_HISTORY, 20),
        find_refs=bool(_read_setting("get_bool", KEY_FIND_REFS)),
    )


# --------------------------------------------------------------------------
# results kept in memory (per view, for Save Last Results and Find Next)
# --------------------------------------------------------------------------
@dataclass
class LastSearch:
    query: SearchQuery
    summary: SearchSummary
    outcome: Any


_RESULTS: "OrderedDict[Any, LastSearch]" = OrderedDict()
# reentrant: the finalizer that forgets a closed view's results can run during a garbage collection triggered
# while this thread holds the lock
_RESULTS_LOCK = threading.RLock()
RESULTS_WATCH_KEY = "deep_search.resultsWatch"  # session_data entry: the key whose results go when the view closes


def _view_key(bv: Any) -> Any:
    """Identifies an open view: equal for every wrapper of it, different for another file opened later."""
    try:
        session = bv.file.session_id
    except Exception:
        session = None
    try:
        return ("view", hash(bv), session)
    except Exception:
        return ("id", id(bv), session)


def _forget_results(key: Any) -> None:
    with _RESULTS_LOCK:
        _RESULTS.pop(key, None)


def _forget_on_close(bv: Any, key: Any) -> None:
    """Drop the results kept for ``key`` once Binary Ninja frees the view's session data (the view was closed).

    Without this the results of a closed view (up to the whole scan output)
    would stay in memory until MAX_REMEMBERED_VIEWS later views pushed them
    out.  A session store that cannot be watched leaves only that limit.
    """
    try:
        store = bv.session_data
        if store.get(RESULTS_WATCH_KEY) == key:
            return
        weakref.finalize(store, _forget_results, key)
        store[RESULTS_WATCH_KEY] = key
    except Exception:
        pass


def _keep_results(bv: Any, last: LastSearch) -> None:
    with _RESULTS_LOCK:
        key = _view_key(bv)
        _RESULTS.pop(key, None)
        _RESULTS[key] = last
        while len(_RESULTS) > MAX_REMEMBERED_VIEWS:
            _RESULTS.popitem(last=False)
    _forget_on_close(bv, key)


def last_results(bv: Any) -> Optional[LastSearch]:
    with _RESULTS_LOCK:
        return _RESULTS.get(_view_key(bv))


# --------------------------------------------------------------------------
# forms
# --------------------------------------------------------------------------
@dataclass(frozen=True)
class FormResult:
    query: SearchQuery
    export_path: str = ""


def _index(choices: Sequence[Tuple[str, str]], value: str) -> int:
    for index, (key, _label) in enumerate(choices):
        if key == value:
            return index
    return 0


def _choice(choices: Sequence[Tuple[str, str]], field: Any, default: str) -> str:
    index = getattr(field, "result", None)
    if isinstance(index, int) and not isinstance(index, bool) and 0 <= index < len(choices):
        return choices[index][0]
    return default


def _text(field: Any) -> str:
    value = getattr(field, "result", None)
    if isinstance(value, bytes):
        value = value.decode("utf-8", "replace")
    return value if isinstance(value, str) else ""


def _labels(choices: Sequence[Any]) -> List[str]:
    """Choice labels Binary Ninja can show: it encodes them with ``charmap`` (Latin-1), so others are escaped."""
    return [latin1_label(str(choice)) for choice in choices]


def _text_field(prompt: str, default: str, multiline: bool = False) -> Any:
    """A text field whose pre-filled text can be encoded as UTF-8 (Binary Ninja does so)."""
    factory = getattr(bn, "MultilineTextField", None) if multiline else None
    return (factory or bn.TextLineField)(prompt, utf8_safe(default) if isinstance(default, str) else default)


def _checkbox(prompt: str, default: bool) -> Any:
    factory = getattr(bn, "CheckboxField", None)
    if factory is not None:
        return factory(prompt, default)
    return bn.ChoiceField(prompt, ["No", "Yes"], 1 if default else 0)


def _flag(field: Any, default: bool) -> bool:
    value = getattr(field, "result", None)
    if isinstance(value, bool):
        return value
    if isinstance(value, int):
        return value == 1
    return default


def _choice_field(prompt: str, choices: Sequence[Tuple[str, str]], value: str) -> Any:
    return bn.ChoiceField(prompt, _labels([label for _key, label in choices]), _index(choices, value))


def _save_field() -> Any:
    return bn.SaveFileNameField(SAVE_PROMPT, EXPORT_FILTER)


def _pattern_field(kind: str, text: str) -> Any:
    """A multi-line field for YARA strings (rules span lines and use // comments), else a single line."""
    return _text_field(PATTERN_PROMPT, text, multiline=kind == "yara_hex")


def error_text(what: str, text: str, exc: ParseError) -> str:
    """``Invalid <what>: <problem>`` plus, when known, the pattern with the problem position marked."""
    message = "Invalid %s: %s" % (what, getattr(exc, "message", None) or exc)
    position = getattr(exc, "position", None)
    if isinstance(position, int) and 0 <= position <= len(text):
        message += "\n\nAt character %d: %s" % (position + 1, mark_position(text, position))
    return message


def _give_up_note(attempt: int) -> str:
    return "\n\n(The form closes after %d invalid attempts.)" % MAX_FORM_ATTEMPTS if attempt == MAX_FORM_ATTEMPTS - 1 else ""


def _arch_value_choice(bv: Any) -> str:
    try:
        size = int(bv.arch.address_size)
    except Exception:
        size = 4
    try:
        big = int(bv.endianness) == int(bn.Endianness.BigEndian)
    except Exception:
        big = False
    key = "%d:%s" % (size if size in (2, 4, 8) else 4, "big" if big else "little")
    return key if any(item == key for item, _label in VALUE_CHOICES) else "4:little"


def _encoding_choice(encoding: str) -> Tuple[str, str]:
    """``(choice key, text for the 'Other' field)`` for a stored encoding list."""
    if any(key == encoding for key, _label in ENCODING_CHOICES):
        return encoding, ""
    return OTHER_ENCODING, encoding


def ask_byte_query(
    kind: str,
    previous: Optional[SearchQuery] = None,
    selection: Optional[Tuple[int, int]] = None,
    bv: Any = None,
    text: Optional[str] = None,
    note: str = "",
) -> Optional[FormResult]:
    """Show the search form of a byte pattern ``kind``; ``selection`` fixes the searched range.

    ``text`` pre-fills the pattern (Find Selected Bytes) and ``note`` is shown
    under the hint.  Invalid input is reported, with the problem marked, and
    the form shown again with the entered values until it is valid or
    cancelled.
    """
    template = previous if previous is not None and previous.is_byte_search and previous.kind == kind else None
    pattern_text = text if text is not None else (template.text if template else "")
    encoding, other_encodings = _encoding_choice(template.encoding if template else "ascii")
    ignore_case = template.ignore_case if template else False
    overlapping = template.overlapping if template else False
    scope = template.scope if template and template.scope != "selection" else "segments"
    variant = template.variant if template else "plain"
    xor_text = "%d-%d" % template.xor_keys if template else "1-255"
    null_terminated = template.null_terminated if template else False
    value_choice = _arch_value_choice(bv)
    if template is not None and template.kind == KIND_VALUE:
        # one byte has no byte order: every 8-bit search is the single "8-bit" choice
        value_choice = "1:little" if template.width == 1 else "%d:%s" % (template.width, template.endian)
    if selection:
        title = "%s: Search within 0x%x-0x%x" % (MENU, selection[0], selection[1])
        intro = "%s  [searching only 0x%x-0x%x, %d bytes]" % (HINTS[kind], selection[0], selection[1],
                                                              selection[1] - selection[0])
    else:
        title = "%s: %s" % (MENU, TITLES[kind])
        intro = HINTS[kind]
    for attempt in range(MAX_FORM_ATTEMPTS):
        shown_other, shown_xor = other_encodings, xor_text  # what the form shows, to notice typed values
        fields: List[Any] = [intro] + ([note] if note else [])
        text_field = _pattern_field(kind, pattern_text)
        fields.append(text_field)
        extra: Dict[str, Any] = {}
        if kind == "string":
            extra["encoding"] = _choice_field("Text encoding", ENCODING_CHOICES, encoding)
            extra["other"] = _text_field("Other encodings (Python codec names, e.g. cp932+utf16be)",
                                         other_encodings)
            extra["case"] = _checkbox("Ignore case", ignore_case)
            extra["variant"] = _choice_field("Search the text", VARIANT_CHOICES, variant)
            extra["xor"] = _text_field("XOR keys (e.g. 1-255 or 0x20)", xor_text)
            extra["nul"] = _checkbox("Only where a NUL terminator follows", null_terminated)
        elif kind == "regex":
            extra["case"] = _checkbox("Ignore case (ASCII letters only)", ignore_case)
        elif kind == KIND_VALUE:
            extra["value"] = _choice_field("Size and byte order", VALUE_CHOICES, value_choice)
        fields.extend(extra.values())
        scope_field = None
        if selection is None:
            scope_field = _choice_field("Search in", SCOPE_CHOICES, scope)
            fields.append(scope_field)
        overlap_field = _checkbox("Report overlapping matches", overlapping)
        fields.append(overlap_field)
        save_field = _save_field()
        fields.append(save_field)
        if not bn.get_form_input(fields, title):
            return None
        pattern_text = _text(text_field)
        if "encoding" in extra:
            encoding = _choice(ENCODING_CHOICES, extra["encoding"], encoding)
            other_encodings = _text(extra["other"]).strip()
            variant = _choice(VARIANT_CHOICES, extra["variant"], variant)
            xor_text = _text(extra["xor"]).strip()
            null_terminated = _flag(extra["nul"], null_terminated)
        if "case" in extra:
            ignore_case = _flag(extra["case"], ignore_case)
        if "value" in extra:
            value_choice = _choice(VALUE_CHOICES, extra["value"], value_choice)
        if scope_field is not None:
            scope = _choice(SCOPE_CHOICES, scope_field, scope)
        overlapping = _flag(overlap_field, overlapping)
        width_text, _sep, endian = value_choice.partition(":")
        conflict = _string_conflict(kind, encoding, other_encodings, shown_other, variant, xor_text, shown_xor)
        if conflict:
            _message(conflict + _give_up_note(attempt), error=True)
            continue
        try:
            chosen_encoding = encoding
            if encoding == OTHER_ENCODING:
                if not other_encodings:
                    raise ParseError("type the encoding names into 'Other encodings', or pick an encoding")
                chosen_encoding = "+".join(normalize_encodings(other_encodings))
            query = SearchQuery(
                kind,
                pattern_text,
                encoding=chosen_encoding,
                ignore_case=ignore_case,
                overlapping=overlapping,
                scope="selection" if selection else scope,
                selection=selection,
                variant=variant,
                xor_keys=xor_text if variant == "xor" else (1, 255),
                null_terminated=null_terminated,
                width=int(width_text),
                endian=endian,
            )
            # Checked without building a text string's forms (the UI thread must not compile long XOR or
            # multi-encoding strings); the search task compiles the pattern once.
            query.validate()
        except ParseError as exc:
            _message(error_text(TITLES[kind].lower(), pattern_text, exc) + _give_up_note(attempt), error=True)
            continue
        return FormResult(query, _text(save_field).strip())
    return None


def _label_of(choices: Sequence[Tuple[str, str]], key: str) -> str:
    return next((label for item, label in choices if item == key), key)


def _string_conflict(kind: str, encoding: str, other: str, shown_other: str, variant: str, xor_text: str,
                     shown_xor: str) -> str:
    """A message when a Text String field was filled in but the choice that uses it is not selected, else ``""``.

    Only a value changed in this submission counts: text carried over from an
    earlier search, or confirmed after this message, is not reported again.
    """
    if kind != "string":
        return ""
    if encoding != OTHER_ENCODING and other and other != shown_other:
        return ("'Other encodings' was set to '%s', but 'Text encoding' is '%s', so those codecs would not be "
                "searched. Choose '%s' to search them, or clear the field (press OK again to search %s anyway)."
                % (other[:60], _label_of(ENCODING_CHOICES, encoding), _label_of(ENCODING_CHOICES, OTHER_ENCODING),
                   _label_of(ENCODING_CHOICES, encoding)))
    if variant != "xor" and xor_text != shown_xor:
        return ("'XOR keys' was set to '%s', but 'Search the text' is '%s', so the keys would not be used. Choose "
                "'%s' to search the XOR forms (press OK again to search without XOR)."
                % (xor_text[:40], _label_of(VARIANT_CHOICES, variant), _label_of(VARIANT_CHOICES, "xor")))
    return ""


def _current_function(bv: Any) -> Tuple[Optional[int], str]:
    """The address the view is at and the name of the function there (``(None, "")`` outside functions)."""
    if bv is None:
        return None, ""
    address = bn_adapter.current_address(bv)
    if address is None:
        return None, ""
    functions = bn_adapter.functions_containing(bv, address)
    if not functions:
        return None, ""
    return address, bn_adapter.function_name(functions[0]) or "?"


def _function_starts(bv: Any, address: int) -> set:
    starts = set()
    for function in bn_adapter.functions_containing(bv, address):
        start = getattr(function, "start", None)
        if isinstance(start, int):
            starts.add(start)
    return starts


def ask_il_query(
    previous: Optional[SearchQuery] = None,
    bv: Any = None,
    il_range: Optional[Tuple[int, int]] = None,
    keep_function: bool = False,
) -> Optional[FormResult]:
    """Show the IL text search form; ``il_range`` limits it to the functions overlapping a selection.

    When ``previous`` searched one function, the form offers that function
    as well as the current one and starts with the scope ``previous`` used:
    the stored function when ``keep_function`` is set (changing a search
    from the history), otherwise the current function.
    """
    template = previous if previous is not None and previous.kind == KIND_IL else None
    text = template.text if template else ""
    level = template.il_level if template else "hlil"
    mode = template.match_mode if template else "substring"
    case_sensitive = not template.ignore_case if template else False
    name_filter = template.function_filter if template else ""
    here, here_name = _current_function(bv) if il_range is None else (None, "")
    scope_choices: List[Tuple[str, str]] = [("all", "All functions")]
    if here is not None:
        scope_choices.append(("function", "The current function (%s)" % here_name))
    stored: Optional[Tuple[int, int]] = None
    if il_range is None and template is not None and template.il_scope == "function" and template.il_range:
        address = template.il_range[0]
        starts = _function_starts(bv, address) if bv is not None else set()
        if here is None or not starts & _function_starts(bv, here):
            stored = template.il_range
            names = ", ".join(bn_adapter.function_name(function) or "?"
                              for function in bn_adapter.functions_containing(bv, address)[:3]) if bv else ""
            scope_choices.append(("stored", "The function at 0x%x%s" % (address, " (%s)" % names if names else "")))
    scope = "all"
    if template is not None and template.il_scope == "function":
        if stored is not None and (keep_function or here is None):
            scope = "stored"
        elif here is not None:
            scope = "function"
    if il_range:
        title = "%s: IL Text in 0x%x-0x%x" % (MENU, il_range[0], il_range[1])
        intro = HINTS[KIND_IL] + "  [searching the functions that overlap 0x%x-0x%x]" % il_range
    else:
        title = "%s: %s" % (MENU, TITLES[KIND_IL])
        intro = HINTS[KIND_IL]
    for attempt in range(MAX_FORM_ATTEMPTS):
        text_field = _text_field("Text", text)
        mode_field = _choice_field("Match", MATCH_CHOICES, mode)
        level_field = _choice_field("Listing", IL_CHOICES, level)
        fields: List[Any] = [intro, text_field, mode_field, level_field]
        scope_field = None
        if il_range is None and len(scope_choices) > 1:
            scope_field = _choice_field("Search in", scope_choices, scope)
            fields.append(scope_field)
        filter_field = _text_field("Only functions whose name contains (optional)", name_filter)
        case_field = _checkbox("Case sensitive", case_sensitive)
        save_field = _save_field()
        fields.extend([filter_field, case_field, save_field])
        if not bn.get_form_input(fields, title):
            return None
        text = _text(text_field)
        mode = _choice(MATCH_CHOICES, mode_field, mode)
        level = _choice(IL_CHOICES, level_field, level)
        if scope_field is not None:
            scope = _choice(scope_choices, scope_field, scope)
        name_filter = _text(filter_field).strip()
        case_sensitive = _flag(case_field, case_sensitive)
        if il_range:
            il_scope, chosen_range = "selection", il_range
        elif scope == "function" and here is not None:
            il_scope, chosen_range = "function", (here, here + 1)
        elif scope == "stored" and stored is not None:
            il_scope, chosen_range = "function", stored
        else:
            il_scope, chosen_range = "all", None
        try:
            query = SearchQuery(KIND_IL, text, ignore_case=not case_sensitive, il_level=level, match_mode=mode,
                                il_scope=il_scope, il_range=chosen_range, function_filter=name_filter)
            query.check()
        except ParseError as exc:
            _message(error_text("search text", text, exc) + _give_up_note(attempt), error=True)
            continue
        return FormResult(query, _text(save_field).strip())
    return None


# --------------------------------------------------------------------------
# running searches
# --------------------------------------------------------------------------
def report_title(bv: Any, query: Optional[SearchQuery] = None) -> str:
    if query is None:
        return "%s: %s" % (MENU, bn_adapter.view_name(bv))
    return "%s: %s - %s" % (MENU, query.label(40), bn_adapter.view_name(bv))


def _export(path: str, summary: SearchSummary, count: int, byte_hits: Any = None, il_hits: Any = None,
            query: Optional[SearchQuery] = None, scan: Any = None, group_names: Sequence[Optional[str]] = ()) -> str:
    kind, text = render_export(path, summary, byte_hits=byte_hits, il_hits=il_hits,
                               query=None if query is None else query.to_dict(), scan=scan, group_names=group_names)
    try:
        with open(path, "w", encoding="utf-8", newline="") as handle:
            handle.write(text)
    except OSError as exc:
        _log("error", "%s: could not save results to %s: %s" % (MENU, path, exc))
        return "Could not save the results to %s: %s" % (path, exc)
    return "Saved %d result(s) as %s to %s" % (count, kind.upper(), path)


def _store_history(bv: Any, query: SearchQuery, size: int) -> None:
    if size <= 0:
        return
    bn_adapter.add_to_history(bv, query, size)


CANCELLED_ANNOTATION_NOTE = "Tags and highlights were not added because the search was cancelled."
HIGHLIGHT_LIMIT_NOTE = ("Highlighting stopped at the limit of %d recorded highlighted instructions in this database; "
                        "run Clear Tags and Highlights to remove the earlier ones.")
NEWER_STATE_HIGHLIGHT_NOTE = ("Instructions were not highlighted: the list of highlighted instructions in this database "
                              "was written by a newer version of Deep Search, so new highlights could not be recorded "
                              "and cleared later.")


def _asked_to_stop(cancelled: Optional[Callable[[], bool]]) -> bool:
    if cancelled is None:
        return False
    try:
        return bool(cancelled())
    except Exception:
        return True


def _annotate(bv: Any, items: Sequence[Tuple[int, str]], config: Config,
              status: Optional[Callable[[str], None]] = None,
              cancelled: Optional[Callable[[], bool]] = None) -> List[str]:
    """Tag and/or highlight the results as configured; returns report notes.

    ``cancelled()`` is polled while tagging and highlighting; on a cancel the
    work done so far stays (in the same undo step) and is noted.
    """
    notes: List[str] = []
    tagging = config.tag_results and config.max_tags > 0
    if not items or not (tagging or config.highlight):
        return notes
    if config.highlight and bn_adapter.state_is_newer(bv):
        # the highlights could not be recorded, so Clear Tags and Highlights could never remove them
        config = dataclasses.replace(config, highlight=False)
        notes.append(NEWER_STATE_HIGHLIGHT_NOTE)
        if not tagging:
            return notes
    records: List[Tuple[int, int]] = []
    try:
        with bn_adapter.undo_group(bv):
            if tagging:
                added, present = bn_adapter.apply_tags(bv, items, config.max_tags, status, cancelled)
                note = "Added %d tag(s) of type '%s'." % (added, bn_adapter.TAG_TYPE_NAME)
                if present:
                    note = note[:-1] + "; %d match(es) were already tagged by an earlier run of this search." % present
                notes.append(note)
                if added >= config.max_tags and len(items) > added + present:
                    limit_note = "Tagging stopped at the limit of %d tags (setting %s)." % (config.max_tags, KEY_MAX_TAGS)
                    notes.append(limit_note)
                    _log("warn", "%s: %s" % (MENU, limit_note))
            if config.highlight:
                # only as many new highlights as can still be recorded, so Clear Tags and Highlights finds them all
                budget = max(0, bn_adapter.MAX_HIGHLIGHTS - len(bn_adapter.load_highlight_records(bv)))
                records, limited = bn_adapter.highlight_instructions(
                    bv, [address for address, _text in items], limit=budget, status=status, cancelled=cancelled)
                notes.append("Highlighted %d instruction(s)." % len(records))
                if limited:  # an instruction was left unhighlighted because of the limit
                    notes.append(HIGHLIGHT_LIMIT_NOTE % bn_adapter.MAX_HIGHLIGHTS)
                    _log("warn", "%s: %s" % (MENU, HIGHLIGHT_LIMIT_NOTE % bn_adapter.MAX_HIGHLIGHTS))
            if _asked_to_stop(cancelled):
                notes.append("The search was cancelled while its matches were tagged or highlighted; the tags and "
                             "highlights added until then were kept.")
    except Exception as exc:
        _log("error", "%s: annotating the results failed: %s\n%s" % (MENU, exc, traceback.format_exc()))
        notes.append("Annotating the results failed: %s" % exc)
        return notes
    if records:
        bn_adapter.remember_highlights(bv, records)
    return notes


def _pattern_warnings(query: SearchQuery) -> List[str]:
    notes = []
    if query.kind == "regex":
        slow = slow_regex_warning(query.text, query.overlapping)
        if slow:
            notes.append(slow)
    if query.kind == "yara_hex":
        hidden = hidden_by_line_comment(query.text)
        if hidden:
            notes.append("The // comment runs to the end of the line, so this part is not searched: '%s'. "
                         "Use /* */ for a comment inside a one-line pattern." % hidden[:60])
    return notes


def execute_byte_search(
    bv: Any,
    query: SearchQuery,
    export_path: str = "",
    progress: Optional[Callable[[int, int], None]] = None,
    cancelled: Optional[Callable[[], bool]] = None,
    show: bool = True,
    status: Optional[Callable[[str], None]] = None,
) -> bn_adapter.ByteSearchOutcome:
    """Search, annotate, report, export and remember a byte search."""
    config = load_config()
    outcome = bn_adapter.run_byte_search(
        bv,
        query,
        max_results=config.max_results,
        unbounded_overlap=config.unbounded_overlap,
        cancelled=cancelled,
        progress=progress,
        status=status,
        find_refs=config.find_refs,
        overlap_hint=" (setting %s)" % KEY_UNBOUNDED_OVERLAP,
    )
    for warning in outcome.result.warnings:  # data the scan or its span lists left out (also in the notes)
        _log("warn", "%s: %s" % (MENU, warning))
    label = query.label()
    notes = _pattern_warnings(query) + list(outcome.notes)
    if outcome.result.cancelled:
        if outcome.hits and (config.highlight or (config.tag_results and config.max_tags > 0)):
            notes.append(CANCELLED_ANNOTATION_NOTE)
    else:
        items = [(hit.address, bn_adapter.tag_text(label, hit.match.length)) for hit in outcome.hits
                 if hit.address is not None]
        notes += _annotate(bv, items, config, status, cancelled)
    title = report_title(bv, query)
    summary = byte_summary(title, label, outcome.scope, outcome.result, config.max_results)
    summary = dataclasses.replace(summary, notes=summary.notes + tuple(notes))
    names = outcome.pattern.group_names
    _keep_results(bv, LastSearch(query, summary, outcome))
    if export_path:
        saved = _export(export_path, summary, len(outcome.hits), byte_hits=outcome.hits, query=query,
                        scan=scan_json(outcome.result), group_names=names)
        summary = dataclasses.replace(summary, notes=summary.notes + (saved,))
        _keep_results(bv, LastSearch(query, summary, outcome))
    _store_history(bv, query, config.history_size)
    if show:
        bv.show_markdown_report(title, render_byte_markdown(summary, outcome.hits, group_names=names),
                                render_byte_text(summary, outcome.hits, group_names=names))
    if outcome.result.truncated:
        _log("warn", "%s: at least %d match(es) for %s; the search stopped at the limit of %d (setting %s)"
             % (title, len(outcome.hits), label, config.max_results, KEY_MAX_RESULTS))
    else:
        _log("info", "%s: %d match(es) for %s" % (title, len(outcome.hits), label))
    return outcome


def execute_il_search(
    bv: Any,
    query: SearchQuery,
    export_path: str = "",
    progress: Optional[Callable[[int, int], None]] = None,
    cancelled: Optional[Callable[[], bool]] = None,
    show: bool = True,
    status: Optional[Callable[[str], None]] = None,
) -> bn_adapter.IlSearchOutcome:
    """Search, annotate, report, export and remember an IL text search."""
    config = load_config()
    outcome = bn_adapter.run_il_search(
        bv, query, max_results=config.max_results, cancelled=cancelled, progress=progress
    )
    label = query.label()
    tag = bn_adapter.il_tag_text(label)
    notes = list(outcome.notes)
    if outcome.cancelled:
        if outcome.hits and (config.highlight or (config.tag_results and config.max_tags > 0)):
            notes.append(CANCELLED_ANNOTATION_NOTE)
    else:
        notes += _annotate(bv, [(hit.address, tag) for hit in outcome.hits], config, status, cancelled)
    title = report_title(bv, query)
    summary = il_summary(
        title,
        label,
        outcome.functions,
        outcome.lines,
        len(outcome.hits),
        failed=outcome.failed,
        skipped=outcome.skipped,
        truncated=outcome.truncated,
        cancelled=outcome.cancelled,
        limit=config.max_results,
        notes=notes,
        scope_label=outcome.scope,
    )
    _keep_results(bv, LastSearch(query, summary, outcome))
    if export_path:
        saved = _export(export_path, summary, len(outcome.hits), il_hits=outcome.hits, query=query,
                        scan=outcome.counts())
        summary = dataclasses.replace(summary, notes=summary.notes + (saved,))
        _keep_results(bv, LastSearch(query, summary, outcome))
    _store_history(bv, query, config.history_size)
    if show:
        bv.show_markdown_report(title, render_il_markdown(summary, outcome.hits), render_il_text(summary, outcome.hits))
    if outcome.truncated:
        _log("warn", "%s: at least %d matching line(s) for %s; the search stopped at the limit of %d (setting %s)"
             % (title, len(outcome.hits), label, config.max_results, KEY_MAX_RESULTS))
    else:
        _log("info", "%s: %d matching line(s) for %s" % (title, len(outcome.hits), label))
    return outcome


class _Task(bn.BackgroundTaskThread):
    """A cancellable background task with progress text."""

    def __init__(self, text: str) -> None:
        bn.BackgroundTaskThread.__init__(self, MENU + ": " + text, True)
        self.error: Optional[str] = None

    def _set_progress(self, text: str) -> None:
        try:
            self.progress = "%s: %s" % (MENU, text)
        except Exception:
            pass

    def _is_cancelled(self) -> bool:
        try:
            return bool(self.cancelled)
        except Exception:
            return False

    def _failed(self, what: str, exc: Exception) -> None:
        self.error = "%s: %s" % (type(exc).__name__, exc)
        _log("error", "%s: %s failed: %s\n%s" % (MENU, what, self.error, traceback.format_exc()))
        if isinstance(exc, ParseError):
            # a problem with the search itself (for example a scope the view does not have), not a crash
            _message("The %s could not run: %s" % (what, exc), error=True)
        else:
            _message("The %s failed: %s\n\nSee the log for details." % (what, self.error), error=True)


class SearchTask(_Task):
    """Runs one search in a cancellable background task."""

    def __init__(self, bv: Any, query: SearchQuery, export_path: str = "") -> None:
        _Task.__init__(self, "searching...")
        self.bv = bv
        self.query = query
        self.export_path = export_path
        self.outcome: Any = None

    def _byte_progress(self, done: int, total: int) -> None:
        percent = 100 * done // total if total else 100
        self._set_progress("searching %s... %d%%" % (self.query.label(40), percent))

    def _il_progress(self, index: int, total: int) -> None:
        self._set_progress("searching function %d of %d..." % (index + 1, total))

    def run(self) -> None:
        try:
            if self.query.is_byte_search:
                self.outcome = execute_byte_search(
                    self.bv, self.query, self.export_path, self._byte_progress, self._is_cancelled,
                    status=self._set_progress,
                )
            else:
                self.outcome = execute_il_search(
                    self.bv, self.query, self.export_path, self._il_progress, self._is_cancelled,
                    status=self._set_progress,
                )
        except Exception as exc:
            self._failed("search", exc)


def start_search(bv: Any, query: SearchQuery, export_path: str = "") -> SearchTask:
    task = SearchTask(bv, query, export_path)
    task.start()
    return task


class FindTask(_Task):
    """Finds the next or previous match of a byte search and moves the view there."""

    def __init__(self, bv: Any, query: SearchQuery, address: int, forward: bool) -> None:
        _Task.__init__(self, "finding the %s match of %s..." % ("next" if forward else "previous", query.label(40)))
        self.bv = bv
        self.query = query
        self.address = address
        self.forward = forward
        self.found: Optional[int] = None
        self.wrapped = False

    def run(self) -> None:
        try:
            config = load_config()
            self.found, self.wrapped = bn_adapter.find_wrapping(self.bv, self.query, self.address, self.forward,
                                                                unbounded_overlap=config.unbounded_overlap,
                                                                cancelled=self._is_cancelled)
        except ParseError as exc:
            _message(str(exc), error=True)
            return
        except Exception as exc:
            self._failed("search", exc)
            return
        if self._is_cancelled():
            return
        if self.found is None:
            _message("No match of %s anywhere in its search scope." % self.query.history_label(80))
            return
        bn_adapter.navigate(self.bv, self.found)
        if self.wrapped:
            _log("info", "%s: no match %s 0x%x; wrapped around to the %s of the search scope" % (
                MENU, "after" if self.forward else "before", self.address, "start" if self.forward else "end"))
        _log("info", "%s: %s match of %s at 0x%x" % (MENU, "next" if self.forward else "previous",
                                                    self.query.label(), self.found))


class ExportTask(_Task):
    """Saves every result of a finished search (Save Last Results) in a background task."""

    def __init__(self, bv: Any, last: LastSearch, path: str) -> None:
        _Task.__init__(self, "saving the results of %s..." % last.query.label(40))
        self.bv = bv
        self.last = last
        self.path = path
        self.text: Optional[str] = None

    def run(self) -> None:
        last = self.last
        outcome = last.outcome
        try:
            if last.query.is_byte_search:
                text = _export(self.path, last.summary, len(outcome.hits), byte_hits=outcome.hits, query=last.query,
                               scan=scan_json(outcome.result), group_names=outcome.pattern.group_names)
            else:
                text = _export(self.path, last.summary, len(outcome.hits), il_hits=outcome.hits, query=last.query,
                               scan=outcome.counts())
        except Exception as exc:
            self._failed("saving of the results", exc)
            return
        self.text = text
        _message(text + ".", error=text.startswith("Could not"))


class ClearTask(_Task):
    """Removes the plugin's tags (all, or those of search ``label``) and highlights in a cancellable task.

    ``removed``, ``cleared`` and ``failed`` hold the counts when it is done
    (``removed`` is -1 when the whole tag type was removed).
    """

    def __init__(self, bv: Any, label: Optional[str] = None, tags: Any = bn_adapter.LIST_TAGS) -> None:
        _Task.__init__(self, "removing tags and highlights...")
        self.bv = bv
        self.label = label
        self.tags = tags  # the tags listed by ClearListTask (listed again by the removal when not given)
        self.removed = 0
        self.cleared = 0
        self.failed = 0
        self.stopped = False
        self.text: Optional[str] = None

    def run(self) -> None:
        try:
            outcome = bn_adapter.clear_plugin_annotations(self.bv, self.label, cancelled=self._is_cancelled,
                                                          status=self._set_progress, tags=self.tags)
        except Exception as exc:
            self._failed("removal of tags and highlights", exc)
            return
        self.removed, self.cleared, self.failed, self.stopped = (outcome.removed, outcome.cleared, outcome.failed,
                                                                 outcome.cancelled)
        removed_text = "the tag type with all its tags" if outcome.removed < 0 else "%d tag(s)" % outcome.removed
        text = "Removed %s and cleared %d highlight(s)%s." % (removed_text, outcome.cleared,
                                                              " (cancelled)" if outcome.cancelled else "")
        if outcome.failed:
            text += " %d tag(s) could not be removed." % outcome.failed
        self.text = text
        _message(text)


# --------------------------------------------------------------------------
# commands
# --------------------------------------------------------------------------
def _latest(bv: Any, kind: Optional[str] = None, byte_search: bool = False) -> Optional[SearchQuery]:
    """The most recent search (of ``kind``, or a byte search): this session's newest one first, then the history.

    The stored history may lag behind this session (history turned off, or
    the metadata could not be written), so the search kept in memory wins.
    """
    last = last_results(bv)
    queries = ([last.query] if last is not None else []) + list(bn_adapter.load_history(bv))
    for query in queries:
        if kind is not None and query.kind != kind:
            continue
        if byte_search and not query.is_byte_search:
            continue
        return query
    return None


def _valid_view(bv: Any) -> bool:
    return bv is not None


def _valid_range(bv: Any, start: int, length: int) -> bool:
    return bv is not None and isinstance(length, int) and length > 0


def _valid_address(bv: Any, address: int) -> bool:
    return bv is not None and isinstance(address, int)


def _search_command(bv: Any, kind: str) -> Optional[SearchTask]:
    if kind == KIND_IL:
        form = ask_il_query(_latest(bv, KIND_IL), bv)
    else:
        form = ask_byte_query(kind, _latest(bv, kind), bv=bv)
    if form is None:
        return None
    return start_search(bv, form.query, form.export_path)


def cmd_hex(bv: Any) -> Optional[SearchTask]:
    return _search_command(bv, "hex")


def cmd_yara(bv: Any) -> Optional[SearchTask]:
    return _search_command(bv, "yara_hex")


def cmd_regex(bv: Any) -> Optional[SearchTask]:
    return _search_command(bv, "regex")


def cmd_string(bv: Any) -> Optional[SearchTask]:
    return _search_command(bv, "string")


def cmd_value(bv: Any) -> Optional[SearchTask]:
    return _search_command(bv, KIND_VALUE)


def cmd_il(bv: Any) -> Optional[SearchTask]:
    return _search_command(bv, KIND_IL)


def cmd_selection(bv: Any, start: int, length: int) -> Optional[SearchTask]:
    """Pick a pattern type (the last one used comes first), then search only the selected range."""
    if not _valid_range(bv, start, length):
        return None
    previous = _latest(bv, byte_search=True)
    order = sorted(KIND_CHOICES, key=lambda item: 0 if previous is not None and item[0] == previous.kind else 1)
    index = bn.get_choice_input("Pattern type to search for in 0x%x-0x%x" % (start, start + length),
                                MENU + ": Search Within Selection", _labels([label for _key, label in order]))
    if not isinstance(index, int) or isinstance(index, bool) or not 0 <= index < len(order):
        return None
    kind = order[index][0]
    form = ask_byte_query(kind, _latest(bv, kind), (start, start + length), bv)
    if form is None:
        return None
    return start_search(bv, form.query, form.export_path)


def cmd_selected_bytes(bv: Any, start: int, length: int) -> Optional[SearchTask]:
    """Search the whole binary for the selected bytes (relocated bytes become wildcards)."""
    if not _valid_range(bv, start, length):
        return None
    try:
        text, notes = bn_adapter.selection_pattern(bv, start, length)
    except ParseError as exc:
        _message(str(exc), error=True)
        return None
    note = "Bytes of 0x%x-0x%x. %s" % (start, start + length, " ".join(notes))
    form = ask_byte_query("hex", None, None, bv, text=text, note=note.strip())
    if form is None:
        return None
    return start_search(bv, form.query, form.export_path)


def cmd_il_selection(bv: Any, start: int, length: int) -> Optional[SearchTask]:
    if not _valid_range(bv, start, length):
        return None
    form = ask_il_query(_latest(bv, KIND_IL), bv, (start, start + length))
    if form is None:
        return None
    return start_search(bv, form.query, form.export_path)


def _no_history_message() -> str:
    if load_config().history_size == 0:
        return "Search history is turned off (setting %s is 0)." % KEY_HISTORY_SIZE
    return "There is no previous search for this database."


def _find(bv: Any, address: int, forward: bool) -> Optional[FindTask]:
    if not _valid_address(bv, address):
        return None
    query = _latest(bv, byte_search=True)
    if query is None:
        _message("Run a byte search first; Find Next and Find Previous repeat the most recent one.")
        return None
    if query.scope == "raw":
        _message("The most recent byte search looked at raw file offsets; Find Next and Find Previous need a search "
                 "of view addresses.")
        return None
    task = FindTask(bv, query, address, forward)
    task.start()
    return task


def cmd_next(bv: Any, address: int) -> Optional[FindTask]:
    return _find(bv, address, True)


def cmd_previous(bv: Any, address: int) -> Optional[FindTask]:
    return _find(bv, address, False)


def cmd_repeat(bv: Any) -> Optional[SearchTask]:
    query = _latest(bv)
    if query is None:
        _message(_no_history_message())
        return None
    return start_search(bv, query)


def _edit_and_run(bv: Any, query: SearchQuery) -> Optional[SearchTask]:
    if query.kind == KIND_IL:
        form = ask_il_query(query, bv, query.il_range if query.il_scope == "selection" else None, keep_function=True)
    else:
        form = ask_byte_query(query.kind, query, query.selection if query.scope == "selection" else None, bv)
    if form is None:
        return None
    return start_search(bv, form.query, form.export_path)


HISTORY_BUSY_MESSAGE = ("The search history was not changed: a running Deep Search task (such as Clear Tags and "
                        "Highlights) is updating this database's Deep Search records. Try again when it finishes.")


def cmd_history(bv: Any) -> Optional[SearchTask]:
    history = bn_adapter.load_history(bv)
    if not history:
        _message(_no_history_message())
        return None
    search_field = bn.ChoiceField("Search", _labels([query.history_label(100) for query in history]), 0)
    action_field = _choice_field("Action", HISTORY_ACTIONS, "run")
    if not bn.get_form_input([search_field, action_field], MENU + ": Search History"):
        return None
    index = getattr(search_field, "result", None)
    if not isinstance(index, int) or isinstance(index, bool) or not 0 <= index < len(history):
        return None
    query = history[index]
    action = _choice(HISTORY_ACTIONS, action_field, "run")
    if action == "remove":
        with bn_adapter.state_lock(bn_adapter.UI_LOCK_TIMEOUT) as locked:
            done = bn_adapter.remove_from_history(bv, query) if locked else None
        if done is None:
            _message(HISTORY_BUSY_MESSAGE, error=True)
        elif done:
            left = len(history) - 1
            _message("Removed %s from the search history (%d search%s left)."
                     % (query.history_label(80), left, "" if left == 1 else "es"))
        else:
            _message("Could not remove %s from the search history: the database metadata could not be written."
                     % query.history_label(80), error=True)
        return None
    if action == "clear":
        if _confirm("Remove all %d searches from the history of this database?" % len(history)):
            with bn_adapter.state_lock(bn_adapter.UI_LOCK_TIMEOUT) as locked:
                done = bn_adapter.remove_from_history(bv) if locked else None
            if done is None:
                _message(HISTORY_BUSY_MESSAGE, error=True)
            elif done:
                _message("The search history is empty now.")
            else:
                _message("Could not clear the search history: the database metadata could not be written.",
                         error=True)
        return None
    if action == "edit":
        return _edit_and_run(bv, query)
    return start_search(bv, query)


def cmd_save(bv: Any) -> Optional[ExportTask]:
    """Save every result of the most recent search of this view (not only the reported rows).

    The file name is asked for here; the file is written by the returned background task.
    """
    last = last_results(bv)
    if last is None:
        _message("There are no results to save yet; run a search first.")
        return None
    path = bn.get_save_filename_input("Save the results of %s" % last.query.label(60), EXPORT_FILTER,
                                      "deep-search-results.csv")
    if isinstance(path, bytes):
        path = path.decode("utf-8", "replace")
    if not isinstance(path, str) or not path.strip():
        return None
    task = ExportTask(bv, last, path.strip())
    task.start()
    return task


class ClearListTask(_Task):
    """Lists the plugin's tags and highlight records in a cancellable background task (a database can hold many
    thousands), then asks on the main thread what to remove and starts a :class:`ClearTask` with the tags listed.

    ``outcome`` is that ClearTask, or ``(0, 0)`` when nothing is removed; ``None`` until the questions were answered.
    """

    def __init__(self, bv: Any) -> None:
        _Task.__init__(self, "listing tags and highlights...")
        self.bv = bv
        self.outcome: Any = None

    def run(self) -> None:
        bv = self.bv
        try:
            tags = bn_adapter.plugin_tags(bv)
            if self._is_cancelled():
                self.outcome = (0, 0)
                return
            records = len(bn_adapter.load_highlight_records(bv))
            has_type = bv.get_tag_type(bn_adapter.TAG_TYPE_NAME) is not None
            groups = bn_adapter.tag_groups(tags or [])
        except Exception as exc:
            self.outcome = (0, 0)
            self._failed("listing of tags and highlights", exc)
            return
        if self._is_cancelled():
            self.outcome = (0, 0)
            return
        _on_main_thread(lambda: self._ask(tags, records, has_type, groups))

    def _ask(self, tags: Any, records: int, has_type: bool, groups: List[Tuple[str, int]]) -> None:
        try:
            self.outcome = _ask_and_clear(self.bv, tags, records, has_type, groups)
        except Exception as exc:
            self.outcome = (0, 0)
            self._failed("removal of tags and highlights", exc)


def _on_main_thread(function: Callable[[], None]) -> None:
    """Run ``function`` on the UI thread (prompts must not run in a background task)."""
    runner = getattr(bn, "execute_on_main_thread", None)
    if callable(runner):
        runner(function)
    else:
        function()


def cmd_clear(bv: Any) -> Any:
    """List the plugin's tags and highlights in a background task, then ask what to remove, confirm, and remove it in
    another background task.

    Returns the started :class:`ClearTask` (which reports the result), or ``(0, 0)`` when nothing was removed, once
    the listing finished and the questions were answered (always with the stand-in API, whose tasks run at once);
    until then the :class:`ClearListTask`.
    """
    listing = ClearListTask(bv)
    listing.start()
    return listing if listing.outcome is None else listing.outcome


def _ask_and_clear(bv: Any, tags: Any, records: int, has_type: bool, groups: List[Tuple[str, int]]) -> Any:
    """The questions of :func:`cmd_clear` over the listed ``tags``; the started ClearTask or ``(0, 0)``."""
    if not records and (tags == [] or (tags is None and not has_type)):
        _message("There are no Deep Search tags or highlights to clear.")
        return 0, 0
    label: Optional[str] = None
    count_text = "all" if tags is None else str(len(tags))
    if len(groups) > 1:
        choices = ["Everything: %s tag(s) and %d highlighted instruction(s)" % (count_text, records)]
        choices += ["Only the %d tag(s) of %s" % (count, name) for name, count in groups[:50]]
        index = bn.get_choice_input("What should be removed?", MENU + ": Clear Tags and Highlights", _labels(choices))
        if not isinstance(index, int) or isinstance(index, bool) or not 0 <= index < len(choices):
            return 0, 0
        if index > 0:
            label = groups[index - 1][0]
    if label is None:
        question = ("Remove %s tag(s) of type '%s' (including any you added yourself) and the cyan highlights of "
                    "%d instruction(s) set by Deep Search?" % (count_text, bn_adapter.TAG_TYPE_NAME, records))
    else:
        question = "Remove the %d tag(s) of %s?" % (dict(groups)[label], label)
    # Tags are removed one by one as undoable user actions; only the fallback (tags that cannot be listed)
    # removes the whole tag type, which is not guaranteed to be undoable.
    if not _confirm(question + ("" if tags is None else "\n\nUndo restores them.")):
        return 0, 0
    task = ClearTask(bv, label, tags)
    task.start()
    return task


# --------------------------------------------------------------------------
# registration
# --------------------------------------------------------------------------
def _register_settings() -> None:
    settings = bn.Settings()
    settings.register_group(SETTINGS_GROUP, MENU)
    for key, properties in SETTINGS:
        settings.register_setting(key, json.dumps(properties))


def register() -> bool:
    """Register the settings and commands once; later calls return False and do nothing."""
    global _REGISTERED
    with _LOCK:
        if _REGISTERED:
            return False
        _register_settings()
        command = bn.PluginCommand
        command.register(CMD_HEX, "Search for hex bytes with ?? wildcards, nibble or bit masks", cmd_hex, _valid_view)
        command.register(CMD_YARA, "Search for a YARA hex string (jumps, alternations, ~ negation)", cmd_yara, _valid_view)
        command.register(CMD_REGEX, "Search the bytes with a Python regular expression", cmd_regex, _valid_view)
        command.register(CMD_STRING, "Search for text in any encoding, also XOR- or base64-encoded", cmd_string,
                         _valid_view)
        command.register(CMD_VALUE, "Search for an integer or pointer value stored as bytes", cmd_value, _valid_view)
        command.register(CMD_IL, "Search the disassembly, IL or Pseudo C text of functions", cmd_il, _valid_view)
        command.register_for_range(CMD_SELECTION, "Search for a pattern inside the selected address range",
                                   cmd_selection, _valid_range)
        command.register_for_range(CMD_SELECTED_BYTES, "Search the whole binary for the selected bytes",
                                   cmd_selected_bytes, _valid_range)
        command.register_for_range(CMD_IL_SELECTION, "Search the IL text of the functions in the selection",
                                   cmd_il_selection, _valid_range)
        command.register_for_address(CMD_NEXT, "Go to the next match of the most recent byte search", cmd_next,
                                     _valid_address)
        command.register_for_address(CMD_PREVIOUS, "Go to the previous match of the most recent byte search",
                                     cmd_previous, _valid_address)
        command.register(CMD_REPEAT, "Run the most recent Deep Search again", cmd_repeat, _valid_view)
        command.register(CMD_HISTORY, "Run, change or remove an earlier Deep Search", cmd_history, _valid_view)
        command.register(CMD_SAVE, "Save all results of the most recent search as CSV or JSON", cmd_save, _valid_view)
        command.register(CMD_CLEAR, "Remove Deep Search tags and instruction highlights (asks first)", cmd_clear,
                         _valid_view)
        _REGISTERED = True
        return True

