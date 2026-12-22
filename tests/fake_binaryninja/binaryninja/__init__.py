"""Stand-in for the parts of the Binary Ninja Python API used by Deep Search.

For unit tests only.  Class, method and parameter names and enum values
follow the real ``binaryninja`` API; behaviour is simplified and
deterministic:

* ``BackgroundTaskThread.start`` runs the task synchronously,
* ``get_form_input`` / ``get_choice_input`` answer from scripted queues
  (``FORM_RESPONSES`` / ``CHOICE_RESPONSES``) and record every prompt,
* ``show_message_box`` answers from ``MESSAGE_RESPONSES`` (default: OK),
* ``BinaryView`` is backed by a bytearray; ``add_hole`` makes a range
  unreadable (reads stop at the first unreadable byte, like a view with
  unbacked memory); ``set_raw`` gives it a raw file view whose offsets map to
  segments through their ``data_offset``,
* ``execute_on_main_thread`` runs the callback immediately.
"""

from __future__ import annotations

import contextlib
import copy
import enum
import itertools
import json
from dataclasses import dataclass
from typing import Any, Callable, Dict, Iterator, List, Optional, Sequence, Tuple

FAKE = True

# --------------------------------------------------------------------------
# logging
# --------------------------------------------------------------------------
LOG: List[Tuple[str, str]] = []


def _log(level: str, text: Any) -> None:
    LOG.append((level, str(text)))


def log_debug(text: Any, logger: str = "") -> None:
    _log("debug", text)


def log_info(text: Any, logger: str = "") -> None:
    _log("info", text)


def log_warn(text: Any, logger: str = "") -> None:
    _log("warn", text)


def log_error(text: Any, logger: str = "") -> None:
    _log("error", text)


def log_alert(text: Any, logger: str = "") -> None:
    _log("alert", text)


# --------------------------------------------------------------------------
# enums (values match binaryninja.enums)
# --------------------------------------------------------------------------
class SymbolType(enum.IntEnum):
    FunctionSymbol = 0
    ImportAddressSymbol = 1
    ImportedFunctionSymbol = 2
    DataSymbol = 3
    ImportedDataSymbol = 4
    ExternalSymbol = 5
    LibraryFunctionSymbol = 6
    SymbolicFunctionSymbol = 7
    LocalLabelSymbol = 8


class SegmentFlag(enum.IntFlag):
    SegmentExecutable = 1
    SegmentWritable = 2
    SegmentReadable = 4
    SegmentContainsData = 8
    SegmentContainsCode = 16
    SegmentDenyWrite = 32
    SegmentDenyExecute = 64


class SectionSemantics(enum.IntEnum):
    DefaultSectionSemantics = 0
    ReadOnlyCodeSectionSemantics = 1
    ReadOnlyDataSectionSemantics = 2
    ReadWriteDataSectionSemantics = 3
    ExternalSectionSemantics = 4


class SettingsScope(enum.IntFlag):
    SettingsInvalidScope = 0
    SettingsAutoScope = 1
    SettingsDefaultScope = 2
    SettingsUserScope = 4
    SettingsProjectScope = 8
    SettingsResourceScope = 16


class HighlightStandardColor(enum.IntEnum):
    NoHighlightColor = 0
    BlueHighlightColor = 1
    GreenHighlightColor = 2
    CyanHighlightColor = 3
    RedHighlightColor = 4
    MagentaHighlightColor = 5
    YellowHighlightColor = 6
    OrangeHighlightColor = 7
    WhiteHighlightColor = 8
    BlackHighlightColor = 9


class HighlightColorStyle(enum.IntEnum):
    StandardHighlightColor = 0
    MixedHighlightColor = 1
    CustomHighlightColor = 2


class MessageBoxButtonSet(enum.IntEnum):
    OKButtonSet = 0
    YesNoButtonSet = 1
    YesNoCancelButtonSet = 2


class MessageBoxIcon(enum.IntEnum):
    InformationIcon = 0
    QuestionIcon = 1
    WarningIcon = 2
    ErrorIcon = 3


class MessageBoxButtonResult(enum.IntEnum):
    NoButton = 0
    YesButton = 1
    OKButton = 2
    CancelButton = 3


class MetadataStoreFlag(enum.IntFlag):
    MetadataStoreEphemeral = 0
    MetadataStorePersistent = 1
    MetadataStoreMarksAnalysisChanged = 2


class AnalysisState(enum.IntEnum):
    InitialState = 0
    HoldState = 1
    IdleState = 2
    DiscoveryState = 3
    DisassembleState = 4
    AnalyzeState = 5
    ExtendedAnalyzeState = 6


class Endianness(enum.IntEnum):
    LittleEndian = 0
    BigEndian = 1


class InstructionTextTokenType(enum.IntEnum):
    TextToken = 0
    InstructionToken = 1
    OperandSeparatorToken = 2
    RegisterToken = 3
    IntegerToken = 4
    PossibleAddressToken = 5
    BeginMemoryOperandToken = 6
    EndMemoryOperandToken = 7


# --------------------------------------------------------------------------
# highlight colors
# --------------------------------------------------------------------------
class HighlightColor:
    def __init__(self, color=None, mix_color=None, mix=None, red=None, green=None, blue=None, alpha=255):
        self.alpha = alpha
        self.color = None
        self.mix_color = None
        self.mix = None
        self.red = self.green = self.blue = None
        if red is not None and green is not None and blue is not None:
            self._style = HighlightColorStyle.CustomHighlightColor
            self.red, self.green, self.blue = red, green, blue
        elif mix_color is not None and mix is not None:
            self._style = HighlightColorStyle.MixedHighlightColor
            self.color = HighlightStandardColor.NoHighlightColor if color is None else color
            self.mix_color = mix_color
            self.mix = mix
        else:
            self._style = HighlightColorStyle.StandardHighlightColor
            self.color = HighlightStandardColor.NoHighlightColor if color is None else color

    @property
    def style(self) -> HighlightColorStyle:
        return self._style

    def _key(self) -> Tuple[Any, ...]:
        return (self._style, self.color, self.mix_color, self.mix, self.red, self.green, self.blue, self.alpha)

    def __eq__(self, other: object) -> bool:
        return isinstance(other, HighlightColor) and self._key() == other._key()

    def __hash__(self) -> int:
        return hash(self._key())

    def __repr__(self) -> str:
        return "<color: %s>" % (self.color,)


# --------------------------------------------------------------------------
# PluginCommand (records registrations)
# --------------------------------------------------------------------------
@dataclass
class RegisteredCommand:
    kind: str
    name: str
    description: str
    action: Callable[..., Any]
    is_valid: Optional[Callable[..., Any]]


class PluginCommand:
    registered: List[RegisteredCommand] = []

    @classmethod
    def _add(cls, kind: str, name: str, description: str, action: Any, is_valid: Any) -> None:
        if not isinstance(name, str) or not name:
            raise TypeError("command name must be a non-empty string")
        if not isinstance(description, str):
            raise TypeError("command description must be a string")
        if not callable(action):
            raise TypeError("command action must be callable")
        if is_valid is not None and not callable(is_valid):
            raise TypeError("is_valid must be callable or None")
        cls.registered.append(RegisteredCommand(kind, name, description, action, is_valid))

    @classmethod
    def register(cls, name: str, description: str, action: Any, is_valid: Any = None) -> None:
        cls._add("view", name, description, action, is_valid)

    @classmethod
    def register_for_address(cls, name: str, description: str, action: Any, is_valid: Any = None) -> None:
        cls._add("address", name, description, action, is_valid)

    @classmethod
    def register_for_range(cls, name: str, description: str, action: Any, is_valid: Any = None) -> None:
        cls._add("range", name, description, action, is_valid)

    @classmethod
    def register_for_function(cls, name: str, description: str, action: Any, is_valid: Any = None) -> None:
        cls._add("function", name, description, action, is_valid)

    @classmethod
    def names(cls) -> List[str]:
        return [command.name for command in cls.registered]

    @classmethod
    def get(cls, name: str) -> Optional[RegisteredCommand]:
        for command in cls.registered:
            if command.name == name:
                return command
        return None

    @classmethod
    def reset(cls) -> None:
        cls.registered.clear()


# --------------------------------------------------------------------------
# Settings (dict backed, shared like the real 'default' instance)
# --------------------------------------------------------------------------
_SETTING_TYPES = {"array", "boolean", "number", "string", "object"}


class Settings:
    _groups: Dict[str, str] = {}
    _schema: Dict[str, Dict[str, Any]] = {}
    _values: Dict[str, Any] = {}

    def __init__(self, instance_id: Optional[str] = None, handle: Any = None) -> None:
        self._instance_id = instance_id or "default"

    @property
    def instance_id(self) -> str:
        return self._instance_id

    def register_group(self, group: str, title: str) -> bool:
        self._groups[group] = title
        return True

    def register_setting(self, key: str, properties: str) -> bool:
        props = json.loads(properties)  # the real API also requires valid JSON
        group, _, name = key.partition(".")
        if not name or group not in self._groups:
            return False
        if not all(item in props for item in ("title", "type", "description")):
            return False
        if props["type"] not in _SETTING_TYPES:
            return False
        self._schema[key] = props
        return True

    def contains(self, key: str) -> bool:
        return key in self._schema

    def keys(self) -> List[str]:
        return list(self._schema)

    def _value(self, key: str, fallback: Any) -> Any:
        if key in self._values:
            return self._values[key]
        if key in self._schema:
            # "aliases" lists deprecated keys of a renamed setting: a value stored under one of them (a user
            # settings file written before the rename) is the setting's value until the new key is set
            for alias in self._schema[key].get("aliases", ()):
                if alias in self._values:
                    return self._values[alias]
            return self._schema[key].get("default", fallback)
        return fallback

    def get_bool(self, key: str, resource: Any = None) -> bool:
        return bool(self._value(key, False))

    def get_integer(self, key: str, resource: Any = None) -> int:
        return int(self._value(key, 0))

    def get_double(self, key: str, resource: Any = None) -> float:
        return float(self._value(key, 0.0))

    def get_string(self, key: str, resource: Any = None) -> str:
        return str(self._value(key, ""))

    def get_string_list(self, key: str, resource: Any = None) -> List[str]:
        return list(self._value(key, []))

    def _set(self, key: str, value: Any) -> bool:
        self._values[key] = value
        return True

    def set_bool(self, key: str, value: bool, resource: Any = None, scope: Any = SettingsScope.SettingsAutoScope) -> bool:
        return self._set(key, bool(value))

    def set_integer(self, key: str, value: int, resource: Any = None, scope: Any = SettingsScope.SettingsAutoScope) -> bool:
        return self._set(key, int(value))

    def set_double(self, key: str, value: float, resource: Any = None, scope: Any = SettingsScope.SettingsAutoScope) -> bool:
        return self._set(key, float(value))

    def set_string(self, key: str, value: str, resource: Any = None, scope: Any = SettingsScope.SettingsAutoScope) -> bool:
        return self._set(key, str(value))

    def set_string_list(self, key: str, value: List[str], resource: Any = None, scope: Any = SettingsScope.SettingsAutoScope) -> bool:
        return self._set(key, list(value))

    @classmethod
    def reset(cls) -> None:
        cls._groups.clear()
        cls._schema.clear()
        cls._values.clear()


# --------------------------------------------------------------------------
# background tasks
# --------------------------------------------------------------------------
class BackgroundTask:
    def __init__(self, initial_progress_text: str = "", can_cancel: bool = False, handle: Any = None) -> None:
        self.progress = initial_progress_text
        self.progress_history: List[str] = [initial_progress_text]
        self.can_cancel = can_cancel
        self.finished = False
        self.cancelled = False

    def __setattr__(self, name: str, value: Any) -> None:
        object.__setattr__(self, name, value)
        if name == "progress" and "progress_history" in self.__dict__:
            self.progress_history.append(value)

    def finish(self) -> None:
        self.finished = True

    def cancel(self) -> None:
        self.cancelled = True


class BackgroundTaskThread(BackgroundTask):
    def __init__(self, initial_progress_text: str = "", can_cancel: bool = False) -> None:
        BackgroundTask.__init__(self, initial_progress_text, can_cancel)
        self.started = False

    def run(self) -> None:
        pass

    def start(self) -> None:
        """Run synchronously so tests are deterministic."""
        self.started = True
        try:
            self.run()
        finally:
            self.finish()

    def join(self, timeout: Optional[float] = None) -> None:
        return None


# --------------------------------------------------------------------------
# interaction
# --------------------------------------------------------------------------
REPORTS: List[Tuple[str, str, str]] = []
MESSAGES: List[Tuple[str, str, Any, Any]] = []
FORMS: List[Tuple[str, List[Any]]] = []
FORM_RESPONSES: List[Optional[Dict[str, Any]]] = []
CHOICES: List[Tuple[str, str, List[str]]] = []
CHOICE_RESPONSES: List[Optional[int]] = []
TEXT_RESPONSES: List[Optional[str]] = []
MESSAGE_RESPONSES: List[Any] = []
SAVE_FILENAME: Optional[str] = None
SAVE_PROMPTS: List[Tuple[str, str, str]] = []
MAIN_THREAD_CALLS: List[Any] = []


class LabelField:
    def __init__(self, text: str) -> None:
        self.text = text


class SeparatorField:
    pass


class _InputField:
    def __init__(self, prompt: str, default: Any = None) -> None:
        self.prompt = prompt
        self.default = default
        self.result: Any = None

    def _default_result(self) -> Any:
        return self.default


class TextLineField(_InputField):
    def __init__(self, prompt: str, default: Optional[str] = None) -> None:
        _InputField.__init__(self, prompt, default)

    def _default_result(self) -> Any:
        return "" if self.default is None else self.default


class MultilineTextField(TextLineField):
    pass


class IntegerField(_InputField):
    def __init__(self, prompt: str, default: Optional[int] = None) -> None:
        _InputField.__init__(self, prompt, default)

    def _default_result(self) -> Any:
        return 0 if self.default is None else self.default


class ChoiceField(_InputField):
    def __init__(self, prompt: str, choices: List[str], default: Optional[int] = None) -> None:
        _InputField.__init__(self, prompt, default)
        self.choices = list(choices)

    def _default_result(self) -> Any:
        return 0 if self.default is None else self.default


class OpenFileNameField(_InputField):
    def __init__(self, prompt: str, ext: str = "", default: Optional[str] = None) -> None:
        _InputField.__init__(self, prompt, default)
        self.ext = ext

    def _default_result(self) -> Any:
        return "" if self.default is None else self.default


class SaveFileNameField(_InputField):
    def __init__(self, prompt: str, ext: str = "", default_name: str = "", default: Optional[str] = None) -> None:
        _InputField.__init__(self, prompt, default)
        self.ext = ext
        self.default_name = default_name

    def _default_result(self) -> Any:
        return "" if self.default is None else self.default


class DirectoryNameField(OpenFileNameField):
    pass


class CheckboxField(_InputField):
    def __init__(self, prompt: str, default: Optional[bool]) -> None:
        _InputField.__init__(self, prompt, default)

    def _default_result(self) -> Any:
        return bool(self.default)


def _encode_like_the_core(fields: Sequence[Any], title: str) -> None:
    """Encode a form as Binary Ninja's interaction.py does before showing it.

    Prompts, labels and pre-filled text go through ``cstr`` (UTF-8), choice
    labels through ``.encode('charmap')`` (Latin-1); both raise
    UnicodeEncodeError on text they cannot carry.
    """
    str(title).encode("utf-8")
    for item in fields:
        if isinstance(item, str):
            item.encode("utf-8")
            continue
        if not isinstance(item, _InputField):
            continue
        str(item.prompt).encode("utf-8")
        if isinstance(item, ChoiceField):
            for choice in item.choices:
                str(choice).encode("charmap")
        elif isinstance(item, TextLineField) and isinstance(item.default, str):
            item.default.encode("utf-8")


def get_form_input(fields: Sequence[Any], title: str) -> bool:
    """Answer from FORM_RESPONSES: ``None`` cancels, a dict maps prompts to results.

    Fields not named in the response keep their default, as in the UI.
    Unknown prompts raise KeyError so tests cannot silently mistype them.
    """
    FORMS.append((title, list(fields)))
    _encode_like_the_core(fields, title)
    if not FORM_RESPONSES:
        return False
    response = FORM_RESPONSES.pop(0)
    if response is None:
        return False
    inputs = [f for f in fields if isinstance(f, _InputField)]
    unknown = set(response) - {f.prompt for f in inputs}
    if unknown:
        raise KeyError("form %r has no field(s) %s" % (title, sorted(unknown)))
    for item in inputs:
        item.result = response[item.prompt] if item.prompt in response else item._default_result()
    return True


def get_choice_input(prompt: str, title: str, choices: List[str]) -> Optional[int]:
    CHOICES.append((prompt, title, list(choices)))
    for choice in choices:
        str(choice).encode("charmap")  # as Binary Ninja's get_choice_input does
    return CHOICE_RESPONSES.pop(0) if CHOICE_RESPONSES else None


def get_text_line_input(prompt: str, title: str) -> Optional[str]:
    return TEXT_RESPONSES.pop(0) if TEXT_RESPONSES else None


def get_save_filename_input(prompt: str, ext: str = "", default_name: str = "") -> Optional[str]:
    SAVE_PROMPTS.append((prompt, ext, default_name))
    return SAVE_FILENAME


def show_message_box(title: str, text: str, buttons: Any = MessageBoxButtonSet.OKButtonSet,
                     icon: Any = MessageBoxIcon.InformationIcon) -> MessageBoxButtonResult:
    MESSAGES.append((title, text, buttons, icon))
    if MESSAGE_RESPONSES:
        return MESSAGE_RESPONSES.pop(0)
    return MessageBoxButtonResult.OKButton


def execute_on_main_thread(func: Callable[[], Any]) -> None:
    MAIN_THREAD_CALLS.append(func)
    func()


def show_markdown_report(title: str, contents: str, plaintext: str = "") -> None:
    REPORTS.append((title, contents, plaintext))


def show_plain_text_report(title: str, contents: str) -> None:
    REPORTS.append((title, contents, contents))


def reset() -> None:
    """Clear every piece of global fake state."""
    global SAVE_FILENAME
    LOG.clear()
    REPORTS.clear()
    MESSAGES.clear()
    FORMS.clear()
    FORM_RESPONSES.clear()
    CHOICES.clear()
    CHOICE_RESPONSES.clear()
    TEXT_RESPONSES.clear()
    MESSAGE_RESPONSES.clear()
    SAVE_PROMPTS.clear()
    MAIN_THREAD_CALLS.clear()
    SAVE_FILENAME = None
    PluginCommand.reset()
    Settings.reset()


# --------------------------------------------------------------------------
# analysis objects
# --------------------------------------------------------------------------
@dataclass
class InstructionTextToken:
    type: Any
    text: str
    value: int = 0
    size: int = 0
    operand: int = 0xFFFFFFFF
    context: int = 0
    address: int = 0

    def __str__(self) -> str:
        return self.text


class DisassemblyTextLine:
    def __init__(self, tokens: List[InstructionTextToken], address: Optional[int] = None) -> None:
        self.tokens = tokens
        self.address = address

    def __str__(self) -> str:
        return "".join(map(str, self.tokens))


class FakeILInstruction:
    """An IL instruction: an address and its text (``str()``)."""

    def __init__(self, address: int, text: str) -> None:
        self.address = address
        self._text = text

    def __str__(self) -> str:
        return self._text


class _HlilRoot:
    def __init__(self, lines: List[DisassemblyTextLine]) -> None:
        self._lines = lines

    @property
    def lines(self) -> Iterator[DisassemblyTextLine]:
        return iter(list(self._lines))


class FakeILFunction:
    """LLIL/MLIL/HLIL function: ``instructions``, plus ``root.lines`` for HLIL and an optional ``ssa_form``."""

    def __init__(self, instructions: Sequence[Tuple[int, str]], lines: Optional[Sequence[Tuple[Optional[int], str]]] = None,
                 ssa: Optional["FakeILFunction"] = None):
        self._instructions = [FakeILInstruction(address, text) for address, text in instructions]
        self.root = None
        self.ssa_form = ssa
        if lines is not None:
            self.root = _HlilRoot([
                DisassemblyTextLine([InstructionTextToken(InstructionTextTokenType.TextToken, text)], address)
                for address, text in lines
            ])

    @property
    def instructions(self) -> Iterator[FakeILInstruction]:
        return iter(list(self._instructions))


class FakeLanguageRepresentation:
    """Pseudo C of a function: ``get_linear_lines(hlil.root)`` returns its lines."""

    def __init__(self, lines: Sequence[Tuple[Optional[int], str]]) -> None:
        self._lines = [DisassemblyTextLine([InstructionTextToken(InstructionTextTokenType.TextToken, text)], address)
                       for address, text in lines]

    def get_linear_lines(self, instr: Any, settings: Any = None) -> List[DisassemblyTextLine]:
        return list(self._lines)


@dataclass
class ReferenceSource:
    function: Any
    arch: Any
    address: int


class DataVariable:
    def __init__(self, view: "BinaryView", address: int, width: int, name: Optional[str] = None) -> None:
        self.view = view
        self.address = address
        self._width = width
        self._name = name

    def __len__(self) -> int:
        return self._width

    @property
    def name(self) -> Optional[str]:
        return self._name

    @property
    def symbol(self) -> Optional["CoreSymbol"]:
        return None if self._name is None else CoreSymbol(SymbolType.DataSymbol, self.address, self._name)


@dataclass
class Architecture:
    name: str = "x86"
    address_size: int = 4


@dataclass
class AddressRange:
    start: int
    end: int


class CoreSymbol:
    def __init__(self, sym_type: Any, addr: int, short_name: str, full_name: Optional[str] = None,
                 raw_name: Optional[str] = None) -> None:
        self.type = SymbolType[sym_type] if isinstance(sym_type, str) else SymbolType(sym_type)
        self.address = addr
        self.short_name = short_name
        self.name = short_name
        self.full_name = full_name or short_name
        self.raw_name = raw_name or self.full_name

    def __repr__(self) -> str:
        return "<%s: %r @ %#x>" % (self.type.name, self.full_name, self.address)


class Symbol(CoreSymbol):
    pass


class Segment:
    def __init__(self, start: int, length: int, flags: int, data_length: Optional[int] = None) -> None:
        self._start = start
        self._length = length
        self._flags = int(flags)
        self._data_length = length if data_length is None else data_length

    @property
    def start(self) -> int:
        return self._start

    @property
    def end(self) -> int:
        return self._start + self._length

    @property
    def length(self) -> int:
        return self._length

    @property
    def data_length(self) -> int:
        return self._data_length

    @property
    def executable(self) -> bool:
        return bool(self._flags & SegmentFlag.SegmentExecutable)

    @property
    def writable(self) -> bool:
        return bool(self._flags & SegmentFlag.SegmentWritable)

    @property
    def readable(self) -> bool:
        return bool(self._flags & SegmentFlag.SegmentReadable)

    def __contains__(self, address: int) -> bool:
        return self.start <= address < self.end

    def __repr__(self) -> str:
        return "<segment: %#x-%#x>" % (self.start, self.end)


class Section:
    def __init__(self, name: str, start: int, length: int,
                 semantics: SectionSemantics = SectionSemantics.DefaultSectionSemantics) -> None:
        self._name = name
        self._start = start
        self._length = length
        self._semantics = semantics

    @property
    def name(self) -> str:
        return self._name

    @property
    def start(self) -> int:
        return self._start

    @property
    def length(self) -> int:
        return self._length

    @property
    def end(self) -> int:
        return self._start + self._length

    @property
    def semantics(self) -> SectionSemantics:
        return self._semantics

    def __contains__(self, address: int) -> bool:
        return self.start <= address < self.end

    def __repr__(self) -> str:
        return "<section %s: %#x-%#x>" % (self._name, self.start, self.end)


class TagType:
    def __init__(self, name: str, icon: str) -> None:
        self.name = name
        self.icon = icon

    def __repr__(self) -> str:
        return "<tag type %s: %s>" % (self.name, self.icon)


class Tag:
    def __init__(self, tag_type: TagType, data: str) -> None:
        self.type = tag_type
        self.data = data

    def __repr__(self) -> str:
        return "<tag %s: %s>" % (self.type.name, self.data)


class BasicBlock:
    def __init__(self, function: "Function", start: int, instructions: Sequence[Tuple[List[InstructionTextToken], int]]):
        self._function = function
        self.start = start
        self._instructions = list(instructions)
        self.end = start + sum(length for _tokens, length in self._instructions)

    @property
    def function(self) -> "Function":
        return self._function

    @property
    def length(self) -> int:
        return self.end - self.start

    @property
    def instruction_count(self) -> int:
        return len(self._instructions)

    def __iter__(self) -> Iterator[Tuple[List[InstructionTextToken], int]]:
        for tokens, length in self._instructions:
            yield tokens, length

    def __contains__(self, address: int) -> bool:
        return self.start <= address < self.end

    def get_instruction_containing_address(self, addr: int) -> Tuple[bool, int]:
        address = self.start
        for _tokens, length in self._instructions:
            if address <= addr < address + length:
                return True, address
            address += length
        return False, 0

    def __repr__(self) -> str:
        return "<block: %#x-%#x>" % (self.start, self.end)


class Function:
    def __init__(self, view: "BinaryView", start: int, name: str) -> None:
        self._view = view
        self.start = start
        self._name = name
        self.arch = view.arch
        self._blocks: List[BasicBlock] = []
        self._highlights: Dict[int, HighlightColor] = {}
        self._address_tags: Dict[int, List[Tag]] = {}
        self._function_tags: List[Tag] = []
        self.il: Dict[str, Any] = {}
        self.analysis_skipped = False

    # -- identity ------------------------------------------------------
    @property
    def view(self) -> "BinaryView":
        return self._view

    @property
    def name(self) -> str:
        return self._name

    @name.setter
    def name(self, value: str) -> None:
        self._name = value

    @property
    def symbol(self) -> CoreSymbol:
        return CoreSymbol(SymbolType.FunctionSymbol, self.start, self._name)

    # -- structure -----------------------------------------------------
    @property
    def basic_blocks(self) -> List[BasicBlock]:
        return list(self._blocks)

    @property
    def address_ranges(self) -> List[AddressRange]:
        return [AddressRange(block.start, block.end) for block in sorted(self._blocks, key=lambda b: b.start)]

    @property
    def lowest_address(self) -> int:
        return min(block.start for block in self._blocks)

    @property
    def highest_address(self) -> int:
        return max(block.end for block in self._blocks) - 1

    @property
    def instructions(self) -> Iterator[Tuple[List[InstructionTextToken], int]]:
        for block in self._blocks:
            start = block.start
            for tokens, length in block:
                yield tokens, start
                start += length

    def get_basic_block_at(self, addr: int, arch: Any = None) -> Optional[BasicBlock]:
        for block in self._blocks:
            if addr in block:
                return block
        return None

    def _contains(self, address: int) -> bool:
        return any(address in block for block in self._blocks)

    # -- IL --------------------------------------------------------------
    def _il(self, level: str) -> Any:
        value = self.il.get(level)
        if isinstance(value, Exception):
            raise value
        return value

    @property
    def llil(self) -> Any:
        return self._il("llil")

    @property
    def mlil(self) -> Any:
        return self._il("mlil")

    @property
    def hlil(self) -> Any:
        return self._il("hlil")

    @property
    def pseudo_c(self) -> Any:
        return self._il("pseudo_c")

    def language_representation(self, language: str) -> Any:
        return self.pseudo_c if language == "Pseudo C" else None

    # -- highlights ------------------------------------------------------
    def set_user_instr_highlight(self, addr: int, color: Any, arch: Any = None) -> None:
        if not isinstance(color, (HighlightStandardColor, HighlightColor)):
            raise ValueError("Specified color is not one of HighlightStandardColor, highlight.HighlightColor")
        if isinstance(color, HighlightStandardColor):
            color = HighlightColor(color)
        self._view._record_change()
        if color.style == HighlightColorStyle.StandardHighlightColor and color.color == HighlightStandardColor.NoHighlightColor:
            self._highlights.pop(addr, None)
        else:
            self._highlights[addr] = color

    def get_instr_highlight(self, addr: int, arch: Any = None) -> HighlightColor:
        return self._highlights.get(addr, HighlightColor(color=HighlightStandardColor.NoHighlightColor))

    @property
    def highlights(self) -> Dict[int, HighlightColor]:
        """Fake-only: the highlighted instruction addresses."""
        return dict(self._highlights)

    # -- tags --------------------------------------------------------------
    def add_tag(self, tag_type: str, data: str, addr: Optional[int] = None, auto: bool = False, arch: Any = None) -> None:
        """An address tag at ``addr``, or (``addr`` is None) a function tag, as in the real API."""
        resolved = self._view.get_tag_type(tag_type)
        if resolved is None:
            return
        self._view._record_change()
        if addr is None:
            self._function_tags.append(Tag(resolved, data))
        else:
            self._address_tags.setdefault(addr, []).append(Tag(resolved, data))

    def get_tags_at(self, addr: int, arch: Any = None, auto: Optional[bool] = None) -> List[Tag]:
        """Address tags only: like the real API, function tags are not included."""
        return list(self._address_tags.get(addr, []))

    def get_function_tags(self, auto: Optional[bool] = None, tag_type: Optional[str] = None) -> List[Tag]:
        return [tag for tag in self._function_tags if tag_type is None or tag.type.name == tag_type]

    def remove_user_function_tag(self, tag: Tag) -> None:
        if tag in self._function_tags:
            self._view._record_change()
            self._function_tags.remove(tag)

    def remove_user_address_tag(self, addr: int, tag: Tag, arch: Any = None) -> None:
        tags = self._address_tags.get(addr, [])
        if tag in tags:
            self._view._record_change()
            tags.remove(tag)
            if not tags:
                del self._address_tags[addr]

    def _drop_tag_type(self, name: str) -> None:
        for addr in list(self._address_tags):
            kept = [tag for tag in self._address_tags[addr] if tag.type.name != name]
            if kept:
                self._address_tags[addr] = kept
            else:
                del self._address_tags[addr]
        self._function_tags = [tag for tag in self._function_tags if tag.type.name != name]

    def __repr__(self) -> str:
        return "<func: %s @ %#x>" % (self._name, self.start)


@dataclass
class AnalysisProgress:
    state: AnalysisState
    count: int
    total: int

    def __str__(self) -> str:
        if self.state == AnalysisState.IdleState:
            return "Idle"
        return "Analyzing (%d/%d)" % (self.count, self.total)


_SESSIONS = itertools.count(1)


class FileMetadata:
    def __init__(self, filename: str) -> None:
        self.filename = filename
        self.raw: Optional["BinaryView"] = None
        self.session_id = next(_SESSIONS)


class _AssociatedDataStore(dict):
    """Stand-in for binaryninja.associateddatastore._AssociatedDataStore: a dict subclass (so it can be weakly
    referenced, as the real one can)."""


class BinaryView:
    """In-memory view backed by a bytearray starting at ``start``."""

    def __init__(self, data: bytes = b"", start: int = 0x400000, filename: str = "sample.bin",
                 arch: Optional[Architecture] = None) -> None:
        self._data = bytearray(data)
        self._start = start
        self.file = FileMetadata(filename)
        self.arch = arch or Architecture()
        self._segments: List[Segment] = []
        self._sections: Dict[str, Section] = {}
        self._functions: List[Function] = []
        self._symbols: List[CoreSymbol] = []
        self._holes: List[Tuple[int, int]] = []
        self._metadata: Dict[str, Any] = {}
        self._session_data: Dict[Any, Any] = _AssociatedDataStore()
        self._comments: Dict[int, str] = {}
        self._tag_types: Dict[str, TagType] = {}
        self._data_tags: Dict[int, List[Tag]] = {}
        self.reports: List[Tuple[str, str, str]] = []
        self.reads: List[Tuple[int, int]] = []
        self.undo_log: List[str] = []
        self.changes = 0
        self.endianness = Endianness.LittleEndian
        self._offset = start
        self.view = "Linear:Fake"
        self.navigations: List[Tuple[str, int]] = []
        self.analysis_progress = AnalysisProgress(AnalysisState.IdleState, 0, 0)
        self._data_vars: Dict[int, DataVariable] = {}
        self._code_refs: Dict[int, List[int]] = {}
        self._data_refs: Dict[int, List[int]] = {}
        self._relocations: List[Tuple[int, int]] = []
        self._data_offsets: List[Tuple[int, int, int]] = []  # (address, length, file offset)
        self.parent_view: Optional["BinaryView"] = None

    # -- raw data ------------------------------------------------------
    @property
    def start(self) -> int:
        return self._start

    @property
    def end(self) -> int:
        return self._start + len(self._data)

    @property
    def length(self) -> int:
        return len(self._data)

    def __len__(self) -> int:
        return len(self._data)

    def add_hole(self, start: int, end: int) -> None:
        """Fake-only: make ``[start, end)`` unreadable."""
        self._holes.append((start, end))

    def read(self, addr: int, length: int) -> bytes:
        if addr < 0 or length < 0:
            raise ValueError("length and address must both be positive")
        self.reads.append((addr, length))
        end = min(addr + length, self.end)
        for hole_start, hole_end in self._holes:
            if hole_start <= addr < hole_end:
                return b""
            if addr < hole_start < end:
                end = hole_start
        offset = addr - self._start
        if offset < 0 or end <= addr:
            return b""
        return bytes(self._data[offset : end - self._start])

    def write(self, addr: int, data: bytes) -> int:
        offset = addr - self._start
        if offset < 0:
            raise ValueError("write below the view start")
        stop = offset + len(data)
        if stop > len(self._data):
            self._data.extend(b"\x00" * (stop - len(self._data)))
        self._data[offset:stop] = data
        return len(data)

    # -- navigation -------------------------------------------------------
    @property
    def offset(self) -> int:
        return self._offset

    @offset.setter
    def offset(self, value: int) -> None:
        self._offset = value
        self.navigations.append((self.view, value))

    def navigate(self, view_name: str, offset: int) -> bool:
        self._offset = offset
        self.navigations.append((view_name, offset))
        return True

    # -- raw file ---------------------------------------------------------
    def set_raw(self, data: bytes) -> "BinaryView":
        """Fake-only: give the view a raw file view holding ``data`` (file offsets from 0)."""
        raw = BinaryView(data, start=0, filename=self.file.filename)
        self.file.raw = raw
        self.parent_view = raw
        return raw

    def get_address_for_data_offset(self, offset: int) -> Optional[int]:
        for address, length, data_offset in self._data_offsets:
            if data_offset <= offset < data_offset + length:
                return address + offset - data_offset
        return None

    # -- segments / sections --------------------------------------------
    def add_segment(self, start: int, length: int, flags: int = SegmentFlag.SegmentReadable,
                    data_length: Optional[int] = None, data_offset: Optional[int] = None) -> Segment:
        segment = Segment(start, length, flags, data_length)
        self._segments.append(segment)
        if data_offset is not None:
            self._data_offsets.append((start, segment.data_length, data_offset))
        return segment

    @property
    def segments(self) -> List[Segment]:
        return list(self._segments)

    def get_segment_at(self, addr: int) -> Optional[Segment]:
        for segment in self._segments:
            if addr in segment:
                return segment
        return None

    def add_section(self, name: str, start: int, length: int,
                    semantics: SectionSemantics = SectionSemantics.DefaultSectionSemantics) -> Section:
        section = Section(name, start, length, semantics)
        self._sections[name] = section
        return section

    @property
    def sections(self) -> Dict[str, Section]:
        return dict(self._sections)

    def get_sections_at(self, addr: int) -> List[Section]:
        return [section for section in self._sections.values() if addr in section]

    # -- functions ------------------------------------------------------
    def add_function(self, start: int, blocks: Sequence[Sequence[Tuple[bytes, str]]], name: Optional[str] = None) -> Function:
        """Fake-only: lay out blocks of ``(code bytes, text)`` instructions contiguously from ``start``.

        A block given as ``(address, instructions)`` starts at ``address`` instead.
        """
        function = Function(self, start, name or "sub_%x" % start)
        address = start
        for block in blocks:
            if isinstance(block, tuple) and len(block) == 2 and isinstance(block[0], int):
                address, block = block
            block_start = address
            instructions = []
            for code, text in block:
                self.write(address, code)
                instructions.append(([InstructionTextToken(InstructionTextTokenType.TextToken, text)], len(code)))
                address += len(code)
            function._blocks.append(BasicBlock(function, block_start, instructions))
        self._functions.append(function)
        return function

    @property
    def functions(self) -> List[Function]:
        return list(self._functions)

    def get_function_at(self, addr: int, plat: Any = None) -> Optional[Function]:
        for function in self._functions:
            if function.start == addr:
                return function
        return None

    def get_functions_containing(self, addr: int, plat: Any = None) -> List[Function]:
        return [function for function in self._functions if function._contains(addr)]

    def get_basic_blocks_at(self, addr: int) -> List[BasicBlock]:
        return [block for function in self._functions for block in function._blocks if addr in block]

    # -- data variables and references --------------------------------------
    def add_data_var(self, address: int, width: int, name: Optional[str] = None) -> DataVariable:
        """Fake-only: define a data variable of ``width`` bytes."""
        variable = DataVariable(self, address, width, name)
        self._data_vars[address] = variable
        return variable

    def get_data_var_at(self, addr: int) -> Optional[DataVariable]:
        return self._data_vars.get(addr)

    def get_previous_data_var_before(self, addr: int) -> Optional[DataVariable]:
        starts = [start for start in self._data_vars if start < addr]
        return self._data_vars[max(starts)] if starts else None

    def add_code_ref(self, source: int, target: int) -> None:
        """Fake-only: code at ``source`` references ``target``."""
        self._code_refs.setdefault(target, []).append(source)

    def add_data_ref(self, source: int, target: int) -> None:
        """Fake-only: data at ``source`` references ``target``."""
        self._data_refs.setdefault(target, []).append(source)

    def _refs(self, table: Dict[int, List[int]], addr: int, length: Optional[int]) -> List[int]:
        stop = addr + (length or 1)
        return sorted(source for target, sources in table.items() if addr <= target < stop for source in sources)

    def get_code_refs(self, addr: int, length: Optional[int] = None, max_items: Optional[int] = None) -> Iterator[ReferenceSource]:
        sources = self._refs(self._code_refs, addr, length)[: max_items]
        return iter([ReferenceSource(None, self.arch, source) for source in sources])

    def get_data_refs(self, addr: int, length: Optional[int] = None, max_items: Optional[int] = None) -> Iterator[int]:
        return iter(self._refs(self._data_refs, addr, length)[: max_items])

    def add_relocation(self, start: int, end: int) -> None:
        """Fake-only: ``[start, end)`` is written by a relocation."""
        self._relocations.append((start, end))

    def relocation_ranges_in_range(self, addr: int, size: int) -> List[Tuple[int, int]]:
        return [(start, end) for start, end in self._relocations if start < addr + size and addr < end]

    # -- symbols ----------------------------------------------------------
    def define_user_symbol(self, sym: CoreSymbol) -> None:
        self._symbols.append(sym)

    def get_symbol_at(self, addr: int, namespace: Any = None) -> Optional[CoreSymbol]:
        for symbol in self._symbols:
            if symbol.address == addr:
                return symbol
        return None

    def get_symbols(self, start: Optional[int] = None, length: Optional[int] = None, namespace: Any = None) -> List[CoreSymbol]:
        if start is None:
            return list(self._symbols)
        stop = start + (length or 1)
        return [symbol for symbol in self._symbols if start <= symbol.address < stop]

    @property
    def symbols(self) -> Dict[str, List[CoreSymbol]]:
        result: Dict[str, List[CoreSymbol]] = {}
        for symbol in self._symbols:
            result.setdefault(symbol.raw_name, []).append(symbol)
        return result

    # -- metadata -----------------------------------------------------------
    def store_metadata(self, key: str, md: Any, flags: Any = MetadataStoreFlag.MetadataStorePersistent,
                       isAuto: Optional[bool] = None) -> None:
        if not isinstance(md, (str, bytes, int, float, bool, list, dict)):
            raise ValueError("unsupported metadata type")
        self._record_change()
        self._metadata[key] = copy.deepcopy(md)

    def query_metadata(self, key: str) -> Any:
        if key not in self._metadata:
            raise KeyError(key)
        return copy.deepcopy(self._metadata[key])

    def get_metadata(self, key: str, default: Any = None) -> Any:
        return copy.deepcopy(self._metadata.get(key, default))

    def remove_metadata(self, key: str) -> None:
        self._metadata.pop(key, None)

    @property
    def metadata(self) -> Dict[str, Any]:
        return copy.deepcopy(self._metadata)

    @property
    def session_data(self) -> Dict[Any, Any]:
        """Ephemeral per-view storage; never saved with the database.

        The real API returns a dict subclass (associateddatastore._AssociatedDataStore) that Binary Ninja drops
        when it frees the view; replacing ``_session_data`` models that.
        """
        return self._session_data

    # -- comments -------------------------------------------------------------
    def set_comment_at(self, addr: int, comment: str) -> None:
        self._record_change()
        if comment:
            self._comments[addr] = comment
        else:
            self._comments.pop(addr, None)

    def get_comment_at(self, addr: int) -> str:
        return self._comments.get(addr, "")

    # -- undo -------------------------------------------------------------------
    def _record_change(self) -> None:
        self.changes += 1

    def _snapshot(self) -> Any:
        return copy.deepcopy((
            self._tag_types,
            self._data_tags,
            self._comments,
            self._metadata,
            [(f._highlights, f._address_tags, f._function_tags) for f in self._functions],
        ))

    def _restore(self, state: Any) -> None:
        self._tag_types, self._data_tags, self._comments, self._metadata, functions = state
        for function, (highlights, tags, function_tags) in zip(self._functions, functions):
            function._highlights = highlights
            function._address_tags = tags
            function._function_tags = function_tags

    @contextlib.contextmanager
    def undoable_transaction(self) -> Iterator[None]:
        """Commit on success; revert the recorded state when the block raises."""
        state = self._snapshot()
        self.undo_log.append("begin")
        try:
            yield
        except BaseException:
            self._restore(state)
            self.undo_log.append("revert")
            raise
        self.undo_log.append("commit")

    def begin_undo_actions(self, anonymous_allowed: bool = True) -> str:
        self.undo_log.append("begin")
        return "undo-%d" % len(self.undo_log)

    def commit_undo_actions(self, id: Optional[str] = None) -> None:
        self.undo_log.append("commit")

    # -- tags -------------------------------------------------------------------
    def create_tag_type(self, name: str, icon: str) -> TagType:
        tag_type = TagType(name, icon)
        self._tag_types[name] = tag_type
        return tag_type

    def get_tag_type(self, name: str) -> Optional[TagType]:
        return self._tag_types.get(name)

    @property
    def tag_types(self) -> Dict[str, TagType]:
        return dict(self._tag_types)

    def remove_tag_type(self, tag_type: str) -> None:
        if tag_type not in self._tag_types:
            return
        self._record_change()
        del self._tag_types[tag_type]
        for addr in list(self._data_tags):
            kept = [tag for tag in self._data_tags[addr] if tag.type.name != tag_type]
            if kept:
                self._data_tags[addr] = kept
            else:
                del self._data_tags[addr]
        for function in self._functions:
            function._drop_tag_type(tag_type)

    def add_tag(self, addr: int, tag_type_name: str, data: str, user: bool = True) -> None:
        tag_type = self.get_tag_type(tag_type_name)
        if tag_type is None:
            return
        self._record_change()
        self._data_tags.setdefault(addr, []).append(Tag(tag_type, data))

    def get_tags_at(self, addr: int, auto: Optional[bool] = None) -> List[Tag]:
        return list(self._data_tags.get(addr, []))

    def remove_user_data_tag(self, addr: int, tag: Tag) -> None:
        tags = self._data_tags.get(addr, [])
        if tag in tags:
            self._record_change()
            tags.remove(tag)
            if not tags:
                del self._data_tags[addr]

    def _all_tag_refs(self) -> List[Tuple[int, Tag]]:
        """Data, address and function tags; a function tag is listed at the function's start."""
        result = list(self.tags)
        for function in self._functions:
            for addr, tags in sorted(function._address_tags.items()):
                result.extend((addr, tag) for tag in tags)
            result.extend((function.start, tag) for tag in function._function_tags)
        return result

    @property
    def tags_all_scopes(self) -> List[Tuple[int, Tag]]:
        return self._all_tag_refs()

    def tags_by_type(self, tag_type: TagType) -> List[Tuple[int, Tag]]:
        return [(addr, tag) for addr, tag in self._all_tag_refs() if tag.type is tag_type]

    @property
    def tags(self) -> List[Tuple[int, Tag]]:
        return [(addr, tag) for addr, tags in sorted(self._data_tags.items()) for tag in tags]

    def all_tags(self) -> List[Tuple[int, str, str]]:
        """Fake-only: ``(address, type name, data)`` of data, function address and function tags."""
        result = [(addr, tag.type.name, tag.data) for addr, tag in self.tags]
        for function in self._functions:
            for addr, tags in function._address_tags.items():
                result.extend((addr, tag.type.name, tag.data) for tag in tags)
            result.extend((function.start, tag.type.name, tag.data) for tag in function._function_tags)
        return sorted(result)

    # -- reports ------------------------------------------------------------------
    def show_markdown_report(self, title: str, contents: str, plaintext: str = "") -> None:
        self.reports.append((title, contents, plaintext))
        REPORTS.append((title, contents, plaintext))

    def show_plain_text_report(self, title: str, contents: str) -> None:
        self.reports.append((title, contents, contents))
        REPORTS.append((title, contents, contents))

    def __repr__(self) -> str:
        return "<BinaryView: %s, start %#x, len %#x>" % (self.file.filename, self._start, len(self._data))


FakeBinaryView = BinaryView


def core_version() -> str:
    return "0.0.0-fake"
