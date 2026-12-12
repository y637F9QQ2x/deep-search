"""Optional check of the API the plugin uses against a locally installed Binary Ninja.

The real ``binaryninja`` package is only parsed with :mod:`ast` (never
imported), so no license is needed.  Every member the adapter and plugin
call must exist with the parameter names they rely on, and the fake used
by the other tests must offer the same members and enum values.  The
module is skipped when no installation is found; set ``BN_PYTHON_DIR`` to
an installation's ``python`` directory to point it somewhere specific.
"""

from __future__ import annotations

import ast
import enum
import inspect
import os

import pytest

import binaryninja as fake


def _candidates():
    explicit = os.environ.get("BN_PYTHON_DIR")
    if explicit:
        yield explicit
    home = os.path.expanduser("~")
    for user_dir in (
        os.path.join(os.environ.get("APPDATA", ""), "Binary Ninja"),
        os.path.join(home, "Library", "Application Support", "Binary Ninja"),
        os.path.join(home, ".binaryninja"),
    ):
        try:
            with open(os.path.join(user_dir, "lastrun"), encoding="utf-8") as handle:
                install = handle.read().strip()
        except OSError:
            continue
        yield os.path.join(install, "python")
        yield os.path.join(install, "Resources", "python")
    yield os.path.join(os.environ.get("LOCALAPPDATA", ""), "Programs", "Vector35", "BinaryNinja", "python")
    yield os.path.join("C:\\", "Program Files", "Vector35", "BinaryNinja", "python")
    yield "/Applications/Binary Ninja.app/Contents/Resources/python"
    yield os.path.join(home, "binaryninja", "python")
    yield "/opt/binaryninja/python"


def _find_api():
    for directory in _candidates():
        package = os.path.join(directory, "binaryninja")
        if os.path.isfile(os.path.join(package, "binaryview.py")):
            return package
    return None


API_DIR = _find_api()
pytestmark = pytest.mark.skipif(API_DIR is None, reason="no Binary Ninja installation found")

_TREES = {}


def tree(module):
    if module not in _TREES:
        with open(os.path.join(API_DIR, module), encoding="utf-8") as handle:
            _TREES[module] = ast.parse(handle.read())
    return _TREES[module]


def members(module, class_name):
    """name -> node for the methods, properties and fields of a class (or a module's functions)."""
    body = tree(module).body
    if class_name is not None:
        found = [node for node in body if isinstance(node, ast.ClassDef) and node.name == class_name]
        assert found, "%s has no class %s" % (module, class_name)
        body = found[0].body
    result = {}
    for node in body:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            result.setdefault(node.name, node)
        elif isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name):
            result.setdefault(node.target.id, node)
        elif isinstance(node, ast.Assign):
            for target in node.targets:
                if isinstance(target, ast.Name):
                    result.setdefault(target.id, node)
    return result


def parameters(node):
    names = [arg.arg for arg in node.args.posonlyargs + node.args.args]
    return names[1:] if names and names[0] in ("self", "cls") else names


# (module, class, member, leading parameter names the plugin relies on; None for properties/fields)
USED_API = [
    ("binaryview.py", "BinaryView", "read", ["addr", "length"]),
    ("binaryview.py", "BinaryView", "segments", None),
    ("binaryview.py", "BinaryView", "functions", None),
    ("binaryview.py", "BinaryView", "start", None),
    ("binaryview.py", "BinaryView", "end", None),
    ("binaryview.py", "BinaryView", "file", None),
    ("binaryview.py", "BinaryView", "get_sections_at", ["addr"]),
    ("binaryview.py", "BinaryView", "get_functions_containing", ["addr"]),
    ("binaryview.py", "BinaryView", "get_function_at", ["addr"]),
    ("binaryview.py", "BinaryView", "store_metadata", ["key", "md"]),
    ("binaryview.py", "BinaryView", "query_metadata", ["key"]),
    ("binaryview.py", "BinaryView", "remove_metadata", ["key"]),
    ("binaryview.py", "BinaryView", "session_data", None),
    ("binaryview.py", "BinaryView", "undoable_transaction", []),
    ("binaryview.py", "BinaryView", "begin_undo_actions", []),
    ("binaryview.py", "BinaryView", "commit_undo_actions", []),
    ("binaryview.py", "BinaryView", "create_tag_type", ["name", "icon"]),
    ("binaryview.py", "BinaryView", "get_tag_type", ["name"]),
    ("binaryview.py", "BinaryView", "remove_tag_type", ["tag_type"]),
    ("binaryview.py", "BinaryView", "add_tag", ["addr", "tag_type_name", "data"]),
    ("binaryview.py", "BinaryView", "get_tags_at", ["addr"]),
    ("binaryview.py", "BinaryView", "show_markdown_report", ["title", "contents", "plaintext"]),
    ("binaryview.py", "BinaryView", "offset", None),
    ("binaryview.py", "BinaryView", "view", None),
    ("binaryview.py", "BinaryView", "navigate", ["view_name", "offset"]),
    ("binaryview.py", "BinaryView", "parent_view", None),
    ("binaryview.py", "BinaryView", "arch", None),
    ("binaryview.py", "BinaryView", "endianness", None),
    ("binaryview.py", "BinaryView", "analysis_progress", None),
    ("binaryview.py", "BinaryView", "get_address_for_data_offset", ["offset"]),
    ("binaryview.py", "BinaryView", "get_data_var_at", ["addr"]),
    ("binaryview.py", "BinaryView", "get_previous_data_var_before", ["addr"]),
    ("binaryview.py", "BinaryView", "get_symbol_at", ["addr"]),
    ("binaryview.py", "BinaryView", "get_code_refs", ["addr", "length", "max_items"]),
    ("binaryview.py", "BinaryView", "get_data_refs", ["addr", "length", "max_items"]),
    ("binaryview.py", "BinaryView", "relocation_ranges_in_range", ["addr", "size"]),
    ("binaryview.py", "BinaryView", "tags_by_type", ["tag_type"]),
    ("binaryview.py", "BinaryView", "tags_all_scopes", None),
    ("binaryview.py", "BinaryView", "remove_user_data_tag", ["addr", "tag"]),
    ("binaryview.py", "DataVariable", "name", None),
    ("binaryview.py", "DataVariable", "symbol", None),
    ("binaryview.py", "DataVariable", "__len__", []),
    ("binaryview.py", "CoreDataVariable", "address", None),
    ("binaryview.py", "ReferenceSource", "address", None),
    ("binaryview.py", "AnalysisProgress", "state", None),
    ("filemetadata.py", "FileMetadata", "raw", None),
    ("filemetadata.py", "FileMetadata", "session_id", None),
    ("filemetadata.py", "FileMetadata", "filename", None),
    ("architecture.py", "Architecture", "address_size", None),
    ("binaryview.py", "Segment", "start", None),
    ("binaryview.py", "Segment", "end", None),
    ("binaryview.py", "Segment", "readable", None),
    ("binaryview.py", "Segment", "executable", None),
    ("binaryview.py", "Section", "name", None),
    ("binaryview.py", "TagType", "name", None),
    ("binaryview.py", "Tag", "type", None),
    ("binaryview.py", "Tag", "data", None),
    ("function.py", "Function", "name", None),
    ("function.py", "Function", "start", None),
    ("function.py", "Function", "instructions", None),
    ("function.py", "Function", "llil", None),
    ("function.py", "Function", "mlil", None),
    ("function.py", "Function", "hlil", None),
    ("function.py", "Function", "pseudo_c", None),
    ("function.py", "Function", "address_ranges", None),
    ("function.py", "Function", "analysis_skipped", None),
    ("function.py", "Function", "remove_user_address_tag", ["addr", "tag"]),
    ("function.py", "Function", "get_function_tags", []),
    ("function.py", "Function", "remove_user_function_tag", ["tag"]),
    ("languagerepresentation.py", "LanguageRepresentationFunction", "get_linear_lines", ["instr"]),
    ("function.py", "Function", "get_basic_block_at", ["addr"]),
    ("function.py", "Function", "set_user_instr_highlight", ["addr", "color"]),
    ("function.py", "Function", "get_instr_highlight", ["addr"]),
    ("function.py", "Function", "add_tag", ["tag_type", "data", "addr"]),
    ("function.py", "Function", "get_tags_at", ["addr"]),
    ("function.py", "DisassemblyTextLine", "address", None),
    ("function.py", "DisassemblyTextLine", "tokens", None),
    ("function.py", "DisassemblyTextLine", "__str__", []),
    ("basicblock.py", "BasicBlock", "get_instruction_containing_address", ["addr"]),
    ("highlevelil.py", "HighLevelILFunction", "root", None),
    ("highlevelil.py", "HighLevelILFunction", "instructions", None),
    ("highlevelil.py", "HighLevelILInstruction", "lines", None),
    ("highlevelil.py", "HighLevelILInstruction", "address", None),
    ("mediumlevelil.py", "MediumLevelILFunction", "instructions", None),
    ("mediumlevelil.py", "MediumLevelILFunction", "ssa_form", None),
    ("lowlevelil.py", "LowLevelILFunction", "ssa_form", None),
    ("highlevelil.py", "HighLevelILFunction", "ssa_form", None),
    ("mediumlevelil.py", "MediumLevelILInstruction", "address", None),
    ("lowlevelil.py", "LowLevelILFunction", "instructions", None),
    ("lowlevelil.py", "LowLevelILInstruction", "address", None),
    ("highlight.py", "HighlightColor", "color", None),
    ("highlight.py", "HighlightColor", "style", None),
    ("plugin.py", "PluginCommand", "register", ["name", "description", "action", "is_valid"]),
    ("plugin.py", "PluginCommand", "register_for_range", ["name", "description", "action", "is_valid"]),
    ("plugin.py", "PluginCommand", "register_for_address", ["name", "description", "action", "is_valid"]),
    ("plugin.py", "BackgroundTask", "progress", None),
    ("plugin.py", "BackgroundTask", "cancelled", None),
    ("plugin.py", "BackgroundTaskThread", "__init__", ["initial_progress_text", "can_cancel"]),
    ("plugin.py", "BackgroundTaskThread", "start", []),
    ("settings.py", "Settings", "register_group", ["group", "title"]),
    ("settings.py", "Settings", "register_setting", ["key", "properties"]),
    ("settings.py", "Settings", "contains", ["key"]),
    ("settings.py", "Settings", "get_bool", ["key"]),
    ("settings.py", "Settings", "get_integer", ["key"]),
    ("interaction.py", "TextLineField", "__init__", ["prompt", "default"]),
    ("interaction.py", "ChoiceField", "__init__", ["prompt", "choices", "default"]),
    ("interaction.py", "CheckboxField", "__init__", ["prompt", "default"]),
    ("interaction.py", "SaveFileNameField", "__init__", ["prompt", "ext"]),
    ("interaction.py", "MultilineTextField", "__init__", ["prompt", "default"]),
    ("interaction.py", "MultilineTextField", "result", None),
    ("interaction.py", "TextLineField", "result", None),
    ("interaction.py", "ChoiceField", "result", None),
    ("interaction.py", "CheckboxField", "result", None),
    ("interaction.py", "SaveFileNameField", "result", None),
    ("interaction.py", None, "get_form_input", ["fields", "title"]),
    ("interaction.py", None, "get_choice_input", ["prompt", "title", "choices"]),
    ("interaction.py", None, "show_message_box", ["title", "text", "buttons", "icon"]),
    ("interaction.py", None, "get_save_filename_input", ["prompt", "ext", "default_name"]),
    ("mainthread.py", None, "execute_on_main_thread", ["func"]),
    ("log.py", None, "log_info", ["text", "logger"]),
    ("log.py", None, "log_warn", ["text", "logger"]),
    ("log.py", None, "log_error", ["text", "logger"]),
    ("log.py", None, "log_debug", ["text", "logger"]),
]

ENUMS = [
    "HighlightStandardColor",
    "HighlightColorStyle",
    "MessageBoxButtonSet",
    "MessageBoxIcon",
    "MessageBoxButtonResult",
    "SymbolType",
    "SegmentFlag",
    "SectionSemantics",
    "SettingsScope",
    "MetadataStoreFlag",
    "AnalysisState",
    "Endianness",
]

FAKE_CLASSES = {
    "BinaryView": fake.BinaryView,
    "Segment": fake.Segment,
    "Section": fake.Section,
    "TagType": fake.TagType,
    "Tag": fake.Tag,
    "Function": fake.Function,
    "DisassemblyTextLine": fake.DisassemblyTextLine,
    "BasicBlock": fake.BasicBlock,
    "HighlightColor": fake.HighlightColor,
    "PluginCommand": fake.PluginCommand,
    "BackgroundTaskThread": fake.BackgroundTaskThread,
    "Settings": fake.Settings,
    "TextLineField": fake.TextLineField,
    "ChoiceField": fake.ChoiceField,
    "CheckboxField": fake.CheckboxField,
    "SaveFileNameField": fake.SaveFileNameField,
    "MultilineTextField": fake.MultilineTextField,
    "DataVariable": fake.DataVariable,
    "ReferenceSource": fake.ReferenceSource,
    "AnalysisProgress": fake.AnalysisProgress,
    "FileMetadata": fake.FileMetadata,
    "Architecture": fake.Architecture,
    "LanguageRepresentationFunction": fake.FakeLanguageRepresentation,
}


@pytest.mark.parametrize("module, class_name, member, params", USED_API, ids=lambda v: str(v))
def test_real_api_has_the_member(module, class_name, member, params):
    found = members(module, class_name)
    if class_name == "BackgroundTaskThread" and member not in found:
        found = members(module, "BackgroundTask")
    assert member in found, "%s.%s.%s is missing" % (module, class_name, member)
    if params is not None:
        node = found[member]
        assert isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)), member
        assert parameters(node)[: len(params)] == params, (member, parameters(node))


@pytest.mark.parametrize("module, class_name, member, params", USED_API, ids=lambda v: str(v))
def test_fake_offers_the_same_member(module, class_name, member, params):
    if class_name is None:
        target = getattr(fake, member, None)
        assert callable(target), member
    else:
        cls = FAKE_CLASSES.get(class_name)
        if cls is None:
            return  # IL classes are duck-typed in the fake (FakeILFunction / FakeILInstruction)
        instance_fields = {"start", "end", "address", "tokens", "type", "data", "name", "color", "result", "icon", "file",
                           "state", "raw", "session_id", "filename", "address_size", "analysis_skipped",
                           "analysis_progress", "parent_view", "endianness", "view", "arch"}
        assert hasattr(cls, member) or member in instance_fields, (class_name, member)
        target = getattr(cls, member, None)
    if params is not None and callable(target) and not isinstance(target, type):
        signature = list(inspect.signature(target).parameters)
        if signature and signature[0] in ("self", "cls"):
            signature = signature[1:]
        assert signature[: len(params)] == params, (member, signature)


def test_real_settings_support_aliases():
    """The renamed settings list their old keys under "aliases", a documented property of the real API."""
    settings_class = [node for node in tree("settings.py").body
                      if isinstance(node, ast.ClassDef) and node.name == "Settings"]
    assert settings_class
    assert '"aliases"' in (ast.get_docstring(settings_class[0]) or "")


@pytest.mark.parametrize("name", ENUMS)
def test_enum_values_match(name):
    real = members("enums.py", name)
    real_values = {key: ast.literal_eval(node.value) for key, node in real.items() if isinstance(node, ast.Assign)}
    fake_enum = getattr(fake, name)
    assert issubclass(fake_enum, enum.Enum)
    for member in fake_enum:
        assert real_values.get(member.name) == member.value, (name, member.name)
