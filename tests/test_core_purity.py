"""Static checks of the engineering rules: stdlib-only core, relative imports, Python 3.10 syntax."""

from __future__ import annotations

import ast
import os
import sys

import pytest

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PACKAGE = os.path.join(REPO, "deep_search")
CORE = os.path.join(PACKAGE, "core")
PACKAGE_NAME = os.path.basename(PACKAGE)


def python_files(*roots):
    found = []
    for root in roots:
        for directory, _dirs, files in os.walk(root):
            if "__pycache__" in directory:
                continue
            found.extend(os.path.join(directory, name) for name in sorted(files) if name.endswith(".py"))
    return sorted(found)


PLUGIN_FILES = python_files(PACKAGE) + [os.path.join(REPO, "__init__.py")]
CORE_FILES = python_files(CORE)
TEST_FILES = python_files(os.path.join(REPO, "tests"))


def relative(path):
    return os.path.relpath(path, REPO).replace(os.sep, "/")


def parse(path, feature_version=None):
    with open(path, encoding="utf-8") as handle:
        source = handle.read()
    kwargs = {} if feature_version is None else {"feature_version": feature_version}
    return source, ast.parse(source, filename=path, **kwargs)


def imported_modules(tree):
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                yield 0, alias.name
        elif isinstance(node, ast.ImportFrom):
            yield node.level, node.module or ""


def test_expected_files_exist():
    names = {relative(path) for path in PLUGIN_FILES}
    for expected in (
        "__init__.py",
        "deep_search/__init__.py",
        "deep_search/plugin.py",
        "deep_search/bn_adapter.py",
        "deep_search/core/__init__.py",
        "deep_search/core/pattern.py",
        "deep_search/core/matcher.py",
        "deep_search/core/scanner.py",
        "deep_search/core/text_search.py",
        "deep_search/core/reader.py",
        "deep_search/core/errors.py",
    ):
        assert expected in names, expected


@pytest.mark.parametrize("path", CORE_FILES, ids=relative)
def test_core_is_stdlib_only(path):
    _source, tree = parse(path)
    for level, module in imported_modules(tree):
        top = module.split(".")[0]
        assert top != "binaryninja", relative(path)
        if level == 0:
            assert top in sys.stdlib_module_names or top == "__future__", (relative(path), module)
        else:
            assert level == 1, (relative(path), "core modules only import from the core package")


@pytest.mark.parametrize("path", CORE_FILES, ids=relative)
def test_core_never_mentions_binaryninja(path):
    source, _tree = parse(path)
    code = [line for line in source.splitlines() if not line.lstrip().startswith("#")]
    assert not any("import binaryninja" in line or "from binaryninja" in line for line in code)


@pytest.mark.parametrize("path", PLUGIN_FILES, ids=relative)
def test_plugin_imports_are_relative(path):
    _source, tree = parse(path)
    for level, module in imported_modules(tree):
        if level == 0:
            top = module.split(".")[0]
            assert top != PACKAGE_NAME, (relative(path), module)
            assert top in sys.stdlib_module_names | {"__future__", "binaryninja"}, (relative(path), module)


@pytest.mark.parametrize("path", PLUGIN_FILES, ids=relative)
def test_only_adapter_and_plugin_import_binaryninja(path):
    _source, tree = parse(path)
    uses_bn = any(module.split(".")[0] == "binaryninja" for level, module in imported_modules(tree) if level == 0)
    if uses_bn:
        assert relative(path) in ("deep_search/bn_adapter.py", "deep_search/plugin.py")


FORBIDDEN_MODULES = {"tomllib", "subprocess", "socket", "urllib", "http", "requests", "ctypes", "pickle", "marshal",
                     "shelve", "ftplib", "smtplib", "telnetlib", "asyncio", "multiprocessing"}
FORBIDDEN_CALLS = {"eval", "exec", "compile", "__import__", "breakpoint", "input"}
FORBIDDEN_TYPING = {"Self", "TypeAlias", "override", "TypeVarTuple", "Unpack", "LiteralString", "Never"}
FORBIDDEN_ATTRIBUTES = {("enum", "StrEnum"), ("itertools", "batched"), ("datetime", "UTC"), ("asyncio", "TaskGroup"),
                        ("os", "system"), ("os", "popen"), ("os", "execv"), ("os", "spawnv")}


@pytest.mark.parametrize("path", PLUGIN_FILES, ids=relative)
def test_no_forbidden_constructs(path):
    _source, tree = parse(path)
    for level, module in imported_modules(tree):
        if level == 0:
            assert module.split(".")[0] not in FORBIDDEN_MODULES, (relative(path), module)
    for node in ast.walk(tree):
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
            assert node.func.id not in FORBIDDEN_CALLS, (relative(path), node.func.id)
        if isinstance(node, ast.ImportFrom) and node.module in ("typing", "typing_extensions"):
            assert not {alias.name for alias in node.names} & FORBIDDEN_TYPING, relative(path)
        if isinstance(node, ast.ImportFrom) and node.module:
            for alias in node.names:
                assert (node.module, alias.name) not in FORBIDDEN_ATTRIBUTES, relative(path)
        if isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name):
            assert (node.value.id, node.attr) not in FORBIDDEN_ATTRIBUTES, relative(path)


@pytest.mark.parametrize("path", PLUGIN_FILES + TEST_FILES, ids=relative)
def test_python310_compatible_syntax(path):
    source, tree = parse(path, feature_version=(3, 10))
    for node in ast.walk(tree):
        assert not isinstance(node, getattr(ast, "TryStar", ())), "except* needs Python 3.11"
        assert not isinstance(node, getattr(ast, "TypeAlias", ())), "type statements need Python 3.12"
        if isinstance(node, (ast.FunctionDef, ast.ClassDef, ast.AsyncFunctionDef)):
            assert not getattr(node, "type_params", None), "PEP 695 generics need Python 3.12"
        if isinstance(node, ast.JoinedStr):
            for value in node.values:
                if isinstance(value, ast.FormattedValue):
                    segment = ast.get_source_segment(source, value.value) or ""
                    assert "\\" not in segment, (relative(path), "backslash inside an f-string expression")
                    for inner in ast.walk(value.value):
                        assert not (isinstance(inner, ast.Constant) and isinstance(inner.value, str)), (
                            relative(path), node.lineno, "string literal inside an f-string expression"
                        )


@pytest.mark.parametrize("path", PLUGIN_FILES, ids=relative)
def test_modules_use_postponed_annotations(path):
    source, tree = parse(path)
    if os.path.basename(path) == "__init__.py":
        return
    futures = [node for node in tree.body if isinstance(node, ast.ImportFrom) and node.module == "__future__"]
    assert any(alias.name == "annotations" for node in futures for alias in node.names), relative(path)


@pytest.mark.parametrize("path", PLUGIN_FILES + TEST_FILES, ids=relative)
def test_sources_are_ascii(path):
    with open(path, "rb") as handle:
        data = handle.read()
    assert data.isascii(), relative(path)
    assert b"\r" not in data, relative(path)


@pytest.mark.parametrize("path", CORE_FILES, ids=relative)
def test_core_has_no_mutable_module_state(path):
    """Module-level names in core are constants: no lists, dicts or sets that code could mutate."""
    _source, tree = parse(path)
    for node in tree.body:
        if isinstance(node, (ast.Assign, ast.AnnAssign)):
            value = node.value
            assert not isinstance(value, (ast.List, ast.Dict, ast.Set, ast.ListComp, ast.DictComp, ast.SetComp)) or (
                any(getattr(t, "id", "") == "__all__" for t in getattr(node, "targets", []))
            ), (relative(path), node.lineno)
        if isinstance(node, ast.Global):
            raise AssertionError((relative(path), "global statement"))
    for node in ast.walk(tree):
        assert not isinstance(node, ast.Global), (relative(path), "global statement")


def test_root_init_has_the_required_guard():
    source, tree = parse(os.path.join(REPO, "__init__.py"))
    assert len(tree.body) == 1 and isinstance(tree.body[0], ast.Try)
    handler = tree.body[0].handlers[0]
    assert isinstance(handler.type, ast.Name) and handler.type.id == "ImportError"
    assert "from .deep_search.plugin import register as _r" in source
    assert "_r()" in source
