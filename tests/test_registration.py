"""Import the repository root the way Binary Ninja does: as a package with an arbitrary name."""

from __future__ import annotations

import importlib.util
import os
import random
import string
import sys

import pytest

import binaryninja

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
MENU = "Deep Search"
EXPECTED_COMMANDS = {
    MENU + "\\Hex Pattern...": "view",
    MENU + "\\YARA Hex String...": "view",
    MENU + "\\Regular Expression...": "view",
    MENU + "\\Text String...": "view",
    MENU + "\\Integer Value...": "view",
    MENU + "\\IL Text...": "view",
    MENU + "\\Search Within Selection...": "range",
    MENU + "\\Find Selected Bytes...": "range",
    MENU + "\\IL Text in Selection...": "range",
    MENU + "\\Find Next Match": "address",
    MENU + "\\Find Previous Match": "address",
    MENU + "\\Repeat Last Search": "view",
    MENU + "\\Search History...": "view",
    MENU + "\\Save Last Results...": "view",
    MENU + "\\Clear Tags and Highlights...": "view",
}
EXPECTED_SETTINGS = {
    "deep_search.maxResults": ("number", 10000),
    "deep_search.tagResults": ("boolean", True),
    "deep_search.maxTags": ("number", 1000),
    "deep_search.highlightInstructions": ("boolean", False),
    "deep_search.findReferences": ("boolean", True),
    "deep_search.unboundedOverlapKiB": ("number", 64),
    "deep_search.historySize": ("number", 20),
}
_NAMES = random.Random()  # names only need to be unique, not reproducible


def load_root(name):
    spec = importlib.util.spec_from_file_location(name, os.path.join(REPO, "__init__.py"),
                                                  submodule_search_locations=[REPO])
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


def forget(name):
    for key in list(sys.modules):
        if key == name or key.startswith(name + "."):
            del sys.modules[key]


@pytest.fixture
def package_name():
    name = "ds_" + "".join(_NAMES.choice(string.ascii_lowercase) for _ in range(16))
    yield name
    forget(name)


def plugin_of(name):
    return sys.modules[name + ".deep_search.plugin"]


def test_import_registers_commands(package_name):
    assert binaryninja.PluginCommand.registered == []
    load_root(package_name)
    assert {c.name: c.kind for c in binaryninja.PluginCommand.registered} == EXPECTED_COMMANDS
    plugin = plugin_of(package_name)
    assert plugin.__name__ == package_name + ".deep_search.plugin"
    assert plugin._REGISTERED is True
    assert all(callable(c.action) and c.description for c in binaryninja.PluginCommand.registered)
    assert all(c.is_valid is not None for c in binaryninja.PluginCommand.registered)


def test_second_call_is_a_noop(package_name):
    load_root(package_name)
    plugin = plugin_of(package_name)
    commands = list(binaryninja.PluginCommand.registered)
    schema = dict(binaryninja.Settings._schema)
    assert plugin.register() is False
    assert plugin.register() is False
    assert binaryninja.PluginCommand.registered == commands
    assert binaryninja.Settings._schema == schema


def test_settings_are_registered(package_name):
    load_root(package_name)
    settings = binaryninja.Settings()
    assert binaryninja.Settings._groups == {"deep_search": MENU}
    for key, (kind, default) in EXPECTED_SETTINGS.items():
        assert settings.contains(key), key
        properties = binaryninja.Settings._schema[key]
        assert properties["type"] == kind and properties["default"] == default
        assert properties["title"] and properties["description"]
        # the name of earlier versions is a Binary Ninja alias, so a value set under it carries over
        assert properties["aliases"] == ["deepSearch." + key.split(".", 1)[1]], key
    assert set(binaryninja.Settings._schema) == set(EXPECTED_SETTINGS)


def test_values_set_before_the_settings_were_renamed_carry_over(package_name):
    """A user settings file of an earlier version holds the values under the old ``deepSearch.*`` keys."""
    binaryninja.Settings._values.update({"deepSearch.maxResults": 500, "deepSearch.tagResults": False,
                                         "deepSearch.historySize": 0, "deepSearch.unboundedOverlapKiB": 256})
    load_root(package_name)
    plugin = plugin_of(package_name)
    config = plugin.load_config()
    assert (config.max_results, config.tag_results, config.history_size) == (500, False, 0)
    assert config.unbounded_overlap == 256 * 1024
    assert (config.max_tags, config.highlight, config.find_refs) == (1000, False, True)  # never set: defaults
    binaryninja.Settings().set_integer("deep_search.maxResults", 7)  # a value under the new key wins
    assert plugin.load_config().max_results == 7
    assert plugin.register() is False and plugin.load_config().max_results == 7
    assert binaryninja.Settings._groups == {"deep_search": MENU}  # the old group is not registered again


def test_independent_installs_register_separately(package_name):
    second = package_name + "_b"
    try:
        load_root(package_name)
        load_root(second)
        assert len(binaryninja.PluginCommand.registered) == 2 * len(EXPECTED_COMMANDS)
        assert plugin_of(package_name) is not plugin_of(second)
    finally:
        forget(second)


def test_missing_binaryninja_is_tolerated(package_name, monkeypatch):
    monkeypatch.setitem(sys.modules, "binaryninja", None)
    module = load_root(package_name)
    assert module.__name__ == package_name
    assert package_name + ".deep_search.plugin" not in sys.modules
    assert binaryninja.PluginCommand.registered == []


def test_import_errors_inside_the_plugin_are_not_hidden(package_name, monkeypatch):
    # Inside Binary Ninja a broken plugin module must reach the log, not silently drop every command.
    monkeypatch.setitem(sys.modules, package_name + ".deep_search.core.report", None)
    with pytest.raises(ImportError, match="core.report"):
        load_root(package_name)
    assert binaryninja.PluginCommand.registered == []


def test_core_works_without_binaryninja(package_name, monkeypatch):
    load_root(package_name)
    monkeypatch.setitem(sys.modules, "binaryninja", None)
    pattern_module = importlib.import_module(package_name + ".deep_search.core.pattern")
    assert pattern_module.compile_pattern("4D 5A", "hex").find_all(b"xMZ")[0].offset == 1


def test_registered_actions_work(package_name, sample_view):
    load_root(package_name)
    commands = {c.name: c for c in binaryninja.PluginCommand.registered}
    hex_command = commands[MENU + "\\Hex Pattern..."]
    assert hex_command.is_valid(sample_view) is True and hex_command.is_valid(None) is False
    binaryninja.FORM_RESPONSES.append({"Pattern": "4D 5A"})
    hex_command.action(sample_view)
    assert len(sample_view.reports) == 1 and "* **Matches:** 2 matches" in sample_view.reports[0][1]
    selection = commands[MENU + "\\Search Within Selection..."]
    assert selection.is_valid(sample_view, 0x401000, 0x10) and not selection.is_valid(sample_view, 0x401000, 0)
    commands[MENU + "\\Repeat Last Search"].action(sample_view)
    assert len(sample_view.reports) == 2
    following = commands[MENU + "\\Find Next Match"]
    assert following.is_valid(sample_view, 0x400000) and not following.is_valid(None, 0x400000)
    following.action(sample_view, 0x400000)
    assert sample_view.offset == 0x400013
    binaryninja.MESSAGE_RESPONSES.append(binaryninja.MessageBoxButtonResult.YesButton)
    commands[MENU + "\\Clear Tags and Highlights..."].action(sample_view)
    assert sample_view.all_tags() == []
