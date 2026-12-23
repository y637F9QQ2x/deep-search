from __future__ import annotations

import ast
import json
import os
import re

import pytest

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
MANIFEST_PATH = os.path.join(REPO, "plugin.json")

REQUIRED_KEYS = {
    "pluginmetadataversion": int,
    "name": str,
    "type": list,
    "api": list,
    "description": str,
    "longdescription": str,
    "license": dict,
    "platforms": list,
    "installinstructions": dict,
    "dependencies": dict,
    "version": str,
    "author": str,
    "minimumbinaryninjaversion": int,
}
ALLOWED_TYPES = {"core", "ui", "architecture", "binaryview", "helper", "sync"}
ALLOWED_PLATFORMS = {"Darwin", "Linux", "Windows"}
FORBIDDEN_NAME_WORDS = ("binary ninja", "binaryninja", "binja", "vector35", "vector 35", "plugin", "extension")
VERSION_RE = re.compile(r"(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)")

MIT_TEXT = """MIT License

Copyright (c) 2026 Kazuma Matsumoto

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
"""


def _no_duplicates(pairs):
    keys = [key for key, _value in pairs]
    assert len(keys) == len(set(keys)), "duplicate keys in plugin.json"
    return dict(pairs)


@pytest.fixture(scope="module")
def manifest():
    with open(MANIFEST_PATH, "rb") as handle:
        raw = handle.read()
    assert not raw.startswith(b"\xef\xbb\xbf"), "plugin.json must not start with a BOM"
    return json.loads(raw.decode("utf-8"), object_pairs_hook=_no_duplicates)


def test_required_keys_and_types(manifest):
    for key, expected_type in REQUIRED_KEYS.items():
        assert key in manifest, key
        value = manifest[key]
        assert isinstance(value, expected_type) and not isinstance(value, bool), (key, value)


def test_metadata_values(manifest):
    assert manifest["pluginmetadataversion"] == 2
    assert manifest["api"] == ["python3"]
    assert manifest["platforms"] == ["Darwin", "Linux", "Windows"]
    assert set(manifest["platforms"]) <= ALLOWED_PLATFORMS
    assert manifest["minimumbinaryninjaversion"] == 10601
    assert manifest["author"] == "Kazuma Matsumoto"
    assert manifest["dependencies"] == {}
    assert manifest["name"] == "Deep Search"


def test_description(manifest):
    description = manifest["description"]
    assert description == "Hex, YARA, regex, text, integer and IL search"
    assert 0 < len(description) <= 50 and description.strip() == description


def test_long_description_does_not_overstate_ignore_case(manifest):
    # case folding maps one character to one character (no "ss" for a sharp s, no ligatures)
    text = manifest["longdescription"]
    assert "full Unicode ignore-case" not in text
    assert "Unicode ignore-case (one character for one character)" in text


def test_long_description_names_every_search_command(manifest):
    from deep_search import plugin

    text = manifest["longdescription"]
    assert text.strip() == text and "Plugins > Deep Search" in text
    for command in (plugin.CMD_HEX, plugin.CMD_YARA, plugin.CMD_REGEX, plugin.CMD_STRING, plugin.CMD_VALUE,
                    plugin.CMD_IL):
        assert command.split("\\", 1)[1].rstrip(".") in text, command
    assert "\\x4D\\x5A" in text  # a literal backslash escape, not the bytes it stands for


def test_type_list(manifest):
    types = manifest["type"]
    assert types and all(isinstance(t, str) for t in types)
    assert set(types) <= ALLOWED_TYPES
    assert len(types) == len(set(types))
    assert types == ["helper"]


def test_version(manifest):
    assert VERSION_RE.fullmatch(manifest["version"])
    assert manifest["version"] == "1.0.4"
    with open(os.path.join(REPO, "deep_search", "__init__.py"), encoding="utf-8") as handle:
        tree = ast.parse(handle.read())
    versions = [
        node.value.value
        for node in tree.body
        if isinstance(node, ast.Assign) and any(getattr(t, "id", None) == "__version__" for t in node.targets)
    ]
    assert versions == [manifest["version"]]


def test_name_has_no_forbidden_words(manifest):
    name = manifest["name"].lower()
    for word in FORBIDDEN_NAME_WORDS:
        assert word not in name, word
    assert manifest["name"].strip() == manifest["name"] and 0 < len(manifest["name"]) <= 64


def test_install_instructions(manifest):
    assert set(manifest["installinstructions"]) == set(manifest["platforms"])
    assert all(value.strip() for value in manifest["installinstructions"].values())
    assert all(isinstance(value, str) for value in manifest["installinstructions"].values())
    # the manifest and the README describe the same two ways to install
    with open(os.path.join(REPO, "README.md"), encoding="utf-8") as handle:
        readme = handle.read()
    for value in manifest["installinstructions"].values():
        assert value == "Install via the Extension Manager (Plugins > Manage Extensions)."
    assert "Extension Manager" in readme and "user plugins folder" in readme


def test_license(manifest):
    assert manifest["license"]["name"] == "MIT"
    with open(os.path.join(REPO, "LICENSE"), "rb") as handle:
        license_file = handle.read().decode("utf-8")
    assert license_file == MIT_TEXT
    assert manifest["license"]["text"] == license_file


def test_repository_files():
    for name in ("__init__.py", "plugin.json", "LICENSE", "README.md", "pyproject.toml", ".gitignore"):
        assert os.path.isfile(os.path.join(REPO, name)), name
    with open(os.path.join(REPO, ".gitignore"), encoding="utf-8") as handle:
        ignored = set(handle.read().split())
    assert {"__pycache__/", "*.pyc", ".pytest_cache/", "*.bndb", "dist/", "*.egg-info/", ".coverage"} <= ignored
    with open(os.path.join(REPO, "pyproject.toml"), encoding="utf-8") as handle:
        pyproject = handle.read()
    assert '[tool.pytest.ini_options]\ntestpaths = ["tests"]\naddopts = "--import-mode=importlib -q"' in pyproject


def test_readme_documents_commands_and_settings():
    from deep_search import plugin

    with open(os.path.join(REPO, "README.md"), encoding="utf-8") as handle:
        readme = handle.read()
    for command in plugin.COMMAND_NAMES:
        assert command.split("\\", 1)[1] in readme, command
        assert "Plugins > Deep Search > %s" % command.split("\\", 1)[1] in readme, command
    for key, properties in plugin.SETTINGS:
        assert "`%s`" % key in readme, key
        row = [line for line in readme.splitlines() if line.startswith("| `%s`" % key)]
        assert row and json.dumps(properties["default"]) in row[0], key
        assert "| %s |" % properties["title"] in row[0], key
    # the block size is 1 MiB or larger (the reach, or the longest match of a long pattern), not a fixed 1 MiB
    description = dict(plugin.SETTINGS)[plugin.KEY_UNBOUNDED_OVERLAP]["description"]
    for text in (readme, description):
        assert "in 1 MiB blocks" not in text and "the 1 MiB block" not in text
        for found in re.finditer("1 MiB", text):
            assert "or of" in text[found.end() : found.end() + 60], text[found.start() : found.end() + 60]
    assert "BN_PYTHON_DIR" in readme and "| Variable |" in readme


def test_long_description_makes_no_speed_claims(manifest):
    words = re.findall(r"[a-z]+", manifest["longdescription"].lower())
    assert not {"fast", "fastest", "blazing", "best", "first", "only"} & set(words)


def test_long_description_follows_the_markdown_pattern(manifest):
    text = manifest["longdescription"]
    assert len(text) >= 100 and "\n## Features\n" in text and "\n## Usage\n" in text
    from deep_search import plugin

    for command in plugin.COMMAND_NAMES:  # the Usage paragraph names every command
        assert command.split("\\", 1)[1] in text, command
    assert "YARA documentation" in text and "not affiliated with or endorsed by" in text


def _readme():
    with open(os.path.join(REPO, "README.md"), encoding="utf-8") as handle:
        return handle.read()


def _section(readme, heading):
    assert "\n## %s\n" % heading in readme, heading
    return " ".join(readme.split("\n## %s\n" % heading, 1)[1].split("\n## ", 1)[0].split())


CREDITED = ("Binary Ninja's Find", "Vector35", "YARA", "VirusTotal", "BSD-3-Clause", "XORSearch", "Didier Stevens",
            "public domain", "binaryninja-yara", "starfleetcadet75", "binja_native_sigscan", "rikodot",
            "binja_coolsigmaker", "unknowntrojan", "AGPL-3.0", "IDA Pro SigMaker", "A200K", "Hex-Rays", "x64dbg",
            "Shift-Or", "Baeza-Yates", "Gonnet", "Ghidra", "National Security Agency", "Apache-2.0",
            "Search Memory", "Search Program Text", "IDA Pro", "Sig Scanner", "S1ckZer")


def test_readme_credits_prior_art():
    section = _section(_readme(), "Prior art")
    for name in CREDITED:
        assert name in section, name
    assert ("No code from these projects is used; this implementation follows the public YARA documentation"
            in section)
    assert "not affiliated with or endorsed by Vector35, VirusTotal, Didier Stevens, Hex-Rays" in section
    for claim in ("the first", "the only", "the best", "better than", "faster than", "unlike"):
        assert claim not in section.lower(), claim
    for filler in ("modest", "grateful", "please use it"):
        assert filler not in section.lower(), filler


def test_readme_sections_and_license_line():
    readme = _readme()
    for heading in ("Installation", "Commands", "Settings", "Limitations", "Prior art", "Development", "License"):
        assert "\n## %s\n" % heading in readme, heading
    assert readme.endswith("\nMIT, see [LICENSE](LICENSE).\n")
    assert "Kazuma Matsumoto" not in readme  # the copyright holder is named in LICENSE only
    license_section = _section(readme, "License")
    assert "release.yml" in license_section and "sample_plugin" in license_section and "MIT" in license_section
    # the settings and metadata keys of earlier versions are documented with their replacements
    from deep_search import plugin

    assert "`deepSearch.*`" in readme and "alias" in _section(readme, "Settings")
    for key, _properties in plugin.SETTINGS:
        assert "`%s`" % plugin.legacy_key(key) not in readme.replace("(for example `deepSearch.maxResults`)", ""), key
    assert "`deep_search.state`" in readme and "`deep_search.history`" in readme


def test_time_budgets_are_opt_in():
    """Every elapsed-time assertion of the suite runs only with DEEP_SEARCH_PERF set (shared CI runners are slow)."""
    gate = 'if os.environ.get("DEEP_SEARCH_PERF"):'
    tests = os.path.join(REPO, "tests")
    timed = 0
    for name in sorted(os.listdir(tests)):
        if not name.endswith(".py"):
            continue
        with open(os.path.join(tests, name), encoding="utf-8") as handle:
            lines = handle.read().splitlines()
        for number, line in enumerate(lines):
            code = line.strip()
            if not code.startswith("assert") or not re.search(r"(elapsed|perf_counter\(\)|monotonic\(\))[^,]*<", code):
                continue
            timed += 1
            assert lines[number - 1].strip() == gate, "%s:%d: %s" % (name, number + 1, code)
    assert timed >= 9
    with open(os.path.join(REPO, "README.md"), encoding="utf-8") as handle:
        assert "| `DEEP_SEARCH_PERF` |" in handle.read()
