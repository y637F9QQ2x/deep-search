"""Shared test setup.

The fake ``binaryninja`` package is put at the front of ``sys.path`` before
anything else is imported, and a real Binary Ninja module that may already
be loaded is dropped, so neither the plugin nor the tests can pick up a
real installation.
"""

import os
import sys

_TESTS_DIR = os.path.dirname(os.path.abspath(__file__))
_REPO_ROOT = os.path.dirname(_TESTS_DIR)
_FAKE_DIR = os.path.join(_TESTS_DIR, "fake_binaryninja")
for _path in (_REPO_ROOT, _FAKE_DIR):  # _FAKE_DIR ends up first
    while _path in sys.path:
        sys.path.remove(_path)
    sys.path.insert(0, _path)
for _name in [name for name in sys.modules if name == "binaryninja" or name.startswith("binaryninja.")]:
    if not getattr(sys.modules[_name], "FAKE", False):
        del sys.modules[_name]

import pytest  # noqa: E402

import binaryninja  # noqa: E402

assert getattr(binaryninja, "FAKE", False), "tests must run against the fake binaryninja package"

REPO_ROOT = _REPO_ROOT

RX = binaryninja.SegmentFlag.SegmentReadable | binaryninja.SegmentFlag.SegmentExecutable
RW = binaryninja.SegmentFlag.SegmentReadable | binaryninja.SegmentFlag.SegmentWritable
RO = binaryninja.SegmentFlag.SegmentReadable

BASE = 0x400000


def build_sample_view():
    """A small PE-like view used by the adapter and plugin tests.

    Layout::

        0x400000 .text  (RX, 0x1000)  check_mz @0x400010, helper @0x400040
        0x401000 .rdata (R,  0x1000)  "Hello World" ascii @0x401010, utf-16le @0x401040,
                                      MZ 90 00 @0x401100 (outside any function)
        0x402000 .data  (RW, 0x1000)  unreadable hole 0x402800-0x402900
    """
    bv = binaryninja.BinaryView(b"\x00" * 0x3000, start=BASE, filename="C:/samples/sample.exe")
    bv.add_segment(0x400000, 0x1000, RX)
    bv.add_segment(0x401000, 0x1000, RO)
    bv.add_segment(0x402000, 0x1000, RW)
    bv.add_section(".text", 0x400000, 0x1000, binaryninja.SectionSemantics.ReadOnlyCodeSectionSemantics)
    bv.add_section(".rdata", 0x401000, 0x1000, binaryninja.SectionSemantics.ReadOnlyDataSectionSemantics)
    bv.add_section(".data", 0x402000, 0x1000, binaryninja.SectionSemantics.ReadWriteDataSectionSemantics)
    check_mz = bv.add_function(0x400010, [[
        (bytes.fromhex("66 81 39 4D 5A"), "cmp     word [ecx], 0x5a4d"),
        (bytes.fromhex("75 05"), "jne     0x40001c"),
        (bytes.fromhex("B8 01 00 00 00"), "mov     eax, 0x1"),
        (bytes.fromhex("C3"), "retn"),
    ]], name="check_mz")
    helper = bv.add_function(0x400040, [[
        (bytes.fromhex("55"), "push    ebp"),
        (bytes.fromhex("8B EC"), "mov     ebp, esp"),
        (bytes.fromhex("68 10 10 40 00"), "push    0x401010"),
        (bytes.fromhex("E8 00 00 00 00"), "call    sub_40004d"),
        (bytes.fromhex("5D"), "pop     ebp"),
        (bytes.fromhex("C3"), "retn"),
    ]], name="helper")
    check_mz.il["llil"] = binaryninja.FakeILFunction([
        (0x400010, "if ([ecx].w != 0x5a4d) then 1 @ 0x40001c else 3 @ 0x400017"),
        (0x400017, "eax = 1"),
        (0x40001C, "<return> jump(pop)"),
    ])
    check_mz.il["mlil"] = binaryninja.FakeILFunction([
        (0x400010, "if ([arg1].w != 0x5a4d) then 1 else 3"),
        (0x400017, "return 1"),
    ])
    check_mz.il["hlil"] = binaryninja.FakeILFunction(
        [(0x400010, "if (*arg1 != 0x5a4d)"), (0x400017, "return 1")],
        lines=[(0x400010, "if (*arg1 == 0x5a4d)"), (None, "{"), (0x400017, "    return   1;"), (None, "}")],
    )
    helper.il["llil"] = binaryninja.FakeILFunction([(0x400043, "push(0x401010)"), (0x400048, "call(0x40004d)")])
    helper.il["mlil"] = RuntimeError("MLIL not available")
    helper.il["hlil"] = None
    bv.write(0x401010, b"Hello World\x00")
    bv.write(0x401040, "Hello World".encode("utf-16-le") + b"\x00\x00")
    bv.write(0x401100, bytes.fromhex("4D 5A 90 00"))
    bv.write(0x402100, b"hello world")
    bv.add_hole(0x402800, 0x402900)
    return bv


@pytest.fixture(autouse=True)
def fresh_fake_state():
    """Every test starts with empty fake registries, settings, logs and scripted answers."""
    binaryninja.reset()
    _forget_kept_results()
    yield
    binaryninja.reset()
    _forget_kept_results()


def _forget_kept_results():
    """The plugin keeps the last results of each view in memory; no test may see another test's."""
    plugin = sys.modules.get("deep_search.plugin")
    if plugin is not None:
        plugin._RESULTS.clear()


@pytest.fixture
def sample_view():
    return build_sample_view()


@pytest.fixture
def repo_root():
    return REPO_ROOT
