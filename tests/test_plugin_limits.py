"""A search or annotation stopped by a limit says "at least N" and logs at warn level."""

from __future__ import annotations

import pytest

import binaryninja
from deep_search import bn_adapter, plugin
from deep_search.core.query import SearchQuery


@pytest.fixture
def settings():
    plugin._register_settings()
    return binaryninja.Settings()


def _warnings():
    return [text for level, text in binaryninja.LOG if level == "warn"]


def test_byte_search_stopped_by_the_result_limit_says_at_least_and_warns(sample_view, settings):
    settings.set_integer(plugin.KEY_MAX_RESULTS, 1)
    outcome = plugin.execute_byte_search(sample_view, SearchQuery("hex", "4D 5A"))
    assert len(outcome.hits) == 1 and outcome.result.truncated
    plaintext = sample_view.reports[-1][2]
    assert "Matches: at least 1 match (stopped at the limit of 1)" in plaintext
    warned = [text for text in _warnings() if "at least 1 match(es) for hex 4D 5A" in text]
    assert len(warned) == 1 and plugin.KEY_MAX_RESULTS in warned[0] and "limit of 1" in warned[0]
    assert not any("1 match(es) for hex 4D 5A" in text for level, text in binaryninja.LOG if level == "info")


def test_byte_search_within_the_limit_logs_at_info_only(sample_view, settings):
    outcome = plugin.execute_byte_search(sample_view, SearchQuery("hex", "4D 5A"))
    assert not outcome.result.truncated
    assert "* **Matches:** 2 matches" in sample_view.reports[-1][1] and "at least" not in sample_view.reports[-1][1]
    assert not any("match(es) for hex 4D 5A" in text for text in _warnings())
    assert any("2 match(es) for hex 4D 5A" in text for level, text in binaryninja.LOG if level == "info")


def test_il_search_stopped_by_the_result_limit_says_at_least_and_warns(sample_view, settings):
    full = plugin.execute_il_search(sample_view, SearchQuery("il", "push", il_level="disassembly"), show=False)
    assert len(full.hits) > 1 and not full.truncated
    assert not any("matching line(s)" in text for text in _warnings())
    binaryninja.LOG.clear()
    settings.set_integer(plugin.KEY_MAX_RESULTS, 1)
    outcome = plugin.execute_il_search(sample_view, SearchQuery("il", "push", il_level="disassembly"))
    assert len(outcome.hits) == 1 and outcome.truncated
    plaintext = sample_view.reports[-1][2]
    assert "Matches: at least 1 match (stopped at the limit of 1)" in plaintext
    warned = [text for text in _warnings() if "at least 1 matching line(s) for" in text]
    assert len(warned) == 1 and plugin.KEY_MAX_RESULTS in warned[0]


def test_tag_limit_is_logged_at_warn(sample_view, settings):
    settings.set_integer(plugin.KEY_MAX_TAGS, 1)
    plugin.execute_byte_search(sample_view, SearchQuery("hex", "4D 5A"))
    assert any("Tagging stopped at the limit of 1 tags" in text and plugin.KEY_MAX_TAGS in text
               for text in _warnings())


def test_tags_within_the_limit_log_no_warning(sample_view, settings):
    plugin.execute_byte_search(sample_view, SearchQuery("hex", "4D 5A"))
    assert not any("Tagging stopped" in text for text in _warnings())


def test_highlight_limit_is_logged_at_warn(sample_view, settings, monkeypatch):
    import deep_search.core.query as query_module

    monkeypatch.setattr(query_module, "MAX_HIGHLIGHTS", 2)
    monkeypatch.setattr(bn_adapter, "MAX_HIGHLIGHTS", 2)
    settings.set_bool(plugin.KEY_TAG_RESULTS, False)
    settings.set_bool(plugin.KEY_HIGHLIGHT, True)
    assert bn_adapter.remember_highlights(sample_view, [(1, 2), (3, 4)])  # the record list is full
    plugin.execute_byte_search(sample_view, SearchQuery("hex", "4D 5A"))
    assert any("Highlighting stopped at the limit of 2 recorded highlighted" in text for text in _warnings())
