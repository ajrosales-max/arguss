"""Tests for offline top-package explanation generation."""

from __future__ import annotations

from pathlib import Path
from unittest import mock

from arguss.explanations import top_package_explain as mod


def _row(
    name: str = "debug",
    *,
    ids: list[str] | None = None,
    summaries: list[dict] | None = None,
    status: str = "clear",
    latest_version: str | None = "4.4.3",
) -> mod.TopPackageExplainInput:
    advisory_ids = ids if ids is not None else ["MAL-1", "GHSA-aaaa"]
    if summaries is None:
        summaries = [
            {
                "id": aid,
                "summary": f"summary for {aid}",
                "published": "2025-09-08T00:00:00Z",
                "severity": None,
                "is_malware": aid.startswith("MAL-"),
            }
            for aid in advisory_ids
        ]
    return mod.TopPackageExplainInput(
        name=name,
        latest_version=latest_version,
        status=status,
        historical_advisory_ids=advisory_ids,
        historical_advisory_summaries=summaries,
    )


def test_advisory_set_hash_stable_and_order_independent() -> None:
    a = mod.advisory_set_hash(["GHSA-2", "GHSA-1", "GHSA-2"])
    b = mod.advisory_set_hash(["GHSA-1", "GHSA-2"])
    c = mod.advisory_set_hash(["GHSA-2", "GHSA-1"])
    assert a == b == c
    assert len(a) == 64
    assert a != mod.advisory_set_hash(["GHSA-1"])


def test_prompt_includes_package_name_and_advisory_ids() -> None:
    system, user = mod.build_top_package_explain_prompts(
        name="semver",
        latest_version="7.7.2",
        status="clear",
        historical_advisory_summaries=[
            {
                "id": "GHSA-semver-1",
                "summary": "ReDoS",
                "published": "2023-01-01T00:00:00Z",
                "severity": "high",
                "is_malware": False,
            }
        ],
    )
    assert "Clear" in system or "clear" in system.lower()
    assert "never imply" in system.lower() or "Never imply" in system
    assert "semver" in user
    assert "GHSA-semver-1" in user
    assert "7.7.2" in user


def test_generation_skips_already_present_matching_hash() -> None:
    row = _row("debug")
    digest = mod.advisory_set_hash(row.historical_advisory_ids)
    existing = {
        "debug": {
            "advisory_set_hash": digest,
            "explanation": "Already written.",
            "generated_at": "2025-01-01T00:00:00Z",
        }
    }
    with (
        mock.patch.object(mod, "call_claude") as mock_claude,
        mock.patch.object(mod, "anthropic_calls_today", return_value=0),
    ):
        result = mod.generate_top_package_explanations([row], existing)

    mock_claude.assert_not_called()
    assert result.generated == 0
    assert result.skipped == 1
    assert result.remaining == 0
    assert result.new_entries == {}


def test_none_below_ceiling_continues_without_writing_entry(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setattr(mod.settings, "anthropic_daily_ceiling", 200)
    monkeypatch.setattr(mod.settings, "db_path", tmp_path / "budget.db")
    rows = [_row("a", ids=["A-1"]), _row("b", ids=["B-1"]), _row("c", ids=["C-1"])]

    def _claude_side_effect(_system: str, user: str) -> str | None:
        if '"package": "b"' in user:
            return None
        return "Prose for package."

    with (
        mock.patch.object(mod, "call_claude", side_effect=_claude_side_effect) as mock_claude,
        mock.patch.object(mod, "anthropic_calls_today", return_value=10),
    ):
        result = mod.generate_top_package_explanations(rows, {})

    assert mock_claude.call_count == 3
    assert result.generated == 2
    assert result.skipped == 0
    assert result.remaining == 1
    assert "a" in result.new_entries
    assert "c" in result.new_entries
    assert "b" not in result.new_entries
    assert all(e["explanation"] for e in result.new_entries.values())


def test_none_at_ceiling_halts_loop(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setattr(mod.settings, "anthropic_daily_ceiling", 50)
    monkeypatch.setattr(mod.settings, "db_path", tmp_path / "budget.db")
    rows = [_row("a", ids=["A-1"]), _row("b", ids=["B-1"]), _row("c", ids=["C-1"])]

    state = {"phase": 0}

    def _claude2(_system: str, _user: str) -> str | None:
        state["phase"] += 1
        if state["phase"] == 1:
            return "Prose for a."
        return None

    def _calls2(_path: Path) -> int:
        # Before loop: 48. After first success: 49. After second None: 50 (at ceiling).
        if state["phase"] == 0:
            return 48
        if state["phase"] == 1:
            return 49
        return 50

    with (
        mock.patch.object(mod, "call_claude", side_effect=_claude2) as mock_claude,
        mock.patch.object(mod, "anthropic_calls_today", side_effect=_calls2),
    ):
        result = mod.generate_top_package_explanations(rows, {})

    assert mock_claude.call_count == 2  # a then b; halted before c
    assert result.generated == 1
    assert "a" in result.new_entries
    assert "b" not in result.new_entries
    assert "c" not in result.new_entries
    assert result.remaining == 2  # b (failed at ceiling) + c (not attempted)


def test_mismatched_hash_is_not_skipped() -> None:
    row = _row("debug")
    existing = {
        "debug": {
            "advisory_set_hash": "0" * 64,
            "explanation": "Stale.",
            "generated_at": "2025-01-01T00:00:00Z",
        }
    }
    with (
        mock.patch.object(mod, "call_claude", return_value="Fresh prose.") as mock_claude,
        mock.patch.object(mod, "anthropic_calls_today", return_value=0),
    ):
        result = mod.generate_top_package_explanations([row], existing)

    mock_claude.assert_called_once()
    assert result.generated == 1
    assert result.skipped == 0
    assert result.new_entries["debug"]["explanation"] == "Fresh prose."
    assert result.new_entries["debug"]["advisory_set_hash"] == mod.advisory_set_hash(
        row.historical_advisory_ids
    )


def test_empty_summaries_are_skipped_without_calling_claude(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setattr(mod.settings, "anthropic_daily_ceiling", 200)
    monkeypatch.setattr(mod.settings, "db_path", tmp_path / "budget.db")
    row = _row("empty", summaries=[])
    with (
        mock.patch.object(mod, "call_claude") as mock_claude,
        mock.patch.object(mod, "anthropic_calls_today", return_value=0),
    ):
        result = mod.generate_top_package_explanations([row], {})

    mock_claude.assert_not_called()
    assert result.generated == 0
    assert result.skipped == 0
    assert result.skipped_missing_summaries == 1
    assert result.remaining == 0
    assert result.new_entries == {}
