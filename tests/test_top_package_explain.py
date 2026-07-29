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
    assert "STRICTLY HISTORICAL" in system
    assert "Do NOT state what the current or latest version is" in system
    assert 'No sentence beginning "Developers should"' in system
    assert "no markdown" in system.lower() or "No markdown" in system
    assert "semver" in user
    assert "GHSA-semver-1" in user
    assert "latest_version" not in user
    assert '"status"' not in user
    assert "7.7.2" not in user


def test_prompt_payload_excludes_latest_version_and_status() -> None:
    _, user = mod.build_top_package_explain_prompts(
        name="chalk",
        historical_advisory_summaries=[
            {
                "id": "MAL-1",
                "summary": "compromised",
                "published": "2025-09-08T00:00:00Z",
                "severity": None,
                "is_malware": True,
            }
        ],
    )
    assert '"latest_version"' not in user
    assert '"status"' not in user


def test_generated_explanation_contains_no_backticks(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setattr(mod.settings, "anthropic_daily_ceiling", 200)
    monkeypatch.setattr(mod.settings, "db_path", tmp_path / "budget.db")
    row = _row("debug")
    with (
        mock.patch.object(
            mod,
            "call_claude",
            return_value="Version 4.4.2 was compromised via an npm account takeover.",
        ) as mock_claude,
        mock.patch.object(mod, "anthropic_calls_today", return_value=0),
    ):
        result = mod.generate_top_package_explanations([row], {})
    mock_claude.assert_called_once()
    prose = result.new_entries["debug"]["explanation"]
    assert "`" not in prose
    # Prompt itself forbids markdown/backticks
    system_arg = mock_claude.call_args.args[0]
    assert "backticks" in system_arg.lower()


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


def test_load_top_package_explanations_missing_file_returns_empty(tmp_path: Path) -> None:
    assert mod.load_top_package_explanations(tmp_path / "missing.json") == {}


def test_generator_to_loader_round_trip_populates_explanation(tmp_path: Path, monkeypatch) -> None:
    """Stored hash from generator must match render-path hash on historical_advisory_ids."""
    import json

    from arguss.core.cache import get_connection, init_db
    from arguss.web.dashboard import _top_packages_context

    monkeypatch.setattr(mod.settings, "anthropic_daily_ceiling", 200)
    monkeypatch.setattr(mod.settings, "db_path", tmp_path / "budget.db")
    row = _row(
        "semver",
        ids=["GHSA-7p7h-4mm5-852v", "GHSA-c2qf-rxjm-g68q"],
        summaries=[
            {
                "id": "GHSA-7p7h-4mm5-852v",
                "summary": "ReDoS",
                "published": "2023-01-01T00:00:00Z",
                "severity": "high",
                "is_malware": False,
            }
        ],
    )
    with (
        mock.patch.object(
            mod, "call_claude", return_value="Historical ReDoS prose."
        ) as mock_claude,
        mock.patch.object(mod, "anthropic_calls_today", return_value=0),
    ):
        result = mod.generate_top_package_explanations([row], {})
    assert mock_claude.call_count == 1
    assert result.generated == 1

    artifact = tmp_path / "top-package-explanations.json"
    artifact.write_text(json.dumps(result.new_entries, indent=2) + "\n", encoding="utf-8")
    loaded = mod.load_top_package_explanations(artifact)
    assert "semver" in loaded
    assert loaded["semver"]["advisory_set_hash"] == mod.advisory_set_hash(
        row.historical_advisory_ids
    )

    db = tmp_path / "roundtrip.db"
    conn = get_connection(db)
    init_db(conn)
    conn.execute(
        """
        INSERT INTO top_packages (
            rank, name, historical_advisory_count, historical_advisory_ids,
            latest_version, latest_vulnerable, latest_advisories, swept_at,
            previously_vulnerable_version, patched_advisory_ids, max_epss, is_malware,
            previously_vulnerable_advisories, historical_advisory_summaries, last_advisory_date
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            1,
            "semver",
            2,
            json.dumps(row.historical_advisory_ids),
            "7.7.2",
            0,
            json.dumps([]),
            "2026-07-29T00:00:00Z",
            "7.5.0",
            json.dumps([]),
            None,
            0,
            json.dumps([]),
            json.dumps(row.historical_advisory_summaries),
            "2023-01-01T00:00:00Z",
        ),
    )
    conn.commit()
    conn.close()

    ctx = _top_packages_context(db, explanations_path=artifact)
    pkg = ctx["packages"][0]
    assert pkg.explanation == "Historical ReDoS prose."
