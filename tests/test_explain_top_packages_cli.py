"""Tests for the explain-top-packages CLI command."""

from __future__ import annotations

import json
from pathlib import Path
from unittest.mock import patch

from typer.testing import CliRunner

from arguss.cli import app


def _seed_db(db: Path) -> None:
    from arguss.core.cache import get_connection, init_db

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
            "debug",
            2,
            json.dumps(["MAL-1", "GHSA-1"]),
            "4.4.3",
            0,
            json.dumps([]),
            "2026-07-29T00:00:00Z",
            "4.4.2",
            json.dumps(["MAL-1"]),
            None,
            1,
            json.dumps([]),
            json.dumps(
                [
                    {
                        "id": "MAL-1",
                        "summary": "Malware campaign.",
                        "published": "2025-09-08T00:00:00Z",
                        "severity": None,
                        "is_malware": True,
                    }
                ]
            ),
            "2025-09-08T00:00:00Z",
        ),
    )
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
            2,
            "empty-summaries",
            1,
            json.dumps(["GHSA-empty"]),
            "1.0.0",
            0,
            json.dumps([]),
            "2026-07-29T00:00:00Z",
            None,
            json.dumps([]),
            None,
            0,
            json.dumps([]),
            None,
            None,
        ),
    )
    conn.commit()
    conn.close()


def test_explain_top_packages_writes_expected_artifact(tmp_path: Path, monkeypatch) -> None:
    db = tmp_path / "top-packages.db"
    _seed_db(db)
    artifact_dir = tmp_path / "data"
    artifact_dir.mkdir()
    artifact_path = artifact_dir / "top-package-explanations.json"
    artifact_path.write_text(
        json.dumps(
            {
                "existing": {
                    "advisory_set_hash": "abc",
                    "explanation": "keep me",
                    "generated_at": "2025-01-01T00:00:00Z",
                }
            }
        )
        + "\n",
        encoding="utf-8",
    )

    monkeypatch.setattr("arguss.cli.settings.db_path", db)
    monkeypatch.setattr("arguss.cli.validate_settings", lambda: None)
    monkeypatch.setattr("arguss.cli.Path.resolve", lambda self: tmp_path / "arguss" / "cli.py")

    fake_result = type(
        "Result",
        (),
        {
            "generated": 1,
            "skipped": 2,
            "skipped_missing_summaries": 0,
            "remaining": 0,
            "new_entries": {
                "debug": {
                    "advisory_set_hash": "hash123",
                    "explanation": "AI context.",
                    "generated_at": "2026-07-29T18:00:00Z",
                }
            },
        },
    )()

    with patch(
        "arguss.cli.generate_top_package_explanations", return_value=fake_result
    ) as mock_gen:
        result = CliRunner().invoke(app, ["explain-top-packages"])

    assert result.exit_code == 0, result.output
    mock_gen.assert_called_once()
    rows = mock_gen.call_args.args[0]
    assert len(rows) == 1
    assert rows[0].name == "debug"
    assert rows[0].status == "clear"
    assert "Generated 1; up-to-date 2; missing-summaries 1; remaining 0" in result.output

    payload = json.loads(artifact_path.read_text(encoding="utf-8"))
    assert list(payload) == ["debug", "existing"]
    assert payload["existing"]["explanation"] == "keep me"
    assert payload["debug"]["advisory_set_hash"] == "hash123"
    assert payload["debug"]["generated_at"] == "2026-07-29T18:00:00Z"
