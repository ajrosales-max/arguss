"""Pre-generate Claude prose for top-packages advisory history.

Offline / CLI only. Never called from a web request path.
"""

from __future__ import annotations

import hashlib
import json
import logging
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from arguss.explanations._budget import anthropic_calls_today
from arguss.explanations._client import call_claude
from arguss.settings import settings

_LOG = logging.getLogger(__name__)

_REPO_ROOT = Path(__file__).resolve().parents[2]
_DEFAULT_EXPLANATIONS_PATH = _REPO_ROOT / "data" / "top-package-explanations.json"


def default_explanations_path() -> Path:
    return _DEFAULT_EXPLANATIONS_PATH


def load_top_package_explanations(path: Path | None = None) -> dict[str, dict[str, Any]]:
    """Load committed explanations artifact; empty mapping when missing."""
    explanations_path = path or _DEFAULT_EXPLANATIONS_PATH
    if not explanations_path.is_file():
        return {}
    document = json.loads(explanations_path.read_text(encoding="utf-8"))
    if not isinstance(document, dict):
        return {}
    out: dict[str, dict[str, Any]] = {}
    for name, entry in document.items():
        if isinstance(entry, dict):
            out[str(name)] = entry
    return out


_SYSTEM_PROMPT = """\
You write 2 to 3 sentences of plain prose about a package's historical \
advisory record.

Be STRICTLY HISTORICAL:
- Describe what the advisories were, using past tense.
- Naming specific affected versions is allowed and encouraged when the advisory \
data supports it (for example: "version 4.4.2 was compromised via an npm \
account takeover").
- Do NOT state what the current or latest version is.
- Do NOT assert that the current release is clear, safe, or unaffected. The \
page already shows live Status and Latest columns.
- Do NOT imply the current release is dangerous either. Stay in the past.
- Distinguish malware incidents from conventional vulnerabilities.

Do NOT editorialize or advise:
- Describe history only.
- Do not recommend actions, tell the reader what to do, or offer reassurance.
- No sentence beginning "Developers should".

Rules:
- 2 to 3 sentences. No more.
- Plain prose only. No markdown of any kind, including backticks around package \
names. No bullet points, no headers, no preamble.
- Never invent advisory IDs, dates, severities, or malware labels not present \
in the input.
- Reference specific advisory IDs from the input when helpful.
"""


def advisory_set_hash(advisory_ids: list[str]) -> str:
    """Stable sha256 of sorted, deduplicated advisory IDs."""
    unique = sorted({aid for aid in advisory_ids if isinstance(aid, str) and aid})
    payload = "\n".join(unique).encode("utf-8")
    return hashlib.sha256(payload).hexdigest()


def build_top_package_explain_prompts(
    *,
    name: str,
    historical_advisory_summaries: list[dict[str, Any]],
) -> tuple[str, str]:
    """Return (system_prompt, user_message) for one package explanation."""
    compact: list[dict[str, Any]] = []
    for raw in historical_advisory_summaries:
        if not isinstance(raw, dict):
            continue
        compact.append(
            {
                "id": raw.get("id"),
                "summary": raw.get("summary"),
                "published": raw.get("published"),
                "severity": raw.get("severity"),
                "is_malware": raw.get("is_malware"),
            }
        )
    user_payload = {
        "package": name,
        "historical_advisory_summaries": compact,
    }
    user_message = (
        "Write the explanation for this package using only the data below.\n\n"
        + json.dumps(user_payload, indent=2, sort_keys=True)
    )
    return _SYSTEM_PROMPT, user_message


@dataclass(frozen=True)
class TopPackageExplainInput:
    """One package row eligible for explanation generation."""

    name: str
    latest_version: str | None
    status: str
    historical_advisory_ids: list[str]
    historical_advisory_summaries: list[dict[str, Any]]


@dataclass(frozen=True)
class ExplainGenerationResult:
    """Counts plus newly generated artifact entries (not yet merged)."""

    generated: int
    skipped: int
    skipped_missing_summaries: int
    remaining: int
    new_entries: dict[str, dict[str, str]]


def _existing_hash_matches(
    existing: Mapping[str, Any],
    name: str,
    expected_hash: str,
) -> bool:
    entry = existing.get(name)
    if not isinstance(entry, Mapping):
        return False
    stored = entry.get("advisory_set_hash")
    return isinstance(stored, str) and stored == expected_hash


def generate_top_package_explanations(
    rows: Sequence[TopPackageExplainInput],
    existing: Mapping[str, Any],
    *,
    db_path: Path | None = None,
) -> ExplainGenerationResult:
    """Generate missing explanations; skip matching hashes; halt at budget ceiling.

    On ``call_claude`` returning None:
    - if ``anthropic_calls_today`` is at/above the daily ceiling → halt
    - otherwise treat as transient, skip that package, continue
    Never writes empty or placeholder explanations.
    """
    path = db_path or settings.db_path
    ceiling = settings.anthropic_daily_ceiling
    used = anthropic_calls_today(path)
    budget_left = max(0, ceiling - used)

    to_generate: list[tuple[TopPackageExplainInput, str]] = []
    skipped = 0
    skipped_missing_summaries = 0
    for row in rows:
        if not row.historical_advisory_summaries:
            skipped_missing_summaries += 1
            _LOG.warning(
                "Skipping package %r: no historical advisory summaries available",
                row.name,
            )
            continue
        digest = advisory_set_hash(row.historical_advisory_ids)
        if _existing_hash_matches(existing, row.name, digest):
            skipped += 1
            continue
        to_generate.append((row, digest))

    _LOG.info(
        "Top-package explanations: %d need generation, %d skipped (up to date), "
        "%d skipped (missing summaries), budget remaining %d of %d "
        "(can generate up to %d this run)",
        len(to_generate),
        skipped,
        skipped_missing_summaries,
        budget_left,
        ceiling,
        min(len(to_generate), budget_left),
    )

    new_entries: dict[str, dict[str, str]] = {}
    generated = 0
    remaining = 0

    for index, (row, digest) in enumerate(to_generate):
        system_prompt, user_message = build_top_package_explain_prompts(
            name=row.name,
            historical_advisory_summaries=row.historical_advisory_summaries,
        )
        prose = call_claude(system_prompt, user_message)
        if prose is None:
            calls_now = anthropic_calls_today(path)
            if calls_now >= ceiling:
                left = len(to_generate) - index
                _LOG.warning(
                    "Anthropic daily ceiling reached (%d/%d); halting. "
                    "%d packages remain ungenerated.",
                    calls_now,
                    ceiling,
                    left,
                )
                remaining += left
                break
            _LOG.warning(
                "Claude returned no text for package %r (calls today %d/%d); "
                "skipping and continuing",
                row.name,
                calls_now,
                ceiling,
            )
            remaining += 1
            continue

        new_entries[row.name] = {
            "advisory_set_hash": digest,
            "explanation": prose,
            "generated_at": datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
        }
        generated += 1

    return ExplainGenerationResult(
        generated=generated,
        skipped=skipped,
        skipped_missing_summaries=skipped_missing_summaries,
        remaining=remaining,
        new_entries=new_entries,
    )
