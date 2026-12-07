from __future__ import annotations

import hashlib
from collections import Counter


TELEMETRY_STATUSES = {
    "not_reviewed": "Not reviewed",
    "requested": "Requested",
    "available": "Available",
    "partial": "Partial coverage",
    "unavailable": "Unavailable",
    "out_of_scope": "Out of scope",
}


def telemetry_sources(findings: dict | None) -> dict[str, dict]:
    """Index collection requirements by exact label across the saved hypotheses."""
    sources: dict[str, dict] = {}
    for finding in (findings or {}).get("findings", []):
        for source in dict.fromkeys(finding.get("telemetry", [])):
            if not isinstance(source, str) or not source.strip():
                continue
            source_id = hashlib.sha256(source.encode("utf-8")).hexdigest()
            row = sources.setdefault(source_id, {"id": source_id, "source": source, "hypotheses": []})
            if finding.get("id") and finding["id"] not in row["hypotheses"]:
                row["hypotheses"].append(finding["id"])
    return sources


def telemetry_checklist(findings: dict | None, reviews: dict | None) -> list[dict]:
    rows = []
    for source_id, source in telemetry_sources(findings).items():
        review = (reviews or {}).get(source_id, {})
        state = review.get("status", "not_reviewed")
        if state not in TELEMETRY_STATUSES:
            state = "not_reviewed"
        rows.append({
            **source,
            "status": state,
            "label": TELEMETRY_STATUSES[state],
            "owner": review.get("owner", ""),
            "notes": review.get("notes", ""),
            "reviewed_at": review.get("reviewed_at", ""),
            "revision": review.get("revision", ""),
        })
    return sorted(rows, key=lambda row: (-len(row["hypotheses"]), row["source"].casefold()))


def telemetry_counts(rows: list[dict]) -> dict[str, int]:
    counts = Counter(row["status"] for row in rows)
    return {state: counts[state] for state in TELEMETRY_STATUSES}
