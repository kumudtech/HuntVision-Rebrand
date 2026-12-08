from __future__ import annotations

CONTROL_REVIEW_STATUSES = {
    "not_assessed": "Not assessed",
    "not_implemented": "Not implemented",
    "planned": "Planned",
    "partially_implemented": "Partially implemented",
    "implemented": "Implemented",
    "not_applicable": "Not applicable",
}

MAPPED_CONTROL_LABELS = {
    **CONTROL_REVIEW_STATUSES,
    "reference_only": "Unavailable in review catalog",
}

FOLLOW_UP_STATES = {
    "not_assessed", "not_implemented", "planned", "partially_implemented",
}


def mapped_control_review(findings: dict | None, assessment: dict, nist_catalog: dict) -> list[dict]:
    """Join saved CTID associations to customer-reported NIST review states."""
    controls = nist_catalog.get("controls") or {}
    reviews = assessment.get("controls") or {}
    same_snapshot = bool(nist_catalog.get("sha256")) and assessment.get("catalog_digest") == nist_catalog["sha256"]
    by_id: dict[str, dict] = {}
    for finding in (findings or {}).get("findings", []):
        for mapping in finding.get("ctid_nist_mappings", []):
            control_id = str(mapping.get("control_id") or "").strip().upper()
            if not control_id:
                continue
            control = controls.get(control_id, {})
            active = control.get("status") == "active"
            review = reviews.get(control_id, {}) if active and same_snapshot else {}
            state = review.get("status", "not_assessed") if active else "reference_only"
            if state not in MAPPED_CONTROL_LABELS:
                state = "not_assessed"
            row = by_id.setdefault(control_id, {
                "id": control_id,
                "title": control.get("title") or mapping.get("control_name") or control_id,
                "state": state,
                "label": MAPPED_CONTROL_LABELS[state],
                "can_review": active,
                "follow_up": state in FOLLOW_UP_STATES,
                "has_note": bool(str(review.get("notes") or "").strip()),
                "hypotheses": [],
            })
            finding_id = finding.get("id")
            if finding_id and finding_id not in row["hypotheses"]:
                row["hypotheses"].append(finding_id)
    return sorted(by_id.values(), key=lambda row: (not row["follow_up"], -len(row["hypotheses"]), row["id"]))
