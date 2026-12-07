from __future__ import annotations

_DOMAIN_ORDER = {
    "attack_enterprise": 0,
    "attack_ics": 1,
    "attack_mobile": 2,
    "atlas": 3,
}
_DOMAIN_LABELS = {
    "attack_enterprise": "Enterprise",
    "attack_ics": "ICS",
    "attack_mobile": "Mobile",
    "atlas": "ATLAS",
}
_TACTIC_ORDER = {
    name: index for index, name in enumerate((
        "Reconnaissance", "Resource Development", "Initial Access", "Execution",
        "Persistence", "Privilege Escalation", "Defense Evasion", "Credential Access",
        "Discovery", "Lateral Movement", "Collection", "Command and Control",
        "Exfiltration", "Impact",
    ))
}
_PRIORITY_ORDER = {"P1": 0, "P2": 1, "P3": 2}


def build_technique_matrix(findings: dict | None) -> dict:
    """Group saved hunt-plan technique references by framework and tactic.

    This is a view of generated analyst leads, not a measure of observed activity
    or customer control coverage.
    """
    technique_index: dict[tuple[str, str], dict] = {}
    finding_rows = (findings or {}).get("findings") or []
    for finding in finding_rows:
        finding_id = str(finding.get("id") or "")
        priority = str(finding.get("priority") or "").upper()
        for technique in finding.get("techniques") or []:
            if not isinstance(technique, dict):
                continue
            catalog_kind = str(technique.get("catalog_kind") or "attack_enterprise")
            technique_id = str(technique.get("id") or "").strip()
            if not technique_id:
                continue
            key = (catalog_kind, technique_id)
            item = technique_index.setdefault(key, {
                "id": technique_id,
                "name": str(technique.get("name") or technique_id),
                "framework": str(technique.get("framework") or "MITRE ATT&CK"),
                "catalog_kind": catalog_kind,
                "domain": _DOMAIN_LABELS.get(catalog_kind, catalog_kind.replace("_", " ").title()),
                "url": str(technique.get("url") or ""),
                "tactics": [],
                "finding_ids": [],
                "priorities": [],
            })
            for tactic in technique.get("tactics") or []:
                label = str(tactic or "").strip()
                if label and label not in item["tactics"]:
                    item["tactics"].append(label)
            if finding_id and finding_id not in item["finding_ids"]:
                item["finding_ids"].append(finding_id)
            if priority in _PRIORITY_ORDER and priority not in item["priorities"]:
                item["priorities"].append(priority)

    groups: dict[tuple[str, str], dict] = {}
    for item in technique_index.values():
        tactics = item["tactics"] or ["Tactic not mapped"]
        for tactic in tactics:
            key = (item["catalog_kind"], tactic)
            group = groups.setdefault(key, {
                "framework": item["framework"],
                "catalog_kind": item["catalog_kind"],
                "domain": item["domain"],
                "tactic": tactic,
                "techniques": [],
            })
            group["techniques"].append({
                **item,
                "hypothesis_count": len(item["finding_ids"]),
                "first_finding_id": item["finding_ids"][0] if item["finding_ids"] else "",
                "highest_priority": min(item["priorities"], key=lambda value: _PRIORITY_ORDER[value]) if item["priorities"] else "",
            })

    ordered_groups = sorted(
        groups.values(),
        key=lambda item: (
            _DOMAIN_ORDER.get(item["catalog_kind"], 9),
            _TACTIC_ORDER.get(item["tactic"], 99),
            item["tactic"].casefold(),
        ),
    )
    for group in ordered_groups:
        group["techniques"].sort(key=lambda item: (item["id"].casefold(), item["name"].casefold()))

    return {
        "groups": ordered_groups,
        "technique_count": len(technique_index),
        "tactic_count": len(groups),
    }
