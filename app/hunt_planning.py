from __future__ import annotations

import math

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
POSTURE_STATUSES = {
    "not_assessed": "Not assessed",
    "not_implemented": "Not implemented",
    "planned": "Planned",
    "partially_implemented": "Partially implemented",
    "largely_implemented": "Largely implemented",
    "implemented": "Implemented",
}
_POSTURE_SCORE = {
    "not_assessed": 0, "not_implemented": 0, "planned": 1,
    "partially_implemented": 2, "largely_implemented": 3, "implemented": 4,
}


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


def build_war_room_workspace(
    profile: dict | None,
    catalogs: dict[str, dict],
    atlas_catalog: dict,
    findings: dict | None,
    ctid_catalog: dict,
    kev_catalog: dict,
    sigma_catalog: dict,
    posture: dict | None = None,
) -> dict:
    """Build War Room tables from pinned public data and this assessment's scope."""
    profile = profile if isinstance(profile, dict) else {}
    posture = posture if isinstance(posture, dict) else {}
    saved_domains = profile.get("domain_profiles") if isinstance(profile.get("domain_profiles"), dict) else {}
    atlas_profile = profile.get("atlas_profile") if isinstance(profile.get("atlas_profile"), dict) else {}
    options = profile.get("options") if isinstance(profile.get("options"), dict) else {}
    include_software = options.get("include_linked_software", True)
    include_campaigns = options.get("include_attributed_campaigns", True)
    sources = {**catalogs, "atlas": atlas_catalog}
    domain_labels = {
        "attack_enterprise": "Enterprise",
        "attack_ics": "ICS",
        "attack_mobile": "Mobile",
        "atlas": "ATLAS",
    }
    technique_index: dict[tuple[str, str], dict] = {}

    def add_technique(kind: str, technique_id: object, source: str, fallback: dict | None = None) -> None:
        identity = str(technique_id or "").strip()
        if not identity:
            return
        catalog = sources.get(kind) or {}
        record = (catalog.get("techniques") or {}).get(identity) or fallback or {}
        item = technique_index.setdefault((kind, identity), {
            "id": identity, "name": str(record.get("name") or identity),
            "catalog_kind": kind, "domain": domain_labels.get(kind, kind),
            "framework": "MITRE ATLAS" if kind == "atlas" else "MITRE ATT&CK",
            "url": str(record.get("url") or ""), "description": str(record.get("description") or ""),
            "detection_note": str(record.get("detection") or ""),
            "tactics": list(record.get("tactics") or []), "platforms": list(record.get("platforms") or []),
            "mitigation_ids": list(record.get("mitigation_ids") or []),
            "data_component_ids": list(record.get("data_components") or []),
            "data_source_names": list(record.get("data_sources") or []),
            "analytic_ids": list(record.get("analytic_ids") or []),
            "detection_strategy_ids": list(record.get("detection_strategy_ids") or []),
            "asset_ids": list(record.get("asset_ids") or []),
            "selected_by": [], "finding_ids": [], "priorities": [], "in_scope": True,
        })
        if source and source not in item["selected_by"]:
            item["selected_by"].append(source)

    def add_attack_profile(kind: str, selected: dict) -> None:
        catalog = catalogs.get(kind) or {}
        profile_records = catalog.get("profiles") or {}
        selected_groups = set(selected.get("groups") or [])
        for category in ("groups", "software", "campaigns"):
            records = profile_records.get(category) or {}
            selected_ids = set(selected.get(category) or [])
            if category == "software" and include_software:
                for group_id in selected_groups:
                    selected_ids.update(((profile_records.get("groups") or {}).get(group_id) or {}).get("software_ids", []))
            if category == "campaigns" and include_campaigns:
                selected_ids.update(
                    campaign_id for campaign_id, campaign in records.items()
                    if selected_groups.intersection(campaign.get("group_ids") or [])
                )
            for object_id in selected_ids:
                record = records.get(object_id)
                if not isinstance(record, dict):
                    continue
                category_label = {"groups": "Group", "software": "Software", "campaigns": "Campaign"}[category]
                label = f"{domain_labels.get(kind, kind)} {category_label}: {record.get('name') or object_id}"
                for technique_id in record.get("technique_ids") or []:
                    add_technique(kind, technique_id, label)

    for kind in ("attack_enterprise", "attack_ics", "attack_mobile"):
        selected = profile if kind == "attack_enterprise" else saved_domains.get(kind, {})
        if (catalogs.get(kind) or {}).get("sha256"):
            add_attack_profile(kind, selected or {})
    atlas_records = atlas_catalog.get("profiles") or {}
    for category in ("case_studies", "entities", "software"):
        for object_id in atlas_profile.get(category) or []:
            record = (atlas_records.get(category) or {}).get(object_id)
            if not isinstance(record, dict):
                continue
            label = f"ATLAS {category.replace('_', ' ').rstrip('s').title()}: {record.get('name') or object_id}"
            for technique_id in record.get("technique_ids") or []:
                add_technique("atlas", technique_id, label)
    for technique_id in atlas_profile.get("techniques") or []:
        add_technique("atlas", technique_id, "ATLAS technique selected directly")

    findings_by_technique: dict[tuple[str, str], list[dict]] = {}
    for finding in (findings or {}).get("findings") or []:
        for technique in finding.get("techniques") or []:
            kind = str(technique.get("catalog_kind") or "attack_enterprise")
            identity = str(technique.get("id") or "")
            add_technique(kind, identity, "Architecture hypothesis", technique)
            findings_by_technique.setdefault((kind, identity), []).append(finding)

    platform_scope = {"attack_enterprise": set(profile.get("platforms") or []),
                      "atlas": set(atlas_profile.get("platforms") or [])}
    for kind, selected in saved_domains.items():
        platform_scope[kind] = set((selected or {}).get("platforms") or [])
    for key, item in list(technique_index.items()):
        platforms = platform_scope.get(item["catalog_kind"], set())
        if platforms and item["platforms"] and not platforms.intersection(item["platforms"]):
            technique_index.pop(key)
            continue
        for finding in findings_by_technique.get(key, []):
            finding_id = str(finding.get("id") or "")
            priority = str(finding.get("priority") or "").upper()
            if finding_id and finding_id not in item["finding_ids"]:
                item["finding_ids"].append(finding_id)
            if priority in _PRIORITY_ORDER and priority not in item["priorities"]:
                item["priorities"].append(priority)

    nist_by_technique = ((ctid_catalog.get("nist") or {}).get("by_technique") or {})
    kev_by_domain = (ctid_catalog.get("kev") or {}).get("by_domain") or {}
    kev_records = kev_catalog.get("vulnerabilities") if isinstance(kev_catalog.get("vulnerabilities"), dict) else {}
    sigma_rules = sigma_catalog.get("rules") if isinstance(sigma_catalog.get("rules"), dict) else {}
    sigma_by_technique = sigma_catalog.get("by_technique") if isinstance(sigma_catalog.get("by_technique"), dict) else {}
    mitigation_reviews = posture.get("mitigations") if isinstance(posture.get("mitigations"), dict) else {}
    detection_reviews = posture.get("detections") if isinstance(posture.get("detections"), dict) else {}
    mitigations: dict[str, dict] = {}
    detections: dict[str, dict] = {}
    nist_rows: dict[str, dict] = {}
    kev_rows: dict[str, dict] = {}
    components: dict[tuple[str, str], dict] = {}
    assets: dict[tuple[str, str], dict] = {}
    matrix: dict[tuple[str, str], dict] = {}

    for (kind, technique_id), technique in technique_index.items():
        catalog = sources.get(kind) or {}
        record = (catalog.get("techniques") or {}).get(technique_id) or {}
        mitigation_names = dict(zip(
            technique.get("mitigation_ids", []),
            record.get("mitigations", []) if isinstance(record.get("mitigations"), list) else [],
        ))
        for mitigation_id in technique["mitigation_ids"]:
            detail = (catalog.get("mitigations") or {}).get(mitigation_id) or {}
            key = f"{kind}|{mitigation_id}"
            status = mitigation_reviews.get(key, "not_assessed")
            if status not in POSTURE_STATUSES:
                status = "not_assessed"
            row = mitigations.setdefault(key, {
                "id": mitigation_id, "key": key, "domain": technique["domain"],
                "name": detail.get("name") or mitigation_names.get(mitigation_id) or mitigation_id,
                "description": detail.get("description", ""),
                "url": detail.get("url", ""), "technique_ids": [], "status": status,
                "score": _POSTURE_SCORE[status],
            })
            if technique_id not in row["technique_ids"]:
                row["technique_ids"].append(technique_id)

        component_map = catalog.get("data_components") or {}
        for component_id in technique["data_component_ids"]:
            component = component_map.get(component_id) or {}
            key = (kind, component_id)
            row = components.setdefault(key, {
                "id": component_id, "domain": technique["domain"],
                "name": component.get("name") or component_id,
                "description": component.get("description", ""), "technique_ids": [],
                "data_source_names": [], "log_sources": [], "analytic_names": [],
            })
            if technique_id not in row["technique_ids"]:
                row["technique_ids"].append(technique_id)
            for source_id in component.get("data_source_ids") or []:
                source = (catalog.get("data_sources") or {}).get(source_id) or {}
                name = source.get("name") or source_id
                if name not in row["data_source_names"]:
                    row["data_source_names"].append(name)
            for log_source in component.get("log_sources") or []:
                if not isinstance(log_source, dict):
                    continue
                normalized = {
                    "name": str(log_source.get("name") or "").strip(),
                    "channel": str(log_source.get("channel") or "").strip(),
                }
                if normalized not in row["log_sources"]:
                    row["log_sources"].append(normalized)
            for analytic_id in component.get("related_ids") or []:
                analytic = (catalog.get("analytics") or {}).get(analytic_id) or {}
                name = str(analytic.get("name") or "").strip()
                if name and name not in row["analytic_names"]:
                    row["analytic_names"].append(name)
        for source_name in technique["data_source_names"]:
            if source_name not in {name for row in components.values() if row["domain"] == technique["domain"] for name in row["data_source_names"]}:
                # Preserve source labels even when an older pinned snapshot lacks component details.
                key = (kind, f"source:{source_name}")
                row = components.setdefault(key, {
                    "id": "", "domain": technique["domain"], "name": source_name,
                    "description": "ATT&CK data source reference", "technique_ids": [],
                    "data_source_names": [source_name], "log_sources": [], "analytic_names": [],
                })
                if technique_id not in row["technique_ids"]:
                    row["technique_ids"].append(technique_id)

        for collection_name, reference_ids in (
            ("detection_strategies", technique["detection_strategy_ids"]),
            ("analytics", technique["analytic_ids"]),
        ):
            collection = catalog.get(collection_name) or {}
            for object_id in reference_ids:
                detail = collection.get(object_id)
                if not detail:
                    continue
                log_sources = []
                if collection_name == "analytics":
                    for source_ref in detail.get("log_source_references") or []:
                        if not isinstance(source_ref, dict):
                            continue
                        component_id = str(source_ref.get("data_component_id") or "")
                        component_detail = component_map.get(component_id) or {}
                        log_sources.append({
                            "name": str(source_ref.get("name") or ""),
                            "channel": str(source_ref.get("channel") or ""),
                            "component_name": str(component_detail.get("name") or ""),
                        })
                key = f"{kind}|{collection_name}|{object_id}"
                status = detection_reviews.get(key, "not_assessed")
                if status not in POSTURE_STATUSES:
                    status = "not_assessed"
                row = detections.setdefault(key, {
                    "id": object_id, "key": key, "domain": technique["domain"],
                    "kind": collection_name.replace("_", " ").title(),
                    "name": detail.get("name") or object_id, "description": detail.get("description", ""),
                    "url": detail.get("url", ""), "technique_ids": [], "status": status,
                    "score": _POSTURE_SCORE[status], "source": "ATT&CK reference",
                    "log_sources": log_sources,
                })
                if technique_id not in row["technique_ids"]:
                    row["technique_ids"].append(technique_id)

        for rule_ref in sigma_by_technique.get(technique_id, []) or []:
            rule_id = str(rule_ref.get("id") if isinstance(rule_ref, dict) else rule_ref)
            rule = sigma_rules.get(rule_id)
            if not isinstance(rule, dict):
                continue
            key = f"sigma|{rule_id}"
            status = detection_reviews.get(key, "not_assessed")
            if status not in POSTURE_STATUSES:
                status = "not_assessed"
            row = detections.setdefault(key, {
                "id": rule_id, "key": key, "domain": technique["domain"], "kind": "Sigma rule",
                "name": rule.get("title") or rule_id, "description": rule.get("description", ""),
                "url": rule.get("source_url", ""), "technique_ids": [], "status": status,
                "score": _POSTURE_SCORE[status],
                "source": f"{rule.get('author') or 'SigmaHQ'} · {rule.get('license') or 'source license'}",
                "level": rule.get("level", "unspecified"), "logsource": rule.get("logsource") or {},
            })
            if technique_id not in row["technique_ids"]:
                row["technique_ids"].append(technique_id)

        if kind in {"attack_enterprise", "attack_mobile"}:
            for mapping in nist_by_technique.get(technique_id, []) or []:
                control_id = str(mapping.get("control_id") or "").strip().upper()
                if not control_id:
                    continue
                row = nist_rows.setdefault((kind, control_id), {
                    "id": control_id, "domain": technique["domain"], "title": str(mapping.get("control_name") or control_id),
                    "family_id": str(mapping.get("family_id") or ""),
                    "status": str(mapping.get("status") or ""), "technique_ids": [],
                    "notes": [], "url": "https://github.com/center-for-threat-informed-defense/mappings-explorer",
                })
                if technique_id not in row["technique_ids"]:
                    row["technique_ids"].append(technique_id)
                note = str(mapping.get("note") or "").strip()
                if note and note not in row["notes"]:
                    row["notes"].append(note)
            map_domain = "mobile" if kind == "attack_mobile" else "enterprise"
            kev_index = ((kev_by_domain.get(map_domain) or {}).get("by_technique") or {})
            for mapping in kev_index.get(technique_id, []) or []:
                cve_id = str(mapping.get("cve_id") or "").strip().upper()
                if not cve_id:
                    continue
                detail = kev_records.get(cve_id) or {}
                row = kev_rows.setdefault((kind, cve_id), {
                    "id": cve_id, "domain": technique["domain"], "vendor": detail.get("vendor_project", ""),
                    "product": detail.get("product", ""),
                    "name": detail.get("vulnerability_name") or mapping.get("description") or "CVE reference",
                    "date_added": detail.get("date_added", ""), "due_date": detail.get("due_date", ""),
                    "is_kev": bool(detail), "technique_ids": [],
                    "url": detail.get("nvd_url") or f"https://nvd.nist.gov/vuln/detail/{cve_id}",
                    "mapping_role": mapping.get("role", ""),
                })
                if technique_id not in row["technique_ids"]:
                    row["technique_ids"].append(technique_id)

        for asset_id in technique["asset_ids"]:
            detail = (catalog.get("assets") or {}).get(asset_id)
            if not detail:
                continue
            key = (kind, asset_id)
            row = assets.setdefault(key, {
                "id": asset_id, "domain": technique["domain"],
                "name": detail.get("name") or asset_id, "description": detail.get("description", ""),
                "technique_ids": [], "url": detail.get("url", ""),
            })
            if technique_id not in row["technique_ids"]:
                row["technique_ids"].append(technique_id)

        for tactic in technique["tactics"] or ["Tactic not mapped"]:
            key = (kind, str(tactic))
            group = matrix.setdefault(key, {
                "domain": technique["domain"], "catalog_kind": kind,
                "tactic": str(tactic), "techniques": [],
            })
            group["techniques"].append(technique)

    for row in (*mitigations.values(), *detections.values(), *nist_rows.values(), *kev_rows.values(), *components.values(), *assets.values()):
        row["technique_ids"] = sorted(set(row["technique_ids"]))
    nist_refs_by_technique: dict[tuple[str, str], list[str]] = {}
    kev_refs_by_technique: dict[tuple[str, str], list[str]] = {}
    for row in nist_rows.values():
        for technique_id in row["technique_ids"]:
            nist_refs_by_technique.setdefault((row["domain"], technique_id), []).append(row["id"])
    for row in kev_rows.values():
        for technique_id in row["technique_ids"]:
            kev_refs_by_technique.setdefault((row["domain"], technique_id), []).append(row["id"])
    for key, technique in technique_index.items():
        technique["nist_control_ids"] = sorted(set(nist_refs_by_technique.get(key, [])))
        technique["kev_ids"] = sorted(set(kev_refs_by_technique.get(key, [])))
    detection_scores: dict[tuple[str, str], int] = {}
    for row in detections.values():
        for technique_id in row["technique_ids"]:
            key = (row["domain"], technique_id)
            detection_scores[key] = max(detection_scores.get(key, 0), row["score"])
    for technique in technique_index.values():
        mitigation_score = max(
            (_POSTURE_SCORE.get(mitigation_reviews.get(f'{technique["catalog_kind"]}|{item}', "not_assessed"), 0)
             for item in technique["mitigation_ids"]),
            default=0,
        )
        detection_score = detection_scores.get((technique["domain"], technique["id"]), 0)
        technique["mitigation_coverage_score"] = mitigation_score
        technique["detection_coverage_score"] = detection_score
        technique["coverage_score"] = max(mitigation_score, detection_score)
    for kind, catalog in sources.items():
        for technique_id, record in (catalog.get("techniques") or {}).items():
            if (kind, technique_id) in technique_index:
                continue
            off_scope = {
                "id": technique_id, "name": record.get("name") or technique_id,
                "catalog_kind": kind, "domain": domain_labels.get(kind, kind),
                "framework": "MITRE ATLAS" if kind == "atlas" else "MITRE ATT&CK",
                "url": record.get("url", ""), "description": record.get("description", ""),
                "tactics": list(record.get("tactics") or []), "platforms": list(record.get("platforms") or []),
                "mitigation_ids": [], "data_component_ids": [], "data_source_names": [],
                "detection_strategy_ids": [], "asset_ids": [], "selected_by": [],
                "finding_ids": [], "priorities": [], "in_scope": False, "coverage_score": 0,
            }
            for tactic in off_scope["tactics"] or ["Tactic not mapped"]:
                key = (kind, str(tactic))
                group = matrix.setdefault(key, {
                    "domain": off_scope["domain"], "catalog_kind": kind,
                    "tactic": str(tactic), "techniques": [],
                })
                group["techniques"].append(off_scope)
    matrix_groups = sorted(
        matrix.values(),
        key=lambda item: (_DOMAIN_ORDER.get(item["catalog_kind"], 9), _TACTIC_ORDER.get(item["tactic"], 99), item["tactic"].casefold()),
    )
    for group in matrix_groups:
        group["techniques"].sort(key=lambda item: item["id"].casefold())
        group["selected_count"] = sum(bool(item.get("in_scope")) for item in group["techniques"])
    tactic_rows = []
    for group in matrix_groups:
        scoped_techniques = [item for item in group["techniques"] if item.get("in_scope")]
        if not scoped_techniques:
            continue
        covered = 0
        mitigation_covered = 0
        detection_covered = 0
        for technique in scoped_techniques:
            covered += int(technique.get("coverage_score", 0) >= 2)
            mitigation_covered += int(technique.get("mitigation_coverage_score", 0) >= 2)
            detection_covered += int(technique.get("detection_coverage_score", 0) >= 2)
        tactic_rows.append({
            "domain": group["domain"], "tactic": group["tactic"],
            "technique_count": len(scoped_techniques), "covered": covered,
            "coverage_percent": round(covered * 100 / len(scoped_techniques)),
            "mitigation_covered": mitigation_covered,
            "mitigation_coverage_percent": round(mitigation_covered * 100 / len(scoped_techniques)),
            "detection_covered": detection_covered,
            "detection_coverage_percent": round(detection_covered * 100 / len(scoped_techniques)),
        })

    radar_charts = []
    for domain in dict.fromkeys(row["domain"] for row in tactic_rows):
        domain_rows = [row for row in tactic_rows if row["domain"] == domain]
        axis_count = len(domain_rows)
        center_x, center_y, radius = 250, 220, 142
        axes = []
        for index, row in enumerate(domain_rows):
            angle = (-math.pi / 2) + (2 * math.pi * index / max(axis_count, 1))
            axes.append({
                **row,
                "x": round(center_x + math.cos(angle) * radius, 2),
                "y": round(center_y + math.sin(angle) * radius, 2),
                "label_x": round(center_x + math.cos(angle) * (radius + 43), 2),
                "label_y": round(center_y + math.sin(angle) * (radius + 43), 2),
                "label_anchor": "start" if math.cos(angle) > 0.25 else "end" if math.cos(angle) < -0.25 else "middle",
                "coverage_x": round(center_x + math.cos(angle) * radius * row["coverage_percent"] / 100, 2),
                "coverage_y": round(center_y + math.sin(angle) * radius * row["coverage_percent"] / 100, 2),
                "mitigation_x": round(center_x + math.cos(angle) * radius * row["mitigation_coverage_percent"] / 100, 2),
                "mitigation_y": round(center_y + math.sin(angle) * radius * row["mitigation_coverage_percent"] / 100, 2),
                "detection_x": round(center_x + math.cos(angle) * radius * row["detection_coverage_percent"] / 100, 2),
                "detection_y": round(center_y + math.sin(angle) * radius * row["detection_coverage_percent"] / 100, 2),
            })
        radar_charts.append({
            "domain": domain, "axes": axes,
            "coverage_points": " ".join(f'{axis["coverage_x"]},{axis["coverage_y"]}' for axis in axes),
            "mitigation_points": " ".join(f'{axis["mitigation_x"]},{axis["mitigation_y"]}' for axis in axes),
            "detection_points": " ".join(f'{axis["detection_x"]},{axis["detection_y"]}' for axis in axes),
            "grid_polygons": [
                " ".join(
                    f'{round(center_x + math.cos((-math.pi / 2) + (2 * math.pi * index / max(axis_count, 1))) * radius * scale, 2)},'
                    f'{round(center_y + math.sin((-math.pi / 2) + (2 * math.pi * index / max(axis_count, 1))) * radius * scale, 2)}'
                    for index in range(axis_count)
                )
                for scale in (0.25, 0.5, 0.75, 1.0)
            ],
        })

    technique_rows = sorted(technique_index.values(), key=lambda item: (_DOMAIN_ORDER.get(item["catalog_kind"], 9), item["id"].casefold()))
    posture_values = [row["score"] for row in (*mitigations.values(), *detections.values())]
    gap_techniques = sum(item.get("coverage_score", 0) < 2 for item in technique_rows)
    reviewed_covered = len(technique_rows) - gap_techniques
    return {
        "techniques": technique_rows,
        "matrix_groups": matrix_groups,
        "tactics": tactic_rows,
        "radar_charts": radar_charts,
        "mitigations": sorted(mitigations.values(), key=lambda row: (-len(row["technique_ids"]), row["id"])),
        "detections": sorted(detections.values(), key=lambda row: (-len(row["technique_ids"]), row["name"].casefold())),
        "nist_mappings": sorted(nist_rows.values(), key=lambda row: (row["family_id"], row["id"])),
        "kev_mappings": sorted(kev_rows.values(), key=lambda row: (not row["is_kev"], row["due_date"], row["id"])),
        "telemetry_components": sorted(components.values(), key=lambda row: (-len(row["technique_ids"]), row["domain"], row["name"].casefold())),
        "assets": sorted(assets.values(), key=lambda row: (-len(row["technique_ids"]), row["domain"], row["name"].casefold())),
        "counts": {
            "techniques": len(technique_rows), "tactics": len(tactic_rows),
            "mitigations": len(mitigations), "detections": len(detections),
            "data_components": len(components), "nist_controls": len(nist_rows),
            "kev_cves": len(kev_rows), "assets": len(assets),
            "reported_in_place": sum(score >= 2 for score in posture_values),
            "posture_total": len(posture_values),
            "gap_techniques": gap_techniques,
            "coverage_percent": round(reviewed_covered * 100 / len(technique_rows)) if technique_rows else 0,
        },
        "posture_statuses": POSTURE_STATUSES,
        "posture_revision": posture.get("revision", ""),
    }
