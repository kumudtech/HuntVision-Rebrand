from __future__ import annotations

from datetime import datetime, timezone
from typing import Any


def _text(value: object) -> str:
    return str(value or "").strip()


def _technique(attack_id: str, catalog: dict) -> dict:
    data = catalog.get("techniques", {}).get(attack_id, {})
    return {
        "id": attack_id,
        "domain": catalog.get("domain", "enterprise-attack"),
        "catalog_kind": catalog.get("catalog_kind", "attack_enterprise"),
        "framework": catalog.get("framework", "MITRE ATT&CK"),
        "name": data.get("name") or "Name unavailable in the current catalog",
        "url": data.get("url") or f"https://attack.mitre.org/techniques/{attack_id.replace('.', '/')}/",
        "description": data.get("description", ""),
        "platforms": data.get("platforms", []),
        "tactics": data.get("tactics", []),
        "maturity": data.get("maturity", ""),
        "attack_reference": data.get("attack_reference", {}),
        "case_study_ids": data.get("case_study_ids", []),
        "data_sources": data.get("data_sources", []),
        "data_components": data.get("data_components", []),
        "mitigation_ids": data.get("mitigation_ids", []),
        "mitigations": data.get("mitigations", []),
    }


def _reachability_map(components: list[dict], flows: list[dict]) -> dict[str, set[str]]:
    graph: dict[str, set[str]] = {str(item["id"]): set() for item in components}
    for flow in flows:
        graph.setdefault(str(flow["source"]), set()).add(str(flow["target"]))
    reachable: dict[str, set[str]] = {}
    for start in graph:
        visited = {start}
        todo = [start]
        while todo:
            node = todo.pop()
            for target in graph.get(node, set()) - visited:
                visited.add(target)
                todo.append(target)
        reachable[start] = visited
    return reachable


def build_hunt_plan(
    project_name: str,
    business_context: str,
    architecture: dict,
    catalog: dict,
    profile: dict | None = None,
    catalogs: dict[str, dict] | None = None,
    atlas_catalog: dict | None = None,
    ctid_catalog: dict | None = None,
    kev_catalog: dict | None = None,
    sigma_catalog: dict | None = None,
) -> dict[str, Any]:
    components = architecture.get("components", [])
    flows = architecture.get("flows", [])
    crown_jewels = [item for item in components if item.get("crown_jewel")]
    if not crown_jewels:
        raise ValueError("Mark at least one crown jewel in the reviewed architecture before building a hunt plan.")

    by_id = {item["id"]: item for item in components}
    reachable = _reachability_map(components, flows)
    flows_by_component: dict[str, list[dict]] = {}
    for flow in flows:
        flows_by_component.setdefault(str(flow.get("source", "")), []).append(flow)
        flows_by_component.setdefault(str(flow.get("target", "")), []).append(flow)
    public_entries = [item for item in components if item.get("internet_exposed")]
    findings: list[dict[str, Any]] = []
    seen: set[tuple[str, str]] = set()
    profile = profile or {}

    def add(
        rule_id: str,
        title: str,
        component: dict,
        attack_ids: list[str],
        hypothesis: str,
        reason: str,
        questions: list[str],
        telemetry: list[str],
        mitigations: list[str],
        priority: str,
        profile_sources: list[str] | None = None,
        related_assets: list[str] | None = None,
        technique_catalog: dict | None = None,
    ) -> None:
        key = (rule_id, component["id"])
        if key in seen:
            return
        seen.add(key)
        component_flows = flows_by_component.get(str(component.get("id", "")), [])[:12]
        reviewed_flow_context = [{
            "id": _text(flow.get("id")),
            "source": _text(by_id.get(str(flow.get("source", "")), {}).get("name")) or _text(flow.get("source")),
            "target": _text(by_id.get(str(flow.get("target", "")), {}).get("name")) or _text(flow.get("target")),
            "label": _text(flow.get("label")) or _text(flow.get("purpose")) or "Data flow",
            "data_type": _text(flow.get("data_type")) or "Not specified",
            "data_sensitivity": _text(flow.get("data_sensitivity")) or "Unknown",
            "protocol": _text(flow.get("protocol")) or "Unknown",
            "transport_protection": _text(flow.get("transport_protection")) or "Unknown",
            "authentication": _text(flow.get("authentication")) or "Unknown",
            "crosses_trust_boundary": flow.get("crosses_trust_boundary") is True,
        } for flow in component_flows]
        enriched_questions = list(questions)
        enriched_telemetry = list(telemetry)
        for flow in reviewed_flow_context:
            if flow["crosses_trust_boundary"]:
                enriched_questions.append(f"For flow {flow['id']} ({flow['source']} → {flow['target']}), which identities and network controls authorize the boundary crossing?")
                enriched_telemetry.append("Network flow/firewall and workload identity events for reviewed boundary-crossing flows")
            if flow["data_sensitivity"].casefold() in {"confidential", "restricted"} and flow["transport_protection"].casefold() != "encrypted":
                enriched_questions.append(f"For flow {flow['id']}, can the owner validate encryption in transit and any compensating controls for this sensitive data?")
                enriched_telemetry.extend(["Transport-security configuration and certificate/key management records", "Approved egress, proxy, and data-loss prevention events"])
        if reviewed_flow_context:
            reason = reason + " Related reviewed flow IDs: " + ", ".join(item["id"] for item in reviewed_flow_context if item["id"]) + "."
        findings.append({
            "id": f"{rule_id}-{len(findings) + 1:03d}",
            "rule_id": rule_id,
            "title": title,
            "priority": priority,
            "component_id": component["id"],
            "component_name": component["name"],
            "crown_jewel": bool(component.get("crown_jewel")),
            "techniques": [_technique(attack_id, technique_catalog or catalog) for attack_id in attack_ids],
            "hypothesis": hypothesis,
            "architecture_basis": reason,
            "hunt_questions": list(dict.fromkeys(enriched_questions))[:20],
            "telemetry": list(dict.fromkeys(enriched_telemetry))[:20],
            "defensive_actions": mitigations,
            "validation_status": "Hypothesis only — no customer telemetry was queried",
            "reviewed_flow_context": reviewed_flow_context,
        })
        if profile_sources:
            findings[-1]["selected_profile_sources"] = profile_sources
        if related_assets:
            findings[-1]["related_crown_jewels"] = related_assets

    for entry in public_entries:
        add(
            "THV-PUBLIC-ENTRY", "Compromise of an internet-facing component", entry, ["T1190"],
            f"An external actor may exploit or abuse {entry['name']} as an initial access path, then attempt to move toward a crown jewel.",
            "The reviewed diagram marks this component as internet-exposed.",
            ["Are there unusual request patterns, exploit indicators, or new administrative sessions?",
             "Do application and WAF events correlate with authentication, process, or configuration changes?"],
            ["WAF/CDN request and rule logs", "Reverse-proxy access/error logs", "Application audit and authentication logs",
             "Host or container process/network events"],
            ["Confirm patch and configuration status", "Restrict management interfaces and outbound access",
             "Correlate edge, identity, and workload events"],
            "P1",
        )

    for jewel in crown_jewels:
        auth = _text(jewel.get("authentication"))
        add(
            "THV-JEWEL-ACCESS", "Unauthorized access to a crown jewel", jewel, ["T1078"],
            f"An actor using stolen, abused, or over-privileged credentials may access {jewel['name']}.",
            "The customer explicitly marked this component as a crown jewel. Authentication is recorded as "
            + (auth or "unknown") + ".",
            ["Which identities accessed this asset outside normal role, device, location, and time patterns?",
             "Were privileges, tokens, service accounts, or authentication policies changed before access?"],
            ["Identity provider sign-in and risk events", "Privileged access and account lifecycle audit logs",
             "Application/database authorization logs", "Endpoint events for credential access"],
            ["Review least-privilege grants and service identities", "Require phishing-resistant MFA for privileged access",
             "Alert on new credentials, privilege grants, and unusual access"],
            "P1",
        )
        kind = _text(jewel.get("kind")).lower()
        sensitive = _text(jewel.get("data_sensitivity")).lower()
        if any(word in kind for word in ("database", "storage", "repository")) or any(
            word in sensitive for word in ("restricted", "confidential", "secret", "sensitive")
        ):
            attack_id = "T1530" if any(word in kind for word in ("storage", "cloud")) else "T1213"
            add(
                "THV-JEWEL-DATA", "Collection or unauthorized extraction of crown-jewel data", jewel,
                [attack_id, "T1567"],
                f"An actor with access to {jewel['name']} may stage or transfer sensitive information through an approved-looking service.",
                "The component is marked as a crown jewel and its type or data classification suggests sensitive stored information.",
                ["Were there bulk reads, exports, snapshots, or access from new principals?",
                 "Did outbound transfers or cloud API calls increase or change destination?"],
                ["Database query/audit logs", "Object-store access and policy-change logs", "DLP and egress proxy logs",
                 "Cloud control-plane audit events"],
                ["Review data access grants and public exposure settings", "Alert on bulk reads and unusual exports",
                 "Apply egress controls and test recovery procedures"],
                "P1",
            )
        if any(word in kind for word in ("backup", "recovery")) or any(
            word in _text(jewel.get("name")).lower() for word in ("backup", "recovery")
        ):
            add(
                "THV-JEWEL-RECOVERY", "Tampering with recovery capability", jewel, ["T1490"],
                f"An actor may try to disable or delete recovery copies associated with {jewel['name']} before disruptive activity.",
                "The architecture labels this crown jewel as a backup or recovery component.",
                ["Were backup policies, retention, snapshots, or recovery credentials changed?",
                 "Can a recent recovery point be restored using a separately protected identity?"],
                ["Backup platform administrative audit logs", "Cloud snapshot/delete events", "Identity and privileged-session logs"],
                ["Use immutable or isolated backups", "Separate backup administration from production identities",
                 "Exercise a restore and retain the evidence"],
                "P1",
            )

    for external in components:
        if "service" in _text(external.get("kind")).lower() or "saas" in _text(external.get("kind")).lower():
            for jewel in crown_jewels:
                if jewel["id"] in reachable.get(external["id"], set()) or external["id"] in reachable.get(jewel["id"], set()):
                    add(
                        "THV-TRUSTED-SERVICE", "Abuse of a connected external service", jewel, ["T1195.002", "T1199"],
                        f"A compromised or misused integration involving {external['name']} may provide a route to {jewel['name']} or expose data through the trust relationship.",
                        f"The diagram contains a connection between external service {external['name']} and this crown jewel.",
                        ["Did the integration’s permissions, tokens, software, or destination change?",
                         "Do service-to-service calls exceed the documented data and action scope?"],
                        ["SaaS audit and integration logs", "Cloud identity and API audit logs", "Secrets manager access logs",
                         "Egress DNS, proxy, and firewall logs"],
                        ["Constrain integration permissions and network routes", "Rotate and scope service credentials",
                         "Review vendor change notices and integration audit trails"],
                        "P1",
                    )

    for entry in public_entries:
        for jewel in crown_jewels:
            if entry["id"] != jewel["id"] and jewel["id"] in reachable.get(entry["id"], set()):
                add(
                    "THV-ATTACK-PATH", "Review the route from public entry to crown jewel", jewel, ["T1021", "T1078"],
                    f"The diagram shows a directed path from internet-exposed {entry['name']} to crown jewel {jewel['name']}.",
                    "This is a modeled architecture path, not evidence that an attacker traversed it.",
                    ["Can a session or workload from the entry component reach the crown jewel directly?",
                     "Are east-west authentication, segmentation, and service identity events logged at each hop?"],
                    ["Network flow and firewall logs", "Workload-to-workload identity logs", "Endpoint process and remote-service events",
                     "Database authorization logs"],
                    ["Validate each connection and trust boundary", "Segment the crown jewel and restrict service identities",
                     "Test detection across every modeled hop"],
                    "P1",
                )

    # Profile associations are contextual leads only. Keep each ATT&CK domain separate;
    # technique IDs can overlap between Enterprise, ICS, and Mobile.
    catalog_by_kind = dict(catalogs or {})
    ctid_catalog = ctid_catalog or {}
    kev_catalog = kev_catalog or {}
    sigma_catalog = sigma_catalog or {}
    if ctid_catalog:
        catalog_by_kind["ctid_mappings"] = ctid_catalog
    if kev_catalog:
        catalog_by_kind["cisa_kev"] = kev_catalog
    if sigma_catalog:
        catalog_by_kind["sigma"] = sigma_catalog
    enterprise_kind = catalog.get("catalog_kind", "attack_enterprise")
    catalog_by_kind.setdefault(enterprise_kind, catalog)
    selection_by_kind = {enterprise_kind: profile}
    selection_by_kind.update(profile.get("domain_profiles", {}))
    profile_options = profile.get("options") if isinstance(profile.get("options"), dict) else {}
    include_linked_software = profile_options.get("include_linked_software", True)
    include_attributed_campaigns = profile_options.get("include_attributed_campaigns", True)
    contextual_techniques: list[tuple[str, str, list[str], dict, dict]] = []
    for catalog_kind, selection in selection_by_kind.items():
        domain_catalog = catalog_by_kind.get(catalog_kind, catalog if catalog_kind == enterprise_kind else {})
        profile_catalog = domain_catalog.get("profiles", {})
        profile_sources: dict[str, set[str]] = {}
        domain_label = {
            "attack_enterprise": "Enterprise",
            "attack_ics": "ICS",
            "attack_mobile": "Mobile",
        }.get(catalog_kind, catalog_kind)
        for entity_kind in ("groups", "software", "campaigns"):
            entries = profile_catalog.get(entity_kind, {})
            selected_ids = set(selection.get(entity_kind, []))
            selected_group_ids = set(selection.get("groups", []))
            if entity_kind == "campaigns" and include_attributed_campaigns:
                selected_ids.update(
                    campaign_id for campaign_id, campaign in entries.items()
                    if selected_group_ids.intersection(campaign.get("group_ids") or [])
                )
            for object_id in selected_ids:
                entity = entries.get(object_id)
                if not entity:
                    continue
                label = f"{domain_label}: {object_id} {entity.get('name', '')}".strip()
                for attack_id in entity.get("technique_ids", []):
                    profile_sources.setdefault(attack_id, set()).add(label)
                if entity_kind == "groups" and include_linked_software:
                    for software_id in entity.get("software_ids", []):
                        software = profile_catalog.get("software", {}).get(software_id)
                        if not software:
                            continue
                        for attack_id in software.get("technique_ids", []):
                            profile_sources.setdefault(attack_id, set()).add(
                                f"{label} uses {software_id} {software.get('name', '')}".strip()
                            )

        selected_platforms_for_domain = set(selection.get("platforms", []))
        for attack_id, sources in profile_sources.items():
            technique_data = domain_catalog.get("techniques", {}).get(attack_id, {})
            platforms = set(technique_data.get("platforms", []))
            if selected_platforms_for_domain and platforms and not (platforms & selected_platforms_for_domain):
                continue
            contextual_techniques.append((catalog_kind, attack_id, sorted(sources), domain_catalog, technique_data))

    atlas_profile = profile.get("atlas_profile") or {}
    atlas_catalog = atlas_catalog or catalog_by_kind.get("atlas", {})
    if atlas_catalog:
        catalog_by_kind.setdefault("atlas", atlas_catalog)
    atlas_profiles = atlas_catalog.get("profiles", {})
    atlas_technique_sources: dict[str, set[str]] = {}
    for technique_id in atlas_profile.get("techniques", []):
        technique = atlas_catalog.get("techniques", {}).get(technique_id)
        if technique:
            atlas_technique_sources.setdefault(technique_id, set()).add(
                f"ATLAS technique selection {technique_id} {technique.get('name', '')}".strip()
            )
    for case_id in atlas_profile.get("case_studies", []):
        case = atlas_profiles.get("case_studies", {}).get(case_id)
        if not case:
            continue
        case_context = ", ".join(filter(None, [case.get("type", ""), ", ".join(case.get("activity_purposes", []))]))
        label = f"ATLAS case study {case_id} {case.get('name', '')}" + (f" [{case_context}]" if case_context else "")
        for technique_id in case.get("technique_ids", []):
            atlas_technique_sources.setdefault(technique_id, set()).add(label.strip())
    for entity_id in atlas_profile.get("entities", []):
        entity = atlas_profiles.get("entities", {}).get(entity_id)
        if not entity:
            continue
        label = f"ATLAS entity {entity_id} {entity.get('name', '')}"
        if entity.get("activity_purposes"):
            label += f" [recorded activity purpose: {', '.join(entity['activity_purposes'])}]"
        for technique_id in entity.get("technique_ids", []):
            atlas_technique_sources.setdefault(technique_id, set()).add(label.strip())
    for software_id in atlas_profile.get("software", []):
        software = atlas_profiles.get("software", {}).get(software_id)
        if not software:
            continue
        label = f"ATLAS software {software_id} {software.get('name', '')}"
        for technique_id in software.get("technique_ids", []):
            atlas_technique_sources.setdefault(technique_id, set()).add(label.strip())
    atlas_platform_scope = set(atlas_profile.get("platforms", []))
    for technique_id, sources in atlas_technique_sources.items():
        technique_data = atlas_catalog.get("techniques", {}).get(technique_id)
        if not technique_data:
            continue
        platforms = set(technique_data.get("platforms", []))
        if atlas_platform_scope and platforms and not (platforms & atlas_platform_scope):
            continue
        contextual_techniques.append((
            "atlas", technique_id, sorted(sources),
            atlas_catalog, technique_data,
        ))

    contextual_techniques.sort(key=lambda item: (-len(item[2]), item[0], item[1]))
    profile_technique_count = len(contextual_techniques)
    omitted_profile_techniques = max(0, profile_technique_count - 30)
    selected_platforms = set(profile.get("platforms", []))
    profile_catalog = catalog.get("profiles", {})
    profile_component = {
        "id": "selected-threat-profile",
        "name": "Assessment-wide threat profile review",
        "crown_jewel": False,
    }
    related_jewels = [item["name"] for item in crown_jewels]
    for catalog_kind, attack_id, sources, domain_catalog, technique in contextual_techniques[:30]:
        domain_label = {
            "attack_enterprise": "Enterprise",
            "attack_ics": "ICS",
            "attack_mobile": "Mobile",
            "atlas": "AI system",
        }.get(catalog_kind, catalog_kind)
        technique_label = technique.get("name") or attack_id
        framework_name = domain_catalog.get("framework", "MITRE ATT&CK")
        origin = "; ".join(sources[:5])
        target_text = ", ".join(related_jewels[:8]) or "the reviewed architecture"
        telemetry = list(dict.fromkeys(
            technique.get("data_sources", []) + technique.get("data_components", [])
        ))[:8]
        if not telemetry:
            telemetry = ["Endpoint process and network events", "Identity and application audit logs"]
        mitigation_ids = technique.get("mitigation_ids", [])
        mitigations = technique.get("mitigations", []) or mitigation_ids
        add(
            f"THV-PROFILE-{catalog_kind.upper()}-{attack_id.replace('.', '-')}",
            f"Review selected-profile {domain_label} technique {attack_id}",
            profile_component,
            [attack_id],
            f"{framework_name} {domain_label} associates the selected threat profile ({origin}) with {attack_id} {technique_label}. Review whether related activity is relevant to crown jewels: {target_text}. This association does not establish customer targeting or observed activity.",
            f"The analyst selected this {framework_name} {domain_label} profile. Validate applicability against the customer's actual architecture and telemetry.",
            [
                f"Do available events show behavior consistent with {attack_id} around the selected crown jewels?",
                "Which identity, process, network, or application records could confirm or refute the hypothesis?",
            ],
            telemetry,
            mitigations[:8],
            "P2",
            profile_sources=sources,
            related_assets=related_jewels[:20],
            technique_catalog=domain_catalog,
        )

    if not findings:
        # A selected crown jewel always produces at least one access hypothesis, but this guard
        # keeps the report understandable if the rule set changes later.
        add(
            "THV-BASELINE", "Validate access to the selected crown jewel", crown_jewels[0], ["T1078"],
            f"Review access to {crown_jewels[0]['name']} for activity outside its approved baseline.",
            "A crown jewel was selected; no more specific architecture trigger matched.",
            ["Which identities and services should access this component?", "What telemetry can prove that boundary?"],
            ["Identity logs", "Application audit logs", "Network flow logs"],
            ["Document expected access", "Alert on deviations", "Validate retention and analyst access"],
            "P2",
        )

    domain_profile_summary = {}
    used_catalog_digests = {}
    for catalog_kind, selection in selection_by_kind.items():
        domain_catalog = catalog_by_kind.get(catalog_kind, catalog if catalog_kind == enterprise_kind else {})
        entries = domain_catalog.get("profiles", {})
        domain_name = {
            "attack_enterprise": "Enterprise",
            "attack_ics": "ICS",
            "attack_mobile": "Mobile",
        }.get(catalog_kind, catalog_kind)
        has_selection = catalog_kind == enterprise_kind or any(
            selection.get(field) for field in ("groups", "software", "campaigns", "platforms")
        )
        if has_selection and domain_catalog.get("sha256"):
            used_catalog_digests[catalog_kind] = domain_catalog["sha256"]
        if catalog_kind != enterprise_kind and not has_selection:
            continue
        domain_profile_summary[catalog_kind] = {
            "name": domain_name,
            "groups": [
                {"id": object_id, "name": entries.get("groups", {}).get(object_id, {}).get("name", object_id)}
                for object_id in selection.get("groups", [])
            ],
            "software": [
                {"id": object_id, "name": entries.get("software", {}).get(object_id, {}).get("name", object_id)}
                for object_id in selection.get("software", [])
            ],
            "campaigns": [
                {"id": object_id, "name": entries.get("campaigns", {}).get(object_id, {}).get("name", object_id)}
                for object_id in selection.get("campaigns", [])
            ],
            "platforms": sorted(selection.get("platforms", [])),
            "catalog_sha256": selection.get("catalog_digest") or domain_catalog.get("sha256", ""),
            "technique_count": sum(1 for item in contextual_techniques if item[0] == catalog_kind),
        }
    atlas_selected = [
        {"id": technique_id, "name": atlas_catalog.get("techniques", {}).get(technique_id, {}).get("name", technique_id)}
        for technique_id in sorted(atlas_technique_sources)
        if technique_id in atlas_catalog.get("techniques", {})
    ]
    atlas_case_studies = [
        {"id": object_id, "name": atlas_profiles["case_studies"][object_id].get("name", object_id),
         "type": atlas_profiles["case_studies"][object_id].get("type", ""),
         "activity_purposes": atlas_profiles["case_studies"][object_id].get("activity_purposes", [])}
        for object_id in atlas_profile.get("case_studies", [])
        if object_id in atlas_profiles.get("case_studies", {})
    ]
    atlas_entities = [
        {"id": object_id, "name": atlas_profiles["entities"][object_id].get("name", object_id),
         "entity_type": atlas_profiles["entities"][object_id].get("entity_type", ""),
         "activity_purposes": atlas_profiles["entities"][object_id].get("activity_purposes", [])}
        for object_id in atlas_profile.get("entities", [])
        if object_id in atlas_profiles.get("entities", {})
    ]
    atlas_software = [
        {"id": object_id, "name": atlas_profiles["software"][object_id].get("name", object_id),
         "software_type": atlas_profiles["software"][object_id].get("software_type", "")}
        for object_id in atlas_profile.get("software", [])
        if object_id in atlas_profiles.get("software", {})
    ]
    if atlas_selected or atlas_case_studies or atlas_entities or atlas_software or atlas_profile.get("platforms"):
        domain_profile_summary["atlas"] = {
            "name": "ATLAS",
            "techniques": atlas_selected,
            "case_studies": atlas_case_studies,
            "entities": atlas_entities,
            "software": atlas_software,
            "platforms": sorted(atlas_profile.get("platforms", [])),
            "catalog_sha256": atlas_profile.get("catalog_digest") or atlas_catalog.get("sha256", ""),
            "content_version": atlas_catalog.get("content_version", ""),
            "technique_count": sum(1 for item in contextual_techniques if item[0] == "atlas"),
        }
        if atlas_catalog.get("sha256"):
            used_catalog_digests["atlas"] = atlas_catalog["sha256"]

    # CTID associations enrich ATT&CK references; they are never treated as evidence
    # that a customer has implemented a control or runs an affected product.
    ctid_nist = ctid_catalog.get("nist", {}).get("by_technique", {})
    ctid_kev_domains = ctid_catalog.get("kev", {}).get("by_domain", {})
    cisa_vulnerabilities = kev_catalog.get("vulnerabilities", {})
    for finding in findings:
        mapped_controls: dict[str, dict[str, Any]] = {}
        known_exploited: dict[str, dict[str, Any]] = {}
        for technique in finding.get("techniques", []):
            if technique.get("framework") != "MITRE ATT&CK":
                continue
            attack_id = technique.get("id", "")
            catalog_kind = technique.get("catalog_kind", "attack_enterprise")
            technique_controls = ctid_nist.get(attack_id, []) if catalog_kind == "attack_enterprise" else []
            technique_kev = (
                ctid_kev_domains.get("mobile", {}).get("by_technique", {}).get(attack_id, [])
                if catalog_kind == "attack_mobile" else
                ctid_kev_domains.get("enterprise", {}).get("by_technique", {}).get(attack_id, [])
                if catalog_kind == "attack_enterprise" else []
            )
            technique["ctid_nist_mappings"] = technique_controls[:40]
            technique["ctid_kev_mappings"] = technique_kev[:40]
            for mapping in technique_controls:
                control_id = mapping.get("control_id", "")
                if control_id:
                    mapped_controls.setdefault(control_id, mapping)
            for mapping in technique_kev:
                cve_id = mapping.get("cve_id", "")
                if not cve_id:
                    continue
                vulnerability = cisa_vulnerabilities.get(cve_id)
                known_exploited.setdefault(cve_id, {
                    **mapping,
                    "cisa_kev_listed": bool(vulnerability),
                    "cisa_catalog_checked": bool(kev_catalog.get("sha256")),
                    "cisa_record": vulnerability or {},
                })
        finding["ctid_nist_mappings"] = sorted(mapped_controls.values(), key=lambda item: item.get("control_id", ""))
        finding["known_exploited_vulnerabilities"] = sorted(
            known_exploited.values(), key=lambda item: (not item.get("cisa_kev_listed", False), item.get("cve_id", ""))
        )

    if ctid_catalog.get("sha256"):
        used_catalog_digests["ctid_mappings"] = ctid_catalog["sha256"]
    if kev_catalog.get("sha256"):
        used_catalog_digests["cisa_kev"] = kev_catalog["sha256"]

    sigma_rules_by_id = sigma_catalog.get("rules", {})
    sigma_by_technique = sigma_catalog.get("by_technique", {})
    sigma_was_used = False
    for finding in findings:
        selected_rules: dict[str, dict[str, Any]] = {}
        for technique in finding.get("techniques", []):
            if technique.get("framework") != "MITRE ATT&CK" or technique.get("catalog_kind") != "attack_enterprise":
                continue
            for rule_id in sigma_by_technique.get(technique.get("id", ""), []):
                rule = sigma_rules_by_id.get(rule_id)
                if rule:
                    selected = selected_rules.setdefault(rule_id, {**rule, "matched_technique_ids": []})
                    if technique.get("id", "") not in selected["matched_technique_ids"]:
                        selected["matched_technique_ids"].append(technique.get("id", ""))
        sigma_level_order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "informational": 4}
        ordered_rules = sorted(
            selected_rules.values(),
            key=lambda item: (sigma_level_order.get(item.get("level", "").lower(), 5), item.get("title", "").lower(), item.get("id", "")),
        )
        finding["sigma_rule_count"] = len(ordered_rules)
        finding["sigma_rules_omitted"] = max(0, len(ordered_rules) - 8)
        finding["sigma_rules"] = ordered_rules[:8]
        if ordered_rules:
            sigma_was_used = True

    if sigma_was_used and sigma_catalog.get("sha256"):
        used_catalog_digests["sigma"] = sigma_catalog["sha256"]
    catalog_versions = {
        catalog_kind: {
            "domain": catalog_by_kind[catalog_kind].get("domain", catalog_kind),
            "framework": catalog_by_kind[catalog_kind].get("framework", "MITRE ATT&CK"),
            "sha256": digest,
            "retrieved_at": catalog_by_kind[catalog_kind].get("retrieved_at", ""),
            "source_url": catalog_by_kind[catalog_kind].get("source_url", ""),
            "content_version": catalog_by_kind[catalog_kind].get("content_version", ""),
        }
        for catalog_kind, digest in used_catalog_digests.items()
        if catalog_kind in catalog_by_kind
    }
    if ctid_catalog.get("sha256"):
        catalog_versions["ctid_mappings"] = {
            "domain": f"CTID mappings for ATT&CK {ctid_catalog.get('attack_version', '')}",
            "framework": "CTID Mappings Explorer",
            "content_version": ctid_catalog.get("attack_version", ""),
            "sha256": ctid_catalog["sha256"],
            "retrieved_at": ctid_catalog.get("retrieved_at", ""),
            "source_url": ctid_catalog.get("repository", ""),
            "source_urls": ctid_catalog.get("source_urls", {}),
        }
    if kev_catalog.get("sha256"):
        catalog_versions["cisa_kev"] = {
            "domain": f"Catalog {kev_catalog.get('catalog_version', '')}",
            "framework": "CISA Known Exploited Vulnerabilities",
            "content_version": kev_catalog.get("catalog_version", ""),
            "sha256": kev_catalog["sha256"],
            "retrieved_at": kev_catalog.get("retrieved_at", ""),
            "source_url": kev_catalog.get("source_url", ""),
        }
    if sigma_was_used and sigma_catalog.get("sha256"):
        catalog_versions["sigma"] = {
            "domain": f"{sigma_catalog.get('rule_count', 0)} ATT&CK-tagged rules",
            "framework": "SigmaHQ",
            "content_version": f"commit {sigma_catalog.get('commit', '')}",
            "sha256": sigma_catalog["sha256"],
            "retrieved_at": sigma_catalog.get("retrieved_at", ""),
            "source_url": sigma_catalog.get("source_url", ""),
            "license_url": sigma_catalog.get("license_url", ""),
        }

    return {
        "project_name": project_name,
        "business_context": business_context[:4000],
        "created_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "catalog_retrieved_at": catalog.get("retrieved_at", ""),
        "catalog_sha256": catalog.get("sha256", ""),
        "catalog_digests": used_catalog_digests,
        "catalog_versions": catalog_versions,
        "source_url": catalog.get("source_url", ""),
        "threat_profile": {
            "groups": [
                {"id": item_id, "name": profile_catalog.get("groups", {}).get(item_id, {}).get("name", item_id)}
                for item_id in profile.get("groups", [])
            ],
            "software": [
                {"id": item_id, "name": profile_catalog.get("software", {}).get(item_id, {}).get("name", item_id)}
                for item_id in profile.get("software", [])
            ],
            "campaigns": [
                {"id": item_id, "name": profile_catalog.get("campaigns", {}).get(item_id, {}).get("name", item_id)}
                for item_id in profile.get("campaigns", [])
            ],
            "platforms": sorted(selected_platforms),
            "notes": str(profile.get("notes", ""))[:2000],
            "catalog_sha256": profile.get("catalog_digest") or catalog.get("sha256", ""),
            "technique_count": profile_technique_count,
            "omitted_techniques": omitted_profile_techniques,
            "domains": domain_profile_summary,
            "atlas_techniques": atlas_selected,
            "atlas_case_studies": atlas_case_studies,
            "atlas_entities": atlas_entities,
            "atlas_software": atlas_software,
        },
        "scope_statement": "Architecture-guided hunt hypotheses. No endpoint, SIEM, cloud, or customer telemetry was queried.",
        "crown_jewels": [item["name"] for item in crown_jewels],
        "findings": findings,
    }
