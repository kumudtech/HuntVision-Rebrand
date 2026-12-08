from __future__ import annotations

from io import BytesIO
from typing import Any
from xml.etree import ElementTree as ET

from openpyxl import Workbook, load_workbook
from openpyxl.chart import RadarChart, Reference
from openpyxl.styles import Alignment, Border, Font, PatternFill, Side
from openpyxl.worksheet.datavalidation import DataValidation
from openpyxl.utils import get_column_letter
from pptx import Presentation
from pptx.dml.color import RGBColor
from pptx.enum.shapes import MSO_SHAPE
from pptx.util import Inches, Pt

from app.coverage import CONTROL_REVIEW_STATUSES, mapped_control_review
from app.hunt_planning import POSTURE_STATUSES
from app.telemetry import TELEMETRY_STATUSES, telemetry_checklist, telemetry_counts

NOTICE = "MITRE ATT&CK® data: © 2026 The MITRE Corporation. Reproduced under the MITRE ATT&CK Terms of Use: https://attack.mitre.org/resources/terms-of-use/. MITRE ATLAS data: © 2021–2026 The MITRE Corporation, licensed under Apache-2.0: https://github.com/mitre-atlas/atlas-data/blob/main/LICENSE. CTID Mappings Explorer data is from the Center for Threat-Informed Defense under Apache-2.0: https://github.com/center-for-threat-informed-defense/mappings-explorer/blob/main/LICENSE.txt. CISA KEV and NIST OSCAL catalog data are dedicated worldwide under CC0 1.0; acknowledge CISA and the National Institute of Standards and Technology as source organizations: https://github.com/cisagov/kev-data/blob/develop/LICENSE and https://github.com/usnistgov/oscal-content/blob/main/LICENSE.md. SigmaHQ rules are reproduced under Detection Rule License 1.1; rule authors are identified with each rule: https://github.com/SigmaHQ/Detection-Rule-License/blob/main/LICENSE.Detection.Rules.md. CSA MAESTRO layer reference: https://cloudsecurityalliance.org/blog/2025/02/06/agentic-ai-threat-modeling-framework-maestro. CSA cloud threat-modeling card method reference: https://cloudsecurityalliance.org/blog/2025/11/20/it-s-time-to-make-cloud-threat-modeling-continuous. HuntVision uses original prompts and does not include or reproduce the CSA Cloud Controls Matrix catalog; customer-entered control references are not validated. HuntVision is independent and is not endorsed by MITRE, CTID, CISA, DHS, NIST, CSA, or SigmaHQ."


def build_dfd_export(architecture: dict, threat_model: dict | None = None) -> bytes:
    components = architecture.get("components", [])
    flows = architecture.get("flows", [])
    threat_ids_by_element: dict[str, list[str]] = {}
    for event in (threat_model or {}).get("events", []):
        for element_id in event.get("element_ids", []):
            threat_ids_by_element.setdefault(element_id, []).append(str(event.get("id", "")))

    mxfile = ET.Element("mxfile", {"host": "app.diagrams.net", "agent": "HuntVision"})
    diagram = ET.SubElement(mxfile, "diagram", {"id": "huntvision-dfd", "name": "Reviewed DFD and Threat IDs"})
    model = ET.SubElement(diagram, "mxGraphModel", {
        "dx": "1200", "dy": "800", "grid": "1", "gridSize": "10", "guides": "1",
        "tooltips": "1", "connect": "1", "arrows": "1", "fold": "1", "page": "1",
        "pageScale": "1", "pageWidth": "1200", "pageHeight": "900", "math": "0", "shadow": "0",
    })
    root = ET.SubElement(model, "root")
    ET.SubElement(root, "mxCell", {"id": "0"})
    ET.SubElement(root, "mxCell", {"id": "1", "parent": "0"})

    mx_ids = {component.get("id"): f"component-{index + 1}" for index, component in enumerate(components)}
    for index, component in enumerate(components):
        component_id = str(component.get("id", ""))
        kind = _excel_value(component.get("kind") or "Component")
        label_lines = [str(component.get("name", "Unnamed component")), str(kind)]
        if component.get("trust_zone"):
            label_lines.append(f"Trust zone: {component['trust_zone']}")
        if component.get("cloud_provider"):
            label_lines.append(f"Provider: {component['cloud_provider']}")
        if component.get("cloud_service_model"):
            label_lines.append(f"Service model: {component['cloud_service_model']}")
        if component.get("data_sensitivity") and str(component.get("data_sensitivity")).casefold() != "unknown":
            label_lines.append(f"Data sensitivity: {component['data_sensitivity']}")
        if component.get("internet_exposed"):
            label_lines.append("Internet exposed")
        if component.get("crown_jewel"):
            label_lines.append("CROWN JEWEL")
        related_threats = sorted(set(threat_ids_by_element.get(component_id, [])))
        if related_threats:
            label_lines.append("Threat IDs: " + ", ".join(related_threats[:8]))
            if len(related_threats) > 8:
                label_lines.append(f"+ {len(related_threats) - 8} more")
        label = "\n".join(label_lines)
        style = "rounded=1;whiteSpace=wrap;html=0;align=center;verticalAlign=middle;fillColor=#DAE8FC;strokeColor=#6C8EBF;"
        if any(word in str(kind).lower() for word in ("database", "storage", "repository")):
            style = "shape=cylinder;whiteSpace=wrap;html=0;boundedLbl=1;fillColor=#DAE8FC;strokeColor=#6C8EBF;"
        if component.get("crown_jewel"):
            style = style.replace("strokeColor=#6C8EBF", "strokeColor=#B85450;strokeWidth=2")
        cell = ET.SubElement(root, "mxCell", {
            "id": mx_ids[component.get("id")], "value": label, "style": style,
            "vertex": "1", "parent": "1",
        })
        x = 50 + (index % 4) * 285
        y = 50 + (index // 4) * 180
        ET.SubElement(cell, "mxGeometry", {
            "x": str(x), "y": str(y), "width": "230", "height": "120", "as": "geometry",
        })

    for index, flow in enumerate(flows):
        source = mx_ids.get(flow.get("source"))
        target = mx_ids.get(flow.get("target"))
        if not source or not target:
            continue
        label_parts = [str(flow.get("label") or "")]
        context_parts = [
            value for value in (
                flow.get("purpose"), flow.get("data_type"), flow.get("data_sensitivity"), flow.get("protocol"),
                flow.get("transport_protection"), flow.get("authentication"),
                "crosses trust boundary" if flow.get("crosses_trust_boundary") else "",
            ) if value and str(value).casefold() not in {"unknown", "not specified"}
        ]
        if context_parts:
            label_parts.append(" · ".join(str(value) for value in context_parts))
        label = "\n".join(part for part in label_parts if part)
        edge_style = "edgeStyle=orthogonalEdgeStyle;rounded=0;orthogonalLoop=1;jettySize=auto;html=0;endArrow=block;endFill=1;"
        if flow.get("crosses_trust_boundary"):
            edge_style += "strokeColor=#D69E32;strokeWidth=2;"
        ET.SubElement(root, "mxCell", {
            "id": f"flow-{index + 1}", "value": label,
            "style": edge_style,
            "edge": "1", "parent": "1", "source": source, "target": target,
        }).append(ET.Element("mxGeometry", {"relative": "1", "as": "geometry"}))

    return ET.tostring(mxfile, encoding="utf-8", xml_declaration=True)


def _excel_value(value: Any) -> Any:
    if value is None:
        return ""
    if isinstance(value, (int, float, bool)):
        return value
    text = str(value)
    if text.startswith(("=", "+", "-", "@")):
        return "'" + text
    return text


def _cloud_threat_cards(event: dict, components_by_id: dict[str, dict]) -> dict[str, Any]:
    saved = event.get("csa_cards") if isinstance(event.get("csa_cards"), dict) else {}
    component = components_by_id.get(event.get("component_id"), {})
    if not component:
        element_ids = event.get("element_ids") if isinstance(event.get("element_ids"), list) else []
        component = next((components_by_id[item_id] for item_id in element_ids if item_id in components_by_id), {})
    flow = event.get("flow_context") if isinstance(event.get("flow_context"), dict) else {}
    asset = saved.get("asset") if isinstance(saved.get("asset"), dict) else {}
    impact = f"Potential technical impact: {event.get('security_property', '')}. Business impact not provided; review with the system owner."
    return {
        "threat": saved.get("threat", event.get("scenario", "")),
        "vulnerability": saved.get("vulnerability", "Unconfirmed condition to validate: " + str(event.get("architecture_basis", ""))),
        "asset": {
            "name": asset.get("name", event.get("related_crown_jewel") or event.get("element_name", "")),
            "component": asset.get("component", component.get("name", "")),
            "crown_jewel": asset.get("crown_jewel", bool(event.get("related_crown_jewel") or component.get("crown_jewel"))),
            "data_sensitivity": asset.get("data_sensitivity", component.get("data_sensitivity") or flow.get("data_sensitivity", "Unknown")),
            "trust_zone": asset.get("trust_zone", component.get("trust_zone", "Unknown")),
            "cloud_provider": asset.get("cloud_provider", component.get("cloud_provider", "Not specified")),
            "cloud_service_model": asset.get("cloud_service_model", component.get("cloud_service_model", "Not specified")),
        },
        "impact": saved.get("impact", impact),
        "existing_controls": saved.get("existing_controls", component.get("existing_controls", "")),
        "control_references": saved.get("control_references", ""),
        "suggested_controls": saved.get("suggested_controls", event.get("suggested_controls", [])),
    }


def build_workbook(project: dict, findings: dict, architecture: dict) -> bytes:
    wb = Workbook()
    overview = wb.active
    overview.title = "Executive Summary"
    navy = "102238"
    teal = "13B8A6"
    pale = "E8F4F4"
    white = "FFFFFF"
    thin = Side(style="thin", color="D6E0EA")

    overview.append(["HuntVision | Architecture-guided hunt plan"])
    overview.append(["Assessment", _excel_value(project["name"])])
    overview.append(["Customer", _excel_value(project["tenant_name"])])
    overview.append(["Created", _excel_value(findings["created_at"])])
    overview.append(["Scope", _excel_value(findings["scope_statement"])])
    overview.append(["Crown jewels", _excel_value(", ".join(findings["crown_jewels"]))])
    overview.append(["Finding count", len(findings["findings"])])
    overview.append(["Sigma rule references", sum(len(item.get("sigma_rules", [])) for item in findings.get("findings", []))])
    overview.append(["ATT&CK catalog SHA-256", _excel_value(findings.get("catalog_sha256"))])
    overview.append(["ATT&CK catalog retrieved", _excel_value(findings.get("catalog_retrieved_at") or "Not synced")])
    for catalog_kind, version in sorted(findings.get("catalog_versions", {}).items()):
        framework = version.get("framework", "MITRE ATT&CK")
        version_label = f"{framework} {version.get('content_version')}".strip()
        overview.append([f"{version_label} snapshot SHA-256", _excel_value(version.get("sha256"))])
        overview.append([f"{version_label} retrieved", _excel_value(version.get("retrieved_at"))])
    profile = findings.get("threat_profile", {})
    hunt_workspace = project.get("hunt_workspace") if isinstance(project.get("hunt_workspace"), dict) else {}
    threat_model = project.get("threat_model") or {}
    control_assessment = project.get("control_assessment") or {}
    nist_catalog = project.get("nist_catalog") or {}
    overview.append(["Selected profile techniques", profile.get("technique_count", 0)])
    overview.append(["Profile techniques omitted by report limit", profile.get("omitted_techniques", 0)])
    if hunt_workspace:
        workspace_counts = hunt_workspace.get("counts", {})
        overview.append(["War Room techniques in scope", workspace_counts.get("techniques", 0)])
        overview.append(["War Room mitigation references", workspace_counts.get("mitigations", 0)])
        overview.append(["War Room detection references", workspace_counts.get("detections", 0)])
        overview.append(["War Room NIST controls mapped", workspace_counts.get("nist_controls", 0)])
        overview.append(["War Room mapped CVEs", workspace_counts.get("kev_cves", 0)])
        overview.append(["War Room customer-reported coverage", f'{workspace_counts.get("coverage_percent", 0)}%'])
    overview.append(["STRIDE-LM candidates", threat_model.get("event_count", 0)])
    overview.append(["Threat-model entries omitted", threat_model.get("omitted_events", 0)])
    overview.append(["Cloud threat card reviews", len(threat_model.get("events", []))])
    overview.append(["MAESTRO review prompts", len(threat_model.get("maestro_events", []))])
    overview.append(["MAESTRO prompts omitted", threat_model.get("maestro_omitted_events", 0)])
    if control_assessment.get("catalog_digest"):
        nist_reviews = control_assessment.get("controls", {})
        nist_status_counts = {key: 0 for key in ("not_implemented", "planned", "partially_implemented", "implemented", "not_applicable")}
        for review in nist_reviews.values():
            if isinstance(review, dict) and review.get("status") in nist_status_counts:
                nist_status_counts[review["status"]] += 1
        overview.append(["NIST SP 800-53 version", control_assessment.get("catalog_version", "")])
        overview.append(["NIST catalog snapshot SHA-256", control_assessment.get("catalog_digest", "")])
        overview.append(["NIST controls reviewed", sum(nist_status_counts.values())])
        overview.append(["NIST controls implemented", nist_status_counts["implemented"]])
        overview.append(["NIST controls partially implemented", nist_status_counts["partially_implemented"]])
        overview.append(["NIST control review saved", control_assessment.get("reviewed_at", "")])
    extraction = architecture.get("extraction", {})
    if extraction.get("method") == "local_ocr":
        overview.append(["Diagram extraction", f"Local English OCR suggestions from {extraction.get('source_format', 'visual upload').upper()}; analyst review required."])
    overview.append(["Reference data notices", NOTICE])

    sheets: list[tuple[str, list[str], list[list[Any]]]] = []
    sheets.append(("Architecture", ["ID", "Component", "Type", "Trust zone", "Internet exposed", "Authentication", "Data sensitivity", "Crown jewel", "Cloud provider / environment", "Cloud service model", "Business impact if compromised", "Existing controls or evidence", "Details"], [
        [c.get("id"), c.get("name"), c.get("kind"), c.get("trust_zone"), c.get("internet_exposed"),
         c.get("authentication"), c.get("data_sensitivity"), c.get("crown_jewel"), c.get("cloud_provider"),
         c.get("cloud_service_model"), c.get("business_impact"), c.get("existing_controls"), c.get("details")]
        for c in architecture.get("components", [])
    ]))
    sheets.append(("Connections", ["ID", "Source component", "Target component", "Label", "Purpose", "Data type", "Data sensitivity", "Protocol", "Transport protection", "Authentication", "Crosses trust boundary"], [
        [f.get("id"), next((c["name"] for c in architecture["components"] if c["id"] == f["source"]), f["source"]),
         next((c["name"] for c in architecture["components"] if c["id"] == f["target"]), f["target"]),
         f.get("label"), f.get("purpose"), f.get("data_type"), f.get("data_sensitivity", "Unknown"),
         f.get("protocol"), f.get("transport_protection", "Unknown"), f.get("authentication"),
         f.get("crosses_trust_boundary", False)]
        for f in architecture.get("flows", [])
    ]))
    profile_rows = []
    for kind, label in (("groups", "Threat group"), ("software", "Software"), ("campaigns", "Campaign")):
        for item in profile.get(kind, []):
            profile_rows.append([label, item.get("id"), item.get("name")])
    for platform in profile.get("platforms", []):
        profile_rows.append(["Platform scope", "", platform])
    for catalog_kind, domain_profile in profile.get("domains", {}).items():
        if catalog_kind == "attack_enterprise":
            continue
        domain_name = domain_profile.get("name", catalog_kind)
        for kind, label in (("groups", "Threat group"), ("software", "Software"), ("campaigns", "Campaign")):
            for item in domain_profile.get(kind, []):
                profile_rows.append([f"{domain_name} {label}", item.get("id"), item.get("name")])
        for platform in domain_profile.get("platforms", []):
            profile_rows.append([f"{domain_name} platform", "", platform])
        if domain_profile.get("catalog_sha256"):
            profile_rows.append([f"{domain_name} catalog SHA-256", "", domain_profile["catalog_sha256"]])
    for item in profile.get("atlas_techniques", []):
        profile_rows.append(["MITRE ATLAS technique", item.get("id"), item.get("name")])
    for item in profile.get("atlas_case_studies", []):
        activity = ", ".join(item.get("activity_purposes", []))
        profile_rows.append([f"ATLAS case study · {item.get('type', '')} {activity}".strip(), item.get("id"), item.get("name")])
    for item in profile.get("atlas_entities", []):
        activity = ", ".join(item.get("activity_purposes", []))
        profile_rows.append([f"ATLAS entity · {item.get('entity_type', '')} {activity}".strip(), item.get("id"), item.get("name")])
    for item in profile.get("atlas_software", []):
        profile_rows.append([f"ATLAS software · {item.get('software_type', '')}".strip(), item.get("id"), item.get("name")])
    atlas_summary = profile.get("domains", {}).get("atlas", {})
    for platform in atlas_summary.get("platforms", []):
        profile_rows.append(["ATLAS AI-system type", "", platform])
    if atlas_summary.get("catalog_sha256"):
        profile_rows.append([f"ATLAS {atlas_summary.get('content_version', '')} catalog SHA-256".strip(), "", atlas_summary["catalog_sha256"]])
    if profile.get("notes"):
        profile_rows.append(["Analyst notes", "", profile["notes"]])
    if not profile_rows:
        profile_rows.append(["Profile", "", "No explicit ATT&CK adversary profile selected; architecture rules were applied."])
    sheets.append(("Threat Profile", ["Selection type", "Framework record ID", "Selected value"], profile_rows))
    threat_rows = []
    for event in threat_model.get("events", []):
        threat_rows.append([
            event.get("id"), event.get("category"), event.get("category_name"), event.get("security_property"),
            event.get("priority"), event.get("status"), event.get("element_name"),
            event.get("related_crown_jewel"), event.get("scenario"), event.get("architecture_basis"),
            "\n".join(f"{item.get('id')} {item.get('name')}" for item in event.get("techniques", [])),
            "\n".join(event.get("suggested_controls", [])), event.get("analyst_notes"),
            "; ".join(f"{key}: {value}" for key, value in event.get("flow_context", {}).items()),
        ])
    if not threat_rows:
        threat_rows.append(["", "", "Not generated", "", "", "", "", "", "No STRIDE-LM threat register has been generated for this assessment.", "", "", "", "", ""])
    sheets.append(("Threat Register", ["Threat ID", "Category", "Threat type", "Security property", "Priority", "Analyst status", "Element", "Related crown jewel", "Candidate scenario", "Architecture basis and assumptions", "ATT&CK references", "Suggested safeguards", "Analyst notes", "Reviewed flow context"], threat_rows))
    components_by_id = {item.get("id"): item for item in architecture.get("components", []) if item.get("id")}
    cloud_card_rows = []
    for event in threat_model.get("events", []):
        cards = _cloud_threat_cards(event, components_by_id)
        asset = cards.get("asset", {})
        cloud_card_rows.append([
            event.get("id"), event.get("status"), event.get("priority"), event.get("element_name"),
            cards.get("threat"), cards.get("vulnerability"), asset.get("name"), asset.get("component"),
            asset.get("crown_jewel"), asset.get("data_sensitivity"), asset.get("trust_zone"),
            asset.get("cloud_provider"), asset.get("cloud_service_model"), cards.get("impact"),
            cards.get("existing_controls"), cards.get("control_references"),
            "\n".join(str(item) for item in cards.get("suggested_controls", [])), event.get("analyst_notes"),
        ])
    if not cloud_card_rows:
        cloud_card_rows.append(["", "", "", "", "No STRIDE-LM card review has been generated."] + [""] * 13)
    sheets.append(("Cloud Threat Cards", ["Threat ID", "Analyst status", "Priority", "Architecture element", "Threat card", "Vulnerability card · unconfirmed", "Asset", "Component", "Crown jewel", "Data sensitivity", "Trust zone", "Cloud provider", "Cloud service model", "Impact card · analyst estimate", "Existing controls / evidence", "Customer-entered control references · unvalidated", "Suggested safeguards", "Analyst notes"], cloud_card_rows))
    maestro_rows = [[
        event.get("id"), event.get("layer_code"), event.get("category_name"), event.get("priority"),
        event.get("status"), event.get("element_name"), event.get("related_crown_jewel"),
        event.get("scenario"), event.get("architecture_basis"), ", ".join(event.get("flow_ids", [])),
        "\n".join(event.get("suggested_controls", [])), event.get("analyst_notes"),
    ] for event in threat_model.get("maestro_events", [])]
    if maestro_rows:
        sheets.append(("MAESTRO Review", ["Prompt ID", "Layer", "Layer name", "Priority", "Analyst status", "Component or flow", "Related crown jewel", "Review prompt", "Architecture basis", "Related flow IDs", "Suggested safeguards", "Analyst notes"], maestro_rows))
    simulation_rows = []
    for simulation in threat_model.get("illustrative_simulations", []):
        for step in simulation.get("steps", []):
            simulation_rows.append([
                simulation.get("id"), simulation.get("entry_component"), simulation.get("crown_jewel"),
                simulation.get("status"), step.get("sequence"), step.get("flow_id"), step.get("source"),
                step.get("target"), step.get("label"), step.get("data_type"), step.get("data_sensitivity"),
                step.get("protocol"), step.get("transport_protection"), step.get("authentication"),
                step.get("crosses_trust_boundary"), "; ".join(step.get("attention", [])),
                simulation.get("analyst_notes"), simulation.get("assumptions"),
            ])
    if simulation_rows:
        sheets.append(("Illustrative Paths", ["Path ID", "Entry component", "Crown jewel", "Analyst status", "Step", "Flow ID", "Source", "Destination", "Flow label", "Data type", "Sensitivity", "Protocol", "Transport protection", "Authentication", "Trust boundary marked", "Review flags", "Analyst notes", "Simulation limits"], simulation_rows))
    if nist_catalog.get("controls"):
        review_rows = []
        recorded_reviews = control_assessment.get("controls", {})
        family_stats: dict[tuple[str, str], dict[str, int]] = {}
        family_status_keys = (
            "not_assessed", "not_implemented", "planned", "partially_implemented",
            "implemented", "not_applicable",
        )
        for control_id, control in sorted(nist_catalog["controls"].items()):
            if control.get("status") != "active":
                continue
            review = recorded_reviews.get(control_id, {})
            state = review.get("status", "not_assessed") if isinstance(review, dict) else "not_assessed"
            if state not in family_status_keys:
                state = "not_assessed"
            family_key = (str(control.get("family_id") or ""), str(control.get("family_name") or "Unassigned"))
            stats = family_stats.setdefault(family_key, {key: 0 for key in ("total", *family_status_keys)})
            stats["total"] += 1
            stats[state] += 1
            review_rows.append([
                control_id, control.get("family_id"), control.get("family_name"), control.get("title"),
                "Enhancement" if control.get("is_enhancement") else "Control", control.get("parent_id"),
                CONTROL_REVIEW_STATUSES.get(state, "Not assessed"), "",
                review.get("notes", "") if isinstance(review, dict) else "", control.get("statement", ""),
            ])
        sheets.append(("NIST Control Review", ["Control ID", "Family ID", "Family", "Control title", "Record type", "Parent control", "Current customer-reported state", "Target state · complete during review", "Observations / recommendations", "NIST control statement"], review_rows))
        family_rows = []
        for (family_id, family_name), stats in sorted(family_stats.items()):
            assessed_applicable = sum(stats[key] for key in ("not_implemented", "planned", "partially_implemented", "implemented"))
            family_rows.append([
                family_id, family_name, stats["total"],
                sum(stats[key] for key in family_status_keys if key != "not_assessed"),
                stats["not_assessed"], stats["not_implemented"], stats["planned"],
                stats["partially_implemented"], stats["implemented"], stats["not_applicable"],
                round(stats["implemented"] * 100 / assessed_applicable, 1) if assessed_applicable else "",
            ])
        sheets.append(("NIST Family Summary", ["Family ID", "Control family", "Active controls + enhancements", "Reviewed incl. N/A", "Not assessed", "Not implemented", "Planned", "Partially implemented", "Implemented", "Not applicable", "Implemented % of assessed applicable"], family_rows))
    hunt_rows = []
    technique_rows = []
    telemetry_rows = []
    sigma_rows = []
    control_mapping_rows = []
    kev_rows = []
    for finding in findings.get("findings", []):
        techniques = finding.get("techniques", [])
        hunt_rows.append([
            finding.get("id"), finding.get("priority"), finding.get("title"), finding.get("component_name"),
            finding.get("crown_jewel"), finding.get("hypothesis"), finding.get("architecture_basis"),
            "\n".join(finding.get("hunt_questions", [])), finding.get("validation_status"),
            "\n".join(finding.get("defensive_actions", [])),
            "\n".join(finding.get("selected_profile_sources", [])),
            "\n".join(finding.get("related_crown_jewels", [])),
            ", ".join(item.get("id", "") for item in finding.get("reviewed_flow_context", [])),
            "\n".join(
                f"{item.get('source')} → {item.get('target')} | {item.get('data_type')} | {item.get('data_sensitivity')} | {item.get('protocol')} / {item.get('transport_protection')} | boundary={item.get('crosses_trust_boundary')}"
                for item in finding.get("reviewed_flow_context", [])
            ),
        ])
        for technique in techniques:
            technique_rows.append([
                finding.get("id"), technique.get("framework", "MITRE ATT&CK"), technique.get("domain", "enterprise-attack"),
                technique.get("id"), technique.get("name"), technique.get("url"),
                technique.get("attack_reference", {}).get("id", "") if isinstance(technique.get("attack_reference"), dict) else "",
                ", ".join(technique.get("tactics", [])), technique.get("maturity", ""), ", ".join(technique.get("platforms", [])),
                "\n".join(technique.get("mitigations", [])) or "\n".join(technique.get("mitigation_ids", [])),
                "\n".join(technique.get("data_sources", [])),
                "\n".join(technique.get("data_components", [])),
                ", ".join(technique.get("case_study_ids", [])),
                "\n".join(finding.get("selected_profile_sources", [])),
            ])
        for source in finding.get("telemetry", []):
            telemetry_rows.append([finding.get("id"), finding.get("component_name"), source, finding.get("title")])
        for mapping in finding.get("ctid_nist_mappings", []):
            control_mapping_rows.append([
                finding.get("id"), mapping.get("control_id"), mapping.get("control_name"),
                mapping.get("family_id"), mapping.get("technique_id"), mapping.get("technique_name"),
                mapping.get("status"), mapping.get("note"), "\n".join(mapping.get("references", [])),
                "Association only; verify whether this control applies and is implemented.",
            ])
        for mapping in finding.get("known_exploited_vulnerabilities", []):
            record = mapping.get("cisa_record", {})
            kev_rows.append([
                finding.get("id"), finding.get("component_name"), mapping.get("cve_id"),
                "Yes" if mapping.get("cisa_kev_listed") else "No" if mapping.get("cisa_catalog_checked") else "Not checked",
                record.get("vendor_project", ""), record.get("product", ""), record.get("name", ""),
                mapping.get("technique_id"), mapping.get("technique_name"), mapping.get("role"),
                record.get("date_added", ""), record.get("known_ransomware_campaign_use", ""),
                record.get("required_action", ""), record.get("nvd_url", f"https://nvd.nist.gov/vuln/detail/{mapping.get('cve_id', '')}"),
                "Reference association only; affected product presence and exposure have not been assessed.",
            ])
        for rule in finding.get("sigma_rules", []):
            sigma_rows.append([
                finding.get("id"), finding.get("component_name"), ", ".join(rule.get("matched_technique_ids", [])),
                rule.get("id"), rule.get("title"), rule.get("author"), rule.get("level"), rule.get("status"),
                rule.get("rule_type"), ", ".join(f"{key}={value}" for key, value in rule.get("logsource", {}).items()),
                rule.get("license"), rule.get("source_url"),
                "Reference only. Not executed against customer telemetry; validate author, source, log coverage, and false positives.",
            ])
    sheets.append(("Hunt Hypotheses", ["Finding ID", "Priority", "Hypothesis", "Component", "Crown jewel", "Scenario", "Architecture basis", "Questions to investigate", "Validation status", "Defensive actions", "Selected profile sources", "Related crown jewels", "Related flow IDs", "Reviewed flow security context"], hunt_rows))
    sheets.append(("Framework References", ["Finding ID", "Framework", "Domain", "Technique ID", "Technique name", "Reference", "Related ATT&CK ID", "Tactics", "Maturity", "Platforms", "Mitigations", "ATT&CK data sources", "ATT&CK data components", "ATLAS case studies", "Selected profile sources"], technique_rows))
    sheets.append(("CTID Control Mappings", ["Finding ID", "NIST Control ID", "Control name", "Family", "ATT&CK technique ID", "Technique name", "Mapping status", "CTID note", "CTID references", "Interpretation limit"], control_mapping_rows))
    mapped_controls = mapped_control_review(findings, control_assessment, nist_catalog)
    if mapped_controls:
        sheets.append(("Mapped Control Review", [
            "Control ID", "Control title", "Customer reported state", "Review note recorded",
            "Related hypothesis IDs", "NIST review catalog SHA-256",
        ], [
            [row["id"], row["title"], row["label"], "Yes" if row["has_note"] else "No",
             ", ".join(row["hypotheses"]), nist_catalog.get("sha256", "")]
            for row in mapped_controls
        ]))
    sheets.append(("Known Exploited CVEs", ["Finding ID", "Architecture component context", "CVE", "In pinned CISA KEV snapshot", "Vendor", "Product", "CISA vulnerability name", "ATT&CK technique ID", "Technique name", "CTID mapping role", "CISA date added", "Known ransomware use", "CISA required action", "NVD record", "Interpretation limit"], kev_rows))
    if sigma_rows:
        sheets.append(("Sigma Rule References", ["Finding ID", "Architecture component context", "Mapped ATT&CK technique IDs", "Sigma rule ID", "Rule title", "Author attribution", "Rule level", "Rule status", "Rule category", "Log source", "Rule license", "Rule source permalink", "Interpretation limit"], sigma_rows))
    sheets.append(("Telemetry Plan", ["Finding ID", "Component", "Data source to collect", "Why it matters"], telemetry_rows))
    evidence_rows = telemetry_checklist(findings, project.get("telemetry_reviews"))
    if evidence_rows:
        sheets.append(("Telemetry Evidence", [
            "Suggested source", "Related hypothesis IDs", "Reported availability", "Evidence owner",
            "Evidence reference or follow-up", "Last saved (UTC)",
        ], [
            [row["source"], ", ".join(row["hypotheses"]), row["label"], row["owner"],
             row["notes"], row["reviewed_at"]]
            for row in evidence_rows
        ]))
    if hunt_workspace:
        status_labels = hunt_workspace.get("posture_statuses", {})
        matrix_rows = []
        for group in hunt_workspace.get("matrix_groups", []):
            for technique in group.get("techniques", []):
                if not technique.get("in_scope"):
                    continue
                matrix_rows.append([
                    technique.get("framework"), technique.get("domain"), group.get("tactic"),
                    technique.get("id"), technique.get("name"), technique.get("in_scope"),
                    "\n".join(technique.get("selected_by", [])),
                    ", ".join(technique.get("finding_ids", [])),
                    technique.get("coverage_score", 0),
                    "Customer-reported reference posture; this does not indicate observed adversary activity.",
                ])
        sheets.append(("War Room Matrix", ["Framework", "Domain", "Tactic", "Technique ID", "Technique", "In scope", "Profile links", "Architecture hypotheses", "Posture score · 0–4", "Interpretation limit"], matrix_rows))
        mitigation_rows = [[
            row.get("domain"), row.get("id"), row.get("name"), status_labels.get(row.get("status"), row.get("status")),
            ", ".join(row.get("technique_ids", [])), row.get("url"),
            "Customer-reported review; no evidence was independently checked.",
        ] for row in hunt_workspace.get("mitigations", [])]
        sheets.append(("Mitigation Review", ["Domain", "Mitigation ID", "Mitigation", "Customer-reported status", "Related techniques", "Source", "Interpretation limit"], mitigation_rows))
        detection_rows = [[
            row.get("domain"), row.get("kind"), row.get("id"), row.get("name"),
            status_labels.get(row.get("status"), row.get("status")), ", ".join(row.get("technique_ids", [])),
            row.get("source"), row.get("url"), row.get("level", ""),
            "Reference only; HuntVision did not execute detections or inspect customer telemetry.",
        ] for row in hunt_workspace.get("detections", [])]
        sheets.append(("Detection Review", ["Domain", "Reference type", "Reference ID", "Detection reference", "Customer-reported status", "Related techniques", "Source / author", "Reference URL", "Rule level", "Interpretation limit"], detection_rows))
        sheets.append(("War Room NIST Mappings", ["Domain", "Control ID", "Control", "Family", "Mapping status", "Related techniques", "Mapping notes", "Source"], [[
            row.get("domain"), row.get("id"), row.get("title"), row.get("family_id"), row.get("status"),
            ", ".join(row.get("technique_ids", [])), "\n".join(row.get("notes", [])), row.get("url"),
        ] for row in hunt_workspace.get("nist_mappings", [])]))
        sheets.append(("War Room KEV Mappings", ["Domain", "CVE", "In CISA KEV snapshot", "Vendor", "Product", "Vulnerability", "Date added", "Due date", "Mapping role", "Related techniques", "Reference"], [[
            row.get("domain"), row.get("id"), "Yes" if row.get("is_kev") else "Mapping only", row.get("vendor"), row.get("product"),
            row.get("name"), row.get("date_added"), row.get("due_date"), row.get("mapping_role"),
            ", ".join(row.get("technique_ids", [])), row.get("url"),
        ] for row in hunt_workspace.get("kev_mappings", [])]))
        sheets.append(("War Room Telemetry", ["Domain", "Data component ID", "Data component / source", "Data sources", "Description", "Related techniques"], [[
            row.get("domain"), row.get("id"), row.get("name"), ", ".join(row.get("data_source_names", [])),
            row.get("description"), ", ".join(row.get("technique_ids", [])),
        ] for row in hunt_workspace.get("telemetry_components", [])]))
        if hunt_workspace.get("assets"):
            sheets.append(("ICS Asset References", ["Domain", "Asset ID", "Asset type", "Description", "Related techniques", "Reference"], [[
                row.get("domain"), row.get("id"), row.get("name"), row.get("description"),
                ", ".join(row.get("technique_ids", [])), row.get("url"),
            ] for row in hunt_workspace.get("assets", [])]))

    assumptions = [
        ["Input", project.get("source_name", "")],
        ["Method", "Deterministic rules applied to the analyst-reviewed architecture."],
        ["Limit", "The platform did not connect to or query customer telemetry; all findings are hypotheses."],
        ["Mapped control review", "Customer-reported states and the presence of a review note are assessment inputs. A CTID association does not establish applicability, control effectiveness, or telemetry coverage."],
        ["Control/CVE mappings", "CTID maps ATT&CK techniques to NIST controls and CVEs. CISA KEV membership is a public reference only. Neither source establishes customer control implementation, product presence, vulnerability, or exposure."],
        ["Sigma rules", "SigmaHQ rules are linked by their ATT&CK tags. Rule authors are credited per record. HuntVision does not execute the rules or compare them with customer logs; verify log-source coverage, query compatibility, and false positives."],
        ["Telemetry evidence", "Availability, owner and evidence references are analyst-entered for the current hunt plan. They describe collection readiness, not observed activity or confirmed detections."],
        ["Data handling", "The uploaded diagram bytes are discarded after parsing. The reviewed model and hunt plan are encrypted at rest."],
        ["ATT&CK catalog", findings.get("catalog_retrieved_at", "Not synced")],
        ["Catalog digest", findings.get("catalog_sha256", "Not available")],
        ["Reference snapshots", "; ".join(
            f"{value.get('framework', 'MITRE ATT&CK')} {value.get('domain', kind)} {value.get('content_version', '')} {value.get('sha256', '')} retrieved {value.get('retrieved_at', '')}"
            for kind, value in findings.get("catalog_versions", {}).items()
        ) or "No reference snapshot was used"],
        ["Reference source", findings.get("source_url", "")],
        ["Threat profile snapshot", profile.get("catalog_sha256", "Not selected")],
        ["Profile technique limit", f"{profile.get('technique_count', 0)} considered; {profile.get('omitted_techniques', 0)} omitted after the report limit."],
        ["War Room profile view", f'{hunt_workspace.get("counts", {}).get("techniques", 0)} techniques; {hunt_workspace.get("counts", {}).get("mitigations", 0)} mitigation references; {hunt_workspace.get("counts", {}).get("detections", 0)} detection references. Review values are customer-entered, not independently verified.'],
        ["Threat model method", threat_model.get("method", "Not generated")],
        ["Threat model reviewed", threat_model.get("reviewed_at", "Not yet reviewed")],
        ["Threat model limitations", threat_model.get("limitations", "No STRIDE-LM register was generated.")],
        ["Cloud threat-model cards", f"Original HuntVision prompts informed by CSA's Threat, Vulnerability, Control, Asset, and Impact card sequence. This is an analyst aid, not a CSA assessment. Source: {threat_model.get('cloud_threat_model_source_url', 'https://cloudsecurityalliance.org/blog/2025/11/20/it-s-time-to-make-cloud-threat-modeling-continuous')}. Customer-entered control references are not validated; no CSA Cloud Controls Matrix catalog is included."],
        ["Flow metadata interpretation", "Flow threat prompts use customer-reviewed classification, protocol, transport, authentication, and boundary fields. Unknown values remain unknown; prompts do not prove exposure, interception, or missing controls."],
        ["MAESTRO review", f"Analyst-mapped, deterministic seven-layer prompts based on CSA's MAESTRO framework. This is a bounded review aid and not a full CSA threat assessment. Source: {threat_model.get('maestro_source_url', 'https://cloudsecurityalliance.org/blog/2025/02/06/agentic-ai-threat-modeling-framework-maestro')}"],
        ["Illustrative paths", "Deterministic route walkthroughs follow directed connections in the reviewed model only. No code, network traffic, or customer telemetry is executed or queried."],
        ["NIST control review", "Customer-entered self-assessment. Statuses are not independently verified and do not constitute an audit opinion or compliance certification."],
        ["NIST assessment scope", control_assessment.get("scope_notes", "Not provided")],
        ["NIST family summary calculation", "The reported implementation percentage is a simple workbook calculation: controls marked Implemented divided by assessed applicable controls. It excludes Not assessed and Not applicable entries; it is not an official NIST maturity score, audit result, or compliance determination."],
        ["NIST catalog provenance", f"{nist_catalog.get('framework', 'NIST SP 800-53 Rev. 5')} {nist_catalog.get('content_version', control_assessment.get('catalog_version', ''))}; SHA-256 {control_assessment.get('catalog_digest', 'Not selected')}; source {nist_catalog.get('source_url', control_assessment.get('source_url', ''))}"],
        ["Attribution", NOTICE],
    ]
    if extraction.get("method") == "local_ocr":
        assumptions.insert(2, ["Diagram extraction", f"Local English OCR suggestions from {extraction.get('source_format', 'visual upload').upper()}; labels may be misread and were subject to analyst review."])
        assumptions.insert(3, ["Visual extraction limit", "Connections were not inferred from PDF/image uploads. Confirm or add data flows before interpreting attack paths."])
    sheets.append(("Method and Assumptions", ["Topic", "Details"], assumptions))

    for title, headers, rows in sheets:
        ws = wb.create_sheet(title)
        ws.append(headers)
        for row in rows:
            ws.append([_excel_value(value) for value in row])
        ws.freeze_panes = "A2"
        ws.auto_filter.ref = ws.dimensions

    for ws in wb.worksheets:
        ws.sheet_view.showGridLines = False
        for cell in ws[1]:
            cell.fill = PatternFill("solid", fgColor=navy)
            cell.font = Font(color=white, bold=True)
            cell.alignment = Alignment(vertical="center", wrap_text=True)
        ws.row_dimensions[1].height = 30
        for row in ws.iter_rows(min_row=2):
            for cell in row:
                cell.alignment = Alignment(vertical="top", wrap_text=True)
                cell.border = Border(bottom=thin)
                if cell.row % 2 == 0:
                    cell.fill = PatternFill("solid", fgColor=pale)
        for col_idx, column in enumerate(ws.columns, start=1):
            max_length = min(54, max(12, max((len(str(cell.value or "").split("\n")[0]) for cell in column), default=12)))
            ws.column_dimensions[get_column_letter(col_idx)].width = max_length + 2
    if "NIST Control Review" in wb.sheetnames:
        _add_status_dropdown(wb["NIST Control Review"], "H", list(CONTROL_REVIEW_STATUSES.values()))
    overview.column_dimensions["A"].width = 30
    overview.column_dimensions["B"].width = 100
    overview["A1"].fill = PatternFill("solid", fgColor=navy)
    overview["A1"].font = Font(color=white, bold=True, size=16)
    overview.row_dimensions[1].height = 34
    overview.merge_cells("A1:B1")
    for row in range(2, overview.max_row + 1):
        overview.cell(row, 1).font = Font(bold=True, color=navy)
        overview.cell(row, 1).fill = PatternFill("solid", fgColor=pale)
    if "NIST Family Summary" in wb.sheetnames:
        family_ws = wb["NIST Family Summary"]
        if family_ws.max_row > 1:
            chart = RadarChart()
            chart.type = "marker"
            chart.style = 26
            chart.title = "Reported implementation by NIST control family"
            chart.y_axis.title = "Implemented % of assessed applicable controls"
            chart.y_axis.scaling.min = 0
            chart.y_axis.scaling.max = 100
            chart.height = 8
            chart.width = 15
            chart.add_data(Reference(family_ws, min_col=11, min_row=1, max_row=family_ws.max_row), titles_from_data=True)
            chart.set_categories(Reference(family_ws, min_col=2, min_row=2, max_row=family_ws.max_row))
            family_ws.add_chart(chart, "M2")
    stream = BytesIO()
    wb.save(stream)
    return stream.getvalue()


def _style_added_sheet(ws) -> None:
    navy = "102238"
    pale = "E8F4F4"
    white = "FFFFFF"
    thin = Side(style="thin", color="D6E0EA")
    ws.sheet_view.showGridLines = False
    ws.freeze_panes = "A2"
    ws.auto_filter.ref = ws.dimensions
    for cell in ws[1]:
        cell.fill = PatternFill("solid", fgColor=navy)
        cell.font = Font(color=white, bold=True)
        cell.alignment = Alignment(vertical="center", wrap_text=True)
    ws.row_dimensions[1].height = 30
    for row in ws.iter_rows(min_row=2):
        for cell in row:
            cell.alignment = Alignment(vertical="top", wrap_text=True)
            cell.border = Border(bottom=thin)
            if cell.row % 2 == 0:
                cell.fill = PatternFill("solid", fgColor=pale)
    for col_idx, column in enumerate(ws.columns, start=1):
        max_length = min(54, max(12, max((len(str(cell.value or "").split("\n")[0]) for cell in column), default=12)))
        ws.column_dimensions[get_column_letter(col_idx)].width = max_length + 2


def _add_status_dropdown(ws, column: str, statuses: list[str]) -> None:
    if ws.max_row < 2 or not statuses:
        return
    values = ",".join(statuses)
    validation = DataValidation(type="list", formula1=f'"{values}"', allow_blank=True)
    validation.errorTitle = "Choose a listed review state"
    validation.error = "Select one of the available states, or leave the field blank."
    validation.showErrorMessage = True
    ws.add_data_validation(validation)
    validation.add(f"{column}2:{column}{ws.max_row}")


def _save_filtered_workbook(payload: bytes, keep_sheets: list[str]) -> tuple[Any, BytesIO]:
    workbook = load_workbook(BytesIO(payload))
    for sheet in list(workbook.worksheets):
        if sheet.title not in keep_sheets:
            workbook.remove(sheet)
    stream = BytesIO()
    return workbook, stream


def build_security_architecture_review(project: dict, findings: dict, architecture: dict) -> bytes:
    """Create a focused, shareable War Room security architecture review workbook."""
    payload = build_workbook(project, findings, architecture)
    keep = [
        "Executive Summary", "War Room Matrix", "Mitigation Review", "Detection Review",
        "War Room NIST Mappings", "War Room KEV Mappings", "War Room Telemetry",
        "ICS Asset References", "Method and Assumptions",
    ]
    workbook, stream = _save_filtered_workbook(payload, keep)
    hunt_workspace = project.get("hunt_workspace") if isinstance(project.get("hunt_workspace"), dict) else {}
    coverage = hunt_workspace.get("tactics") or []
    sheet = workbook.create_sheet("Tactic Coverage", index=min(1, len(workbook.worksheets)))
    sheet.append(["Tactic", "Techniques in scope", "Mitigation coverage %", "Detection coverage %", "Combined coverage %"])
    grouped: dict[str, list[dict]] = {}
    for row in coverage:
        grouped.setdefault(str(row.get("domain") or "Framework"), []).append(row)
    chart_row = 2
    for domain, rows in grouped.items():
        sheet.append([domain])
        header_row = sheet.max_row + 1
        sheet.append(["Tactic", "Techniques in scope", "Mitigation coverage %", "Detection coverage %", "Combined coverage %"])
        start_row = sheet.max_row + 1
        for row in rows:
            sheet.append([
                row.get("tactic"), row.get("technique_count"), row.get("mitigation_coverage_percent"),
                row.get("detection_coverage_percent"), row.get("coverage_percent"),
            ])
        end_row = sheet.max_row
        if end_row >= start_row:
            chart = RadarChart()
            chart.type = "marker"
            chart.style = 26
            chart.title = f"{domain} · Mitigation and detection coverage"
            chart.y_axis.title = "Customer-reported coverage (%)"
            chart.y_axis.scaling.min = 0
            chart.y_axis.scaling.max = 100
            chart.height = 8
            chart.width = 14
            chart.add_data(Reference(sheet, min_col=3, max_col=4, min_row=header_row, max_row=end_row), titles_from_data=True)
            chart.set_categories(Reference(sheet, min_col=1, min_row=start_row, max_row=end_row))
            sheet.add_chart(chart, f"G{chart_row}")
            chart_row = max(chart_row + 17, end_row + 2)
        sheet.append([])
    _style_added_sheet(sheet)
    workbook.save(stream)
    return stream.getvalue()


def build_nist_maturity_assessment(project: dict, findings: dict, architecture: dict) -> bytes:
    """Create a NIST-focused workbook with full controls, analyst states, and ATT&CK context."""
    payload = build_workbook(project, findings, architecture)
    keep = [
        "Executive Summary", "NIST Control Review", "NIST Family Summary",
        "War Room NIST Mappings", "Mitigation Review", "Method and Assumptions",
    ]
    workbook, stream = _save_filtered_workbook(payload, keep)
    if "NIST Control Review" not in workbook.sheetnames:
        unavailable = workbook.create_sheet("NIST Control Review")
        unavailable.append(["NIST SP 800-53 catalog is not synced for this assessment."])
    hunt_workspace = project.get("hunt_workspace") if isinstance(project.get("hunt_workspace"), dict) else {}
    technique_index = {
        (row.get("domain"), row.get("id")): row
        for row in hunt_workspace.get("techniques", [])
    }
    mitigation_index = {
        (row.get("domain"), row.get("id")): row
        for row in hunt_workspace.get("mitigations", [])
    }
    detail = workbook.create_sheet("NIST ATT&CK Mitigation Detail")
    detail.append([
        "NIST control ID", "Control", "Family", "Framework domain", "ATT&CK technique ID",
        "Technique", "Mitigation ID", "Mitigation", "Customer-reported implementation state",
        "Target state · complete during review", "Observations / recommendations",
    ])
    seen: set[tuple[str, str, str, str]] = set()
    for control in hunt_workspace.get("nist_mappings", []):
        for technique_id in control.get("technique_ids", []):
            technique = technique_index.get((control.get("domain"), technique_id)) or {}
            for mitigation_id in technique.get("mitigation_ids", []):
                mitigation = mitigation_index.get((control.get("domain"), mitigation_id)) or {}
                identity = (str(control.get("id")), str(control.get("domain")), str(technique_id), str(mitigation_id))
                if identity in seen:
                    continue
                seen.add(identity)
                detail.append([
                    control.get("id"), control.get("title"), control.get("family_id"), control.get("domain"),
                    technique_id, technique.get("name"), mitigation_id, mitigation.get("name"),
                    POSTURE_STATUSES.get(mitigation.get("status"), "Not assessed"), "", "",
                ])
    _style_added_sheet(detail)
    _add_status_dropdown(detail, "J", list(POSTURE_STATUSES.values()))
    workbook.save(stream)
    return stream.getvalue()


def _add_text(slide, text: str, x: float, y: float, w: float, h: float, size: int = 20,
              color: tuple[int, int, int] = (16, 34, 56), bold: bool = False):
    box = slide.shapes.add_textbox(Inches(x), Inches(y), Inches(w), Inches(h))
    frame = box.text_frame
    frame.word_wrap = True
    frame.margin_left = Inches(0.08)
    frame.margin_right = Inches(0.08)
    frame.margin_top = Inches(0.04)
    frame.margin_bottom = Inches(0.04)
    frame.text = str(text)
    for paragraph in frame.paragraphs:
        paragraph.font.name = "Aptos"
        paragraph.font.size = Pt(size)
        paragraph.font.bold = bold
        paragraph.font.color.rgb = RGBColor(*color)
    return box


def _new_slide(prs: Presentation, title: str, subtitle: str = ""):
    slide = prs.slides.add_slide(prs.slide_layouts[6])
    band = slide.shapes.add_shape(MSO_SHAPE.RECTANGLE, 0, 0, prs.slide_width, Inches(0.18))
    band.fill.solid()
    band.fill.fore_color.rgb = RGBColor(19, 184, 166)
    band.line.fill.background()
    _add_text(slide, title, 0.55, 0.38, 12.2, 0.52, 26, bold=True)
    if subtitle:
        _add_text(slide, subtitle, 0.58, 0.95, 12, 0.45, 12, color=(79, 99, 119))
    return slide


def build_presentation(project: dict, findings: dict, architecture: dict) -> bytes:
    extraction = architecture.get("extraction", {})
    prs = Presentation()
    prs.slide_width = Inches(13.333)
    prs.slide_height = Inches(7.5)
    cover = prs.slides.add_slide(prs.slide_layouts[6])
    bg = cover.background.fill
    bg.solid()
    bg.fore_color.rgb = RGBColor(16, 34, 56)
    _add_text(cover, "HUNTVISION", 0.8, 0.7, 11.8, 0.5, 20, color=(19, 184, 166), bold=True)
    _add_text(cover, project["name"], 0.8, 1.8, 11.7, 1.2, 34, color=(255, 255, 255), bold=True)
    _add_text(cover, "Architecture-guided threat hunt plan", 0.84, 3.05, 11, 0.7, 24, color=(205, 220, 235))
    _add_text(cover, f"Customer: {project['tenant_name']}\nGenerated: {findings['created_at'][:10]}",
              0.84, 5.4, 11.5, 0.8, 15, color=(205, 220, 235))
    _add_text(cover, "Hypotheses require validation against customer telemetry.",
              0.84, 6.55, 11.5, 0.35, 11, color=(255, 205, 120))

    slide = _new_slide(prs, "Executive view", "A structured starting point for analyst-led validation")
    summary = [
        f"{len(architecture.get('components', []))} components and {len(architecture.get('flows', []))} connections reviewed",
        f"{len(findings.get('crown_jewels', []))} crown jewels selected by the analyst",
        f"{len(findings.get('findings', []))} architecture-guided hunt hypotheses",
        "No live telemetry was queried; no incident or compromise is asserted.",
    ]
    for i, line in enumerate(summary):
        _add_text(slide, f"•  {line}", 0.85, 1.7 + i * 0.83, 11.5, 0.55, 21)
    _add_text(slide, f"Business context: {project.get('business_context') or 'Not provided'}", 0.85, 5.45, 11.5, 0.8, 14, color=(79, 99, 119))

    hunt_workspace = project.get("hunt_workspace") if isinstance(project.get("hunt_workspace"), dict) else {}
    if hunt_workspace:
        counts = hunt_workspace.get("counts", {})
        slide = _new_slide(prs, "War Room profile and customer posture", "Framework relationships and analyst-reported review · not observed activity")
        metric_lines = [
            f'{counts.get("techniques", 0)} in-scope techniques across {counts.get("tactics", 0)} tactics',
            f'{counts.get("mitigations", 0)} mitigation references · {counts.get("detections", 0)} detection references',
            f'{counts.get("nist_controls", 0)} NIST controls · {counts.get("kev_cves", 0)} mapped CVEs · {counts.get("data_components", 0)} telemetry components',
            f'{counts.get("coverage_percent", 0)}% of scoped techniques have at least one linked mitigation or detection marked partial or better',
        ]
        for index, line in enumerate(metric_lines):
            _add_text(slide, f"•  {line}", 0.8, 1.45 + index * 0.62, 11.8, 0.43, 16 if index < 3 else 13,
                      color=(16, 88, 111) if index < 3 else (79, 99, 119), bold=index < 3)
        tactic_summary = sorted(hunt_workspace.get("tactics", []), key=lambda row: (-row.get("coverage_percent", 0), row.get("domain", ""), row.get("tactic", "")))[:8]
        _add_text(slide, "Coverage by tactic", 0.8, 4.35, 11.8, 0.35, 16, color=(19, 130, 130), bold=True)
        tactic_lines = [f'{row["domain"]} · {row["tactic"]}: {row["covered"]}/{row["technique_count"]} · {row["coverage_percent"]}%' for row in tactic_summary]
        _add_text(slide, "\n".join(tactic_lines) or "No saved profile techniques", 0.85, 4.78, 11.7, 1.45, 12, color=(45, 63, 82))
        _add_text(slide, "Statuses reflect customer or analyst input. A mapped CVE, technique, mitigation, or detection reference does not establish asset presence, control effectiveness, targeting, or a confirmed detection.",
                  0.85, 6.45, 11.7, 0.5, 9, color=(79, 99, 119))

    slide = _new_slide(prs, "Crown jewels and architecture scope")
    jewels = findings.get("crown_jewels", [])
    _add_text(slide, "Selected crown jewels", 0.7, 1.35, 5.8, 0.4, 17, color=(19, 130, 130), bold=True)
    _add_text(slide, "\n".join(f"• {name}" for name in jewels) or "None selected", 0.75, 1.85, 5.7, 4.5, 16)
    _add_text(slide, "Reviewed components", 6.8, 1.35, 5.8, 0.4, 17, color=(19, 130, 130), bold=True)
    component_lines = [f"• {c['name']} — {c.get('kind') or 'component'}" + (" [internet-facing]" if c.get("internet_exposed") else "")
                       + (f" · {c.get('cloud_provider')} / {c.get('cloud_service_model')}" if c.get("cloud_provider") or c.get("cloud_service_model") else "")
                       for c in architecture.get("components", [])[:16]]
    _add_text(slide, "\n".join(component_lines) or "No components", 6.85, 1.85, 5.7, 4.9, 14)

    flow_lines = []
    for flow in architecture.get("flows", [])[:12]:
        source_name = next((c.get("name", c.get("id")) for c in architecture.get("components", []) if c.get("id") == flow.get("source")), flow.get("source", "Unknown"))
        target_name = next((c.get("name", c.get("id")) for c in architecture.get("components", []) if c.get("id") == flow.get("target")), flow.get("target", "Unknown"))
        flow_lines.append(
            f"• {source_name} → {target_name}  |  {flow.get('data_type') or flow.get('label') or 'Data not specified'}  |  "
            f"{flow.get('data_sensitivity', 'Unknown')} · {flow.get('protocol') or 'Protocol unknown'} · "
            f"{flow.get('transport_protection', 'Unknown')} · {'boundary crossing marked' if flow.get('crosses_trust_boundary') else 'boundary crossing not marked'}"
        )
    if flow_lines:
        slide = _new_slide(prs, "Reviewed data flow context", "Customer-entered flow attributes · unknown values require follow-up")
        _add_text(slide, "\n".join(flow_lines), 0.78, 1.55, 11.8, 4.8, 13, color=(45, 63, 82))
        if len(architecture.get("flows", [])) > 12:
            _add_text(slide, f"Showing 12 of {len(architecture.get('flows', []))} flows. See the Excel Connections sheet for the complete reviewed inventory.", 0.82, 6.35, 11.6, 0.4, 10, color=(130, 84, 8))

    profile = findings.get("threat_profile", {})
    slide = _new_slide(prs, "Selected threat profile", "ATT&CK selections are contextual leads, not evidence of customer targeting")
    profile_categories = [
        ("Threat groups", profile.get("groups", [])),
        ("Malware and tools", profile.get("software", [])),
        ("Campaigns", profile.get("campaigns", [])),
    ]
    for index, (label, items) in enumerate(profile_categories):
        x = 0.65 + index * 4.22
        _add_text(slide, label, x, 1.55, 3.9, 0.38, 16, color=(19, 130, 130), bold=True)
        names = [f"{item.get('id')} · {item.get('name')}" for item in items[:8]]
        if len(items) > 8:
            names.append(f"+ {len(items) - 8} more selected")
        _add_text(slide, "\n".join(names) or "None selected", x, 2.0, 3.9, 2.65, 12)
    platform_text = ", ".join(profile.get("platforms", [])) or "All platforms"
    _add_text(slide, f"Platform scope: {platform_text}", 0.72, 5.05, 11.8, 0.5, 15, color=(45, 63, 82))
    _add_text(slide, f"ATT&CK snapshot: {profile.get('catalog_sha256') or 'not selected'}  ·  {profile.get('technique_count', 0)} profile techniques considered, with a maximum of 30 additional profile findings.",
              0.72, 5.65, 11.8, 0.62, 12, color=(79, 99, 119))

    additional_profiles = [
        (kind, item) for kind, item in profile.get("domains", {}).items()
        if kind != "attack_enterprise" and any(item.get(field) for field in ("groups", "software", "campaigns", "platforms"))
    ]
    if additional_profiles:
        slide = _new_slide(prs, "Additional ATT&CK domain profiles", "Each domain uses its own pinned data snapshot")
        for index, (kind, item) in enumerate(additional_profiles):
            x = 0.75 + index * 6.2
            _add_text(slide, f"ATT&CK for {item.get('name', kind)}", x, 1.5, 5.7, 0.4, 18, color=(19, 130, 130), bold=True)
            lines = []
            for label, field in (("Threat groups", "groups"), ("Software", "software"), ("Campaigns", "campaigns")):
                names = [f"{entry.get('id')} · {entry.get('name')}" for entry in item.get(field, [])[:8]]
                if names:
                    lines.append(label + ":")
                    lines.extend(names)
                    if len(item.get(field, [])) > 8:
                        lines.append(f"+ {len(item[field]) - 8} more")
            if item.get("platforms"):
                lines.append("Platforms: " + ", ".join(item["platforms"][:12]))
            _add_text(slide, "\n".join(lines) or "No adversary entities selected", x, 2.05, 5.7, 3.6, 12)
            _add_text(slide, f"Pinned SHA-256: {item.get('catalog_sha256', '')}\n{item.get('technique_count', 0)} profile techniques considered",
                      x, 5.85, 5.7, 0.65, 10, color=(79, 99, 119))

    atlas_techniques = profile.get("atlas_techniques", [])
    if atlas_techniques or profile.get("atlas_case_studies") or profile.get("atlas_entities") or profile.get("atlas_software") or (profile.get("domains", {}).get("atlas", {}).get("platforms")):
        slide = _new_slide(prs, "MITRE ATLAS profile", "Selected records provide context; no activity against this customer is asserted")
        atlas_names = [f"{item.get('id')} · {item.get('name')}" for item in atlas_techniques[:18]]
        if len(atlas_techniques) > 18:
            atlas_names.append(f"+ {len(atlas_techniques) - 18} more selected")
        selected_records = []
        for label, key in (("Case studies", "atlas_case_studies"), ("Entities", "atlas_entities"), ("Software", "atlas_software")):
            entries = profile.get(key, [])
            if entries:
                names = []
                for entry in entries[:2]:
                    detail = ", ".join(filter(None, [entry.get("type", ""), entry.get("entity_type", ""),
                                                         entry.get("software_type", ""), ", ".join(entry.get("activity_purposes", []))]))
                    suffix = f" [{detail}]" if detail else ""
                    names.append(f"{entry.get('id')} · {entry.get('name')[:55]}{suffix}")
                if len(entries) > 2:
                    names.append(f"+ {len(entries) - 2} more")
                selected_records.append(label + ": " + "; ".join(names))
        _add_text(slide, "Selected techniques", 0.75, 1.4, 5.8, 0.38, 17, color=(19, 130, 130), bold=True)
        _add_text(slide, "\n".join(atlas_names), 0.82, 1.9, 6.5, 3.6, 13)
        if selected_records:
            _add_text(slide, "Selected records", 0.75, 5.05, 5.8, 0.35, 14, color=(19, 130, 130), bold=True)
            _add_text(slide, "\n".join(selected_records), 0.82, 5.42, 6.5, 1.35, 9)
        atlas_domain = profile.get("domains", {}).get("atlas", {})
        _add_text(slide, f"AI-system types: {', '.join(atlas_domain.get('platforms', [])) or 'All ATLAS platforms'}\nATLAS content version: {atlas_domain.get('content_version', 'Not recorded')}\nSnapshot SHA-256: {atlas_domain.get('catalog_sha256', 'Not recorded')}\n{atlas_domain.get('technique_count', 0)} profile techniques included within the 30-finding cap.\n\nCase studies and entities may describe research or security evaluations; activity purpose is preserved where ATLAS records it.",
                  8.2, 1.9, 4.4, 3.8, 12, color=(79, 99, 119))

    threat_model = project.get("threat_model") or {}
    threat_events = threat_model.get("events", [])
    slide = _new_slide(prs, "STRIDE-LM threat review", "Architecture-derived candidates with analyst dispositions")
    status_counts: dict[str, int] = {}
    for event in threat_events:
        status = event.get("status", "Needs review")
        status_counts[status] = status_counts.get(status, 0) + 1
    status_summary = "  ·  ".join(f"{status}: {count}" for status, count in sorted(status_counts.items())) or "Threat register not generated"
    _add_text(slide, f"{len(threat_events)} candidates  ·  {status_summary}", 0.72, 1.35, 11.8, 0.42, 15, color=(19, 130, 130), bold=True)
    priority_order = {"P1": 0, "P2": 1, "P3": 2}
    highlighted = sorted(threat_events, key=lambda event: (priority_order.get(event.get("priority"), 3), event.get("category", ""), event.get("element_name", "")))[:5]
    if highlighted:
        for index, event in enumerate(highlighted):
            y = 1.95 + index * 0.82
            _add_text(slide, f"{event.get('priority')}  {event.get('category')} · {event.get('category_name')}  ·  {event.get('element_name')}  ·  {event.get('status')}",
                      0.78, y, 11.8, 0.28, 13, color=(16, 88, 111), bold=True)
            _add_text(slide, event.get("scenario", "")[:240], 0.86, y + 0.29, 11.7, 0.42, 10, color=(45, 63, 82))
    else:
        _add_text(slide, "No STRIDE-LM threat register has been generated for this assessment.", 0.8, 2.0, 11.5, 0.55, 16)
    _add_text(slide, threat_model.get("limitations", "Review the architecture and all candidate scenarios with the system owner."),
              0.8, 6.35, 11.7, 0.55, 10, color=(130, 84, 8))

    cloud_events = threat_model.get("events", [])
    if cloud_events:
        components_by_id = {item.get("id"): item for item in architecture.get("components", []) if item.get("id")}
        shown_cloud_events = cloud_events[:6]
        for offset in range(0, len(shown_cloud_events), 2):
            batch = shown_cloud_events[offset:offset + 2]
            slide = _new_slide(prs, "Cloud threat review cards", "Original analyst prompts informed by CSA's five-card approach · not a CSA assessment")
            for index, event in enumerate(batch):
                cards = _cloud_threat_cards(event, components_by_id)
                asset = cards.get("asset", {})
                y = 1.52 + index * 2.34
                _add_text(slide, f"{event.get('id')} · {event.get('priority')} · {event.get('category_name')} · {event.get('element_name')} · {event.get('status')}",
                          0.76, y, 11.8, 0.3, 11, color=(16, 88, 111), bold=True)
                asset_line = f"{asset.get('name', 'Unknown asset')} · {'Crown jewel' if asset.get('crown_jewel') else 'Not marked crown jewel'} · {asset.get('data_sensitivity', 'Unknown')} · {asset.get('cloud_provider', 'Cloud not specified')} / {asset.get('cloud_service_model', 'service model not specified')}"
                control_line = f"Existing: {cards.get('existing_controls') or 'Not recorded'} · References: {cards.get('control_references') or 'None entered'}"
                card_text = (
                    f"THREAT  {str(cards.get('threat', ''))[:230]}\n"
                    f"VULNERABILITY  {str(cards.get('vulnerability', ''))[:200]}\n"
                    f"CONTROL  {control_line[:230]}\n"
                    f"ASSET  {asset_line[:230]}\n"
                    f"IMPACT  {str(cards.get('impact', ''))[:200]}"
                )
                _add_text(slide, card_text, 0.82, y + 0.36, 11.7, 1.82, 9, color=(45, 63, 82))
            if offset + len(batch) == len(shown_cloud_events):
                omitted = len(cloud_events) - len(shown_cloud_events)
                footer = "Customer-entered control references are not validated; full card details and suggested safeguards are in the Excel Cloud Threat Cards sheet."
                if omitted:
                    footer = f"Showing 6 of {len(cloud_events)} candidates. {footer}"
                footer += f"\nCSA source: {threat_model.get('cloud_threat_model_source_url', 'https://cloudsecurityalliance.org/blog/2025/11/20/it-s-time-to-make-cloud-threat-modeling-continuous')}"
                _add_text(slide, footer, 0.82, 6.05, 11.7, 0.78, 8, color=(130, 84, 8))

    maestro_events = threat_model.get("maestro_events", [])
    if maestro_events:
        slide = _new_slide(prs, "CSA MAESTRO layer review", "Analyst-mapped AI-system prompts · not a full CSA assessment")
        _add_text(slide, f"{len(maestro_events)} review prompts  ·  {threat_model.get('maestro_omitted_events', 0)} omitted at the processing limit",
                  0.72, 1.35, 11.8, 0.42, 14, color=(19, 130, 130), bold=True)
        maestro_lines = [
            f"{item.get('layer_code')} · {item.get('category_name')}  |  {item.get('element_name')}  |  {item.get('status')}"
            for item in maestro_events[:8]
        ]
        _add_text(slide, "\n".join(maestro_lines), 0.8, 1.95, 11.6, 3.8, 13, color=(45, 63, 82))
        _add_text(slide, f"Prompts are generated only for layers an analyst maps to components or cross-layer flows. Confirm each prompt with the system owner.\nCSA source: {threat_model.get('maestro_source_url', '')}\nFull scenarios, assumptions, dispositions, and notes are in the Excel MAESTRO Review sheet.",
                  0.8, 5.95, 11.6, 0.85, 9, color=(79, 99, 119))

    simulations = threat_model.get("illustrative_simulations", [])
    if simulations:
        slide = _new_slide(prs, "Illustrative modeled routes", "Deterministic DFD walkthrough · no attack execution or telemetry query")
        route_lines = []
        for simulation in simulations[:4]:
            path = " → ".join(simulation.get("component_path", []))[:150]
            route_lines.append(f"{simulation.get('status')}  |  {path}")
            for step in simulation.get("steps", [])[:3]:
                marker = " · review flags: " + "; ".join(step.get("attention", [])) if step.get("attention") else ""
                route_lines.append(f"   {step.get('sequence')}. {step.get('source')} → {step.get('target')} · {step.get('data_sensitivity')} · {step.get('transport_protection')}{marker}"[:220])
        if len(simulations) > 4:
            route_lines.append(f"+ {len(simulations) - 4} more modeled routes in the Excel workpaper")
        _add_text(slide, "\n".join(route_lines), 0.78, 1.45, 11.8, 4.55, 11, color=(45, 63, 82))
        _add_text(slide, "Illustrative only: route topology follows customer-reviewed directed links. Validate each path and collect approved telemetry before drawing conclusions. Full step details and reviewer notes are in the Excel Illustrative Paths sheet.",
                  0.8, 6.15, 11.6, 0.6, 9, color=(130, 84, 8))

    control_assessment = project.get("control_assessment") or {}
    nist_catalog = project.get("nist_catalog") or {}
    if control_assessment.get("catalog_digest"):
        review_values = control_assessment.get("controls", {})
        review_labels = {
            "not_implemented": "Not implemented", "planned": "Planned",
            "partially_implemented": "Partially implemented", "implemented": "Implemented",
            "not_applicable": "Not applicable",
        }
        review_counts = {key: 0 for key in review_labels}
        for review in review_values.values():
            if isinstance(review, dict) and review.get("status") in review_counts:
                review_counts[review["status"]] += 1
        total_reviewed = sum(review_counts.values())
        slide = _new_slide(prs, "NIST SP 800-53 control review", "Customer self-assessment · not independently verified or a compliance certification")
        _add_text(slide, f"Rev. 5 content {control_assessment.get('catalog_version', 'unknown')}  ·  {total_reviewed} controls assessed  ·  SHA-256 {control_assessment.get('catalog_digest', '')[:16]}",
                  0.72, 1.42, 11.8, 0.4, 12, color=(19, 130, 130), bold=True)
        family_lines = []
        for family in nist_catalog.get("families", []):
            family_ids = {item.get("id") for item in family.get("controls", []) if item.get("status") == "active"}
            family_reviews = [review_values.get(identifier, {}) for identifier in family_ids]
            answered = [review for review in family_reviews if isinstance(review, dict) and review.get("status") in review_counts]
            implemented = sum(1 for review in answered if review.get("status") == "implemented")
            family_lines.append(f"{family.get('id')} · {family.get('name')}  |  {len(answered)}/{len(family_ids)} reviewed  |  {implemented} implemented")
        left_lines = family_lines[:10] or ["No NIST control family details are available in this saved snapshot."]
        right_lines = family_lines[10:20]
        _add_text(slide, "\n".join(left_lines), 0.78, 2.05, 5.85, 3.55, 10, color=(45, 63, 82))
        _add_text(slide, "\n".join(right_lines), 6.78, 2.05, 5.75, 3.55, 10, color=(45, 63, 82))
        scope_note = control_assessment.get("scope_notes", "")
        _add_text(slide, f"Status counts: Implemented {review_counts['implemented']}  ·  Partial {review_counts['partially_implemented']}  ·  Planned {review_counts['planned']}  ·  Not implemented {review_counts['not_implemented']}  ·  Not applicable {review_counts['not_applicable']}\nScope: {scope_note or 'Not provided'}\nFull control states, notes, and NIST statements are in the Excel workpaper.",
                  0.8, 5.85, 11.7, 0.88, 10, color=(79, 99, 119))

    mapped_controls = mapped_control_review(findings, control_assessment, nist_catalog)
    if mapped_controls:
        slide = _new_slide(prs, "Mapped control review", "Customer-reported NIST statuses for controls associated with hunt hypotheses")
        follow_up = sum(row["follow_up"] for row in mapped_controls)
        unavailable = sum(not row["can_review"] for row in mapped_controls)
        _add_text(slide, f"{len(mapped_controls)} mapped controls  ·  {follow_up} need review or follow-up  ·  {unavailable} unavailable in the review catalog",
                  0.75, 1.42, 11.7, 0.5, 15, color=(19, 130, 130), bold=True)
        control_lines = [
            f"{row['id']}  |  {row['label']}  |  {len(row['hypotheses'])} hypotheses"
            for row in mapped_controls[:10]
        ]
        _add_text(slide, "\n".join(control_lines), 0.78, 2.05, 11.65, 3.6, 13, color=(45, 63, 82))
        _add_text(slide, "Control associations and self-reported status help prioritize evidence collection. See the full Mapped Control Review sheet in Excel.",
                  0.78, 6.05, 11.65, 0.65, 10, color=(79, 99, 119))

    findings_list = findings.get("findings", [])
    for offset in range(0, len(findings_list), 4):
        batch = findings_list[offset:offset + 4]
        slide = _new_slide(prs, "Hunt hypotheses", f"Items {offset + 1}–{offset + len(batch)} of {len(findings_list)}")
        for i, item in enumerate(batch):
            y = 1.45 + i * 1.25
            technique_text = ", ".join(f"{t.get('framework', 'MITRE ATT&CK')} {t['id']} {t['name']}" for t in item.get("techniques", []))
            _add_text(slide, f"{item['priority']}  {item['title']} — {item['component_name']}",
                      0.7, y, 12.0, 0.32, 16, color=(16, 88, 111), bold=True)
            _add_text(slide, item["hypothesis"], 0.78, y + 0.36, 11.95, 0.38, 12)
            _add_text(slide, f"Framework references: {technique_text}", 0.78, y + 0.75, 11.95, 0.27, 10, color=(79, 99, 119))
            flow_ids = ", ".join(flow.get("id", "") for flow in item.get("reviewed_flow_context", []) if flow.get("id"))
            if flow_ids:
                _add_text(slide, f"Related reviewed flows: {flow_ids[:180]}", 0.78, y + 1.02, 11.95, 0.18, 8, color=(79, 99, 119))

    control_items = []
    cve_items = []
    for item in findings_list:
        for mapping in item.get("ctid_nist_mappings", []):
            control_items.append(f"{item.get('id')} · {mapping.get('control_id')} {mapping.get('control_name')} ← {mapping.get('technique_id')}")
        for mapping in item.get("known_exploited_vulnerabilities", []):
            listed = "CISA KEV" if mapping.get("cisa_kev_listed") else "not in pinned CISA KEV" if mapping.get("cisa_catalog_checked") else "CISA KEV not checked"
            cve_items.append(f"{item.get('id')} · {mapping.get('cve_id')} ({listed}) ← {mapping.get('technique_id')}")
    if control_items or cve_items:
        slide = _new_slide(prs, "Control and vulnerability references", "Reference associations to validate with the customer")
        control_lines = control_items[:7] or ["No CTID NIST control associations in this hunt plan."]
        cve_lines = cve_items[:7] or ["No CTID CVE associations in this hunt plan."]
        _add_text(slide, "CTID · NIST SP 800-53", 0.75, 1.35, 5.7, 0.38, 16, color=(19, 130, 130), bold=True)
        _add_text(slide, "\n".join(control_lines), 0.82, 1.85, 5.7, 3.8, 11)
        _add_text(slide, "CTID · CVE / CISA KEV", 6.85, 1.35, 5.7, 0.38, 16, color=(19, 130, 130), bold=True)
        _add_text(slide, "\n".join(cve_lines), 6.92, 1.85, 5.7, 3.8, 11)
        _add_text(slide, "Mappings do not prove control implementation, affected products, customer exposure, or observed exploitation. Verify with asset inventory, versions, configuration, and evidence. Full mapping details and pinned source digests are in the Excel workpaper.",
                  0.82, 5.95, 11.7, 0.9, 11, color=(130, 84, 8))

    sigma_items = [
        (item, rule) for item in findings_list for rule in item.get("sigma_rules", [])
    ]
    if sigma_items:
        slide = _new_slide(prs, "Sigma detection references", "ATT&CK-tagged analyst starting points · author attribution preserved per rule")
        for index, (item, rule) in enumerate(sigma_items[:9]):
            y = 1.42 + index * 0.5
            matched = ", ".join(rule.get("matched_technique_ids", []))
            _add_text(slide, f"{item.get('id')}  ·  {rule.get('level', 'unspecified')}  ·  {rule.get('title', '')}",
                      0.72, y, 11.9, 0.24, 12, color=(16, 88, 111), bold=True)
            _add_text(slide, f"Author: {rule.get('author', 'Not stated in source; SigmaHQ repository')}  ·  Sigma {rule.get('id')}  ·  ATT&CK {matched}  ·  {rule.get('source_url', '')}",
                      0.8, y + 0.23, 11.8, 0.22, 8, color=(79, 99, 119))
        _add_text(slide, "No Sigma rule was executed or matched against customer telemetry. Review the source rule, required logs, SIEM translation, and false positives. Full references and the pinned Sigma snapshot are listed in Excel.",
                  0.8, 6.25, 11.7, 0.55, 10, color=(130, 84, 8))

    evidence_rows = telemetry_checklist(findings, project.get("telemetry_reviews"))
    slide = _new_slide(prs, "Telemetry evidence readiness", "Analyst-reported availability for suggested data sources")
    if evidence_rows:
        counts = telemetry_counts(evidence_rows)
        summary = "  ·  ".join(f"{label} {counts[state]}" for state, label in TELEMETRY_STATUSES.items())
        _add_text(slide, summary, 0.78, 1.43, 11.7, 0.52, 12, color=(19, 130, 130), bold=True)
        follow_up_order = {"unavailable": 0, "partial": 1, "requested": 2, "not_reviewed": 3}
        prioritized = sorted(evidence_rows, key=lambda row: follow_up_order.get(row["status"], 4))
        lines = [f"{row['label']}  |  {row['source'][:125]}" for row in prioritized[:8]]
        if len(prioritized) > 8:
            lines.append(f"+ {len(prioritized) - 8} additional sources in the Excel workpaper")
        _add_text(slide, "\n".join(lines), 0.78, 2.08, 11.7, 3.95, 13, color=(45, 63, 82))
    else:
        _add_text(slide, "No telemetry recommendations", 0.78, 1.5, 11.7, 0.5, 14)
    _add_text(slide, "The Excel Telemetry Evidence sheet includes owners and follow-up notes for suggested sources. Use customer-approved systems to collect logs and validate hypotheses.",
              0.78, 6.12, 11.7, 0.65, 10, color=(79, 99, 119))

    slide = _new_slide(prs, "Method, limits, and attribution")
    notes = [
        findings.get("scope_statement", ""),
        f"ATT&CK catalog retrieved: {findings.get('catalog_retrieved_at') or 'not available'}",
        f"Catalog SHA-256: {findings.get('catalog_sha256') or 'not available'}",
        f"Threat-profile snapshot: {profile.get('catalog_sha256') or 'not selected'}",
        f"Profile techniques: {profile.get('technique_count', 0)} considered; {profile.get('omitted_techniques', 0)} omitted after the report limit.",
        "Review the diagram-derived component list, trust boundaries, crown jewels, and findings before using this workpaper.",
    ]
    notes.extend(
        f"{value.get('framework', 'MITRE ATT&CK')} {value.get('content_version') or value.get('domain', kind)} snapshot: {value.get('sha256', '')} retrieved {value.get('retrieved_at', '')}. Source: {value.get('source_url', '')}"
        for kind, value in sorted(findings.get("catalog_versions", {}).items())
    )
    if extraction.get("method") == "local_ocr":
        notes.append(f"Visual input extraction: local English OCR suggestions from {extraction.get('source_format', 'visual upload').upper()}; labels may be wrong, and connections were not inferred. Verify the reviewed architecture.")
    notes.append(NOTICE)
    _add_text(slide, "\n\n".join(notes), 0.8, 1.4, 11.8, 5.2, 12, color=(45, 63, 82))
    prs.core_properties.title = f"HuntVision Hunt Plan — {project['name']}"
    prs.core_properties.subject = "Architecture-guided threat hunt hypotheses"
    prs.core_properties.author = "HuntVision"
    stream = BytesIO()
    prs.save(stream)
    return stream.getvalue()
