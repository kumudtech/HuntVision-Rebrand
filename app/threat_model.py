from __future__ import annotations

import hashlib
from collections import deque
from datetime import datetime, timezone
from typing import Any

MAX_THREAT_EVENTS = 250
MAX_ILLUSTRATIVE_SIMULATIONS = 50
MAX_ROUTE_SEARCHES = 250
MAX_ROUTE_STATES = 2000
REVIEW_STATUSES = {"Needs review", "Open", "Mitigated", "Accepted", "Out of scope"}

STRIDE_LM = {
    "S": {"name": "Spoofing", "property": "Authentication"},
    "T": {"name": "Tampering", "property": "Integrity"},
    "R": {"name": "Repudiation", "property": "Non-repudiation"},
    "I": {"name": "Information disclosure", "property": "Confidentiality"},
    "D": {"name": "Denial of service", "property": "Availability"},
    "E": {"name": "Elevation of privilege", "property": "Authorization"},
    "LM": {"name": "Lateral movement", "property": "Segmentation"},
}

TECHNIQUES = {
    "S": ["T1078", "T1110"],
    "T": ["T1565", "T1195.002"],
    "R": ["T1070"],
    "I": ["T1213", "T1530", "T1567"],
    "D": ["T1499", "T1498"],
    "E": ["T1068", "T1548"],
    "LM": ["T1021", "T1210", "T1078"],
}

MITIGATIONS = {
    "S": ["Require phishing-resistant MFA for privileged identities", "Use short-lived workload identities and rotate secrets"],
    "T": ["Apply authorization checks to state-changing operations", "Use integrity protection and review privileged changes"],
    "R": ["Record identity, action, target, and time in protected audit logs", "Alert when audit settings or retention are changed"],
    "I": ["Restrict data access to approved identities", "Encrypt sensitive data in transit and at rest"],
    "D": ["Apply rate limits and capacity safeguards", "Define tested recovery and service restoration procedures"],
    "E": ["Apply least privilege and separate administrative roles", "Review privilege grants and service-account permissions"],
    "LM": ["Restrict east-west paths and service identities", "Monitor authentication and network events at each trust boundary"],
}

MAESTRO_SOURCE = "https://cloudsecurityalliance.org/blog/2025/02/06/agentic-ai-threat-modeling-framework-maestro"
CLOUD_THREAT_MODEL_SOURCE = "https://cloudsecurityalliance.org/blog/2025/11/20/it-s-time-to-make-cloud-threat-modeling-continuous"
MAESTRO_LAYERS = {
    "L1": ("Foundation Models", "Review model provenance and integrity, untrusted input handling, model access, and exposure of model artifacts or outputs.", "Verify approved model sources, access boundaries, input safeguards, and protections for model artifacts."),
    "L2": ("Data Operations", "Review data ingestion, retrieval, memory, training or fine-tuning pipelines for poisoning, unauthorized disclosure, retention, and integrity risks.", "Verify data lineage, access controls, validation, retention, and integrity monitoring across data operations."),
    "L3": ("Agent Frameworks", "Review orchestration, prompts, tool selection, plugins, and agent permissions for injection, unsafe delegation, and excessive tool authority.", "Verify tool allowlists, scoped identities, human approval for consequential actions, and secure dependency management."),
    "L4": ("Deployment & Infrastructure", "Review the runtime, networks, containers, secrets, and deployment pipeline that host the AI workload for isolation and supply-chain weaknesses.", "Verify workload isolation, hardened deployment, secret handling, network boundaries, and artifact provenance."),
    "L5": ("Evaluation & Observability", "Review evaluation coverage and operational telemetry for blind spots in model behavior, drift, failures, and unsafe actions.", "Verify representative evaluations, protected telemetry, incident signals, and a process to investigate behavior changes."),
    "L6": ("Security & Compliance", "Review identity, policy enforcement, auditability, incident response, and governance controls that cut across the AI system.", "Verify least privilege, enforceable policy, protected audit records, response ownership, and documented risk decisions."),
    "L7": ("Agent Ecosystem", "Review users, other agents, external tools, registries, and connected services for impersonation, trust assumptions, and unsafe interactions.", "Verify partner and agent identity, integration authorization, trust boundaries, and controls for external actions."),
}


def _text(value: object) -> str:
    return str(value or "").strip()


def _technique(attack_id: str, catalog: dict[str, Any]) -> dict[str, str]:
    item = catalog.get("techniques", {}).get(attack_id, {})
    return {
        "id": attack_id,
        "name": item.get("name") or "Name unavailable in the current catalog",
        "url": item.get("url") or f"https://attack.mitre.org/techniques/{attack_id.replace('.', '/')}/",
    }


def _priority(component: dict[str, Any], category: str) -> str:
    if component.get("crown_jewel") and (component.get("internet_exposed") or category in {"I", "E", "LM"}):
        return "P1"
    if component.get("crown_jewel") or component.get("internet_exposed"):
        return "P2"
    return "P3"


def _stable_id(category: str, element_ids: list[str]) -> str:
    raw = "|".join([category, *element_ids]).encode("utf-8")
    return f"TM-{hashlib.sha256(raw).hexdigest()[:12].upper()}"


def _routes_to_jewel(
    start: str, jewel: str, flows: list[dict[str, Any]], max_states: int = MAX_ROUTE_STATES
) -> tuple[list[tuple[list[str], list[str]]], bool]:
    graph: dict[str, list[tuple[str, str]]] = {}
    for flow in flows:
        source = _text(flow.get("source"))
        target = _text(flow.get("target"))
        if source and target:
            graph.setdefault(source, []).append((target, _text(flow.get("id"))))
    queue = deque([(start, [start], [])])
    visited_depth: dict[str, int] = {start: 0}
    found: list[tuple[list[str], list[str]]] = []
    enqueued = 1
    truncated = False
    while queue and len(found) < 3:
        current, nodes, flow_ids = queue.popleft()
        if current == jewel:
            found.append((nodes, flow_ids))
            continue
        if len(nodes) >= 18:
            continue
        for target, flow_id in graph.get(current, []):
            if target in nodes:
                continue
            depth = len(nodes)
            if depth > visited_depth.get(target, depth):
                continue
            visited_depth[target] = depth
            if enqueued >= max_states:
                truncated = True
                break
            queue.append((target, [*nodes, target], [*flow_ids, flow_id]))
            enqueued += 1
        if truncated:
            break
    return found, truncated


def _build_maestro_events(
    components: list[dict[str, Any]], flows: list[dict[str, Any]], previous: dict[str, Any] | None
) -> tuple[list[dict[str, Any]], int]:
    previous_events = {
        item.get("id"): item for item in (previous or {}).get("maestro_events", []) if item.get("id")
    }
    by_id = {item.get("id"): item for item in components if item.get("id")}
    related_flows: dict[str, list[dict[str, Any]]] = {}
    for flow in flows:
        related_flows.setdefault(_text(flow.get("source")), []).append(flow)
        related_flows.setdefault(_text(flow.get("target")), []).append(flow)
    events: list[dict[str, Any]] = []
    seen: set[str] = set()

    def add(layer_code: str, element_ids: list[str], element_name: str, scenario: str, basis: str,
            component: dict[str, Any] | None, flow_ids: list[str]) -> None:
        event_id = _stable_id(f"MAESTRO-{layer_code}", element_ids)
        if event_id in seen:
            return
        seen.add(event_id)
        prior = previous_events.get(event_id, {})
        layer_name = MAESTRO_LAYERS.get(layer_code, ("Cross-layer interaction", "", ""))[0]
        events.append({
            "id": event_id,
            "framework": "CSA MAESTRO",
            "category": "MAESTRO",
            "category_name": f"{layer_code} · {layer_name}" if layer_code in MAESTRO_LAYERS else layer_name,
            "layer_code": layer_code,
            "security_property": "Layer review prompt",
            "element_name": element_name[:300],
            "element_ids": element_ids[:20],
            "flow_ids": flow_ids[:20],
            "related_crown_jewel": _text((component or {}).get("name")) if (component or {}).get("crown_jewel") else "",
            "scenario": scenario[:1800],
            "architecture_basis": basis[:1200],
            "priority": _priority(component or {}, "I") if component else "P2",
            "techniques": [],
            "suggested_controls": [MAESTRO_LAYERS.get(layer_code, ("", "", "Review cross-layer identity, data-flow, and control assumptions."))[2]],
            "status": prior.get("status") if prior.get("status") in REVIEW_STATUSES else "Needs review",
            "analyst_notes": _text(prior.get("analyst_notes"))[:2000],
        })

    for component in components:
        component_id = _text(component.get("id"))
        name = _text(component.get("name")) or "Unnamed component"
        for layer_code in component.get("maestro_layers", []):
            layer = MAESTRO_LAYERS.get(layer_code)
            if not layer:
                continue
            prompt, safeguard = layer[1], layer[2]
            links = related_flows.get(component_id, [])
            add(
                layer_code, [component_id], name,
                f"Review whether this AI-system component has a material risk in the {layer[0]} layer: {prompt}",
                f"The analyst mapped {name} to {layer_code} · {layer[0]}. This mapping and prompt do not establish that the component is an AI system, that a weakness exists, or that an attack occurred. Validate scope and controls with the system owner.",
                component, [_text(flow.get("id")) for flow in links],
            )

    for flow in flows:
        source = by_id.get(_text(flow.get("source")), {})
        target = by_id.get(_text(flow.get("target")), {})
        source_layers = set(source.get("maestro_layers", []))
        target_layers = set(target.get("maestro_layers", []))
        if not source_layers or not target_layers or source_layers == target_layers:
            continue
        source_name = _text(source.get("name")) or "Unknown source"
        target_name = _text(target.get("name")) or "Unknown destination"
        layer_context = ", ".join(sorted(source_layers)) + " → " + ", ".join(sorted(target_layers))
        add(
            "Cross-layer", [_text(flow.get("id"))], f"{source_name} → {target_name}",
            f"Review the {source_name} to {target_name} handoff for trust, identity, data-integrity, and authorization assumptions across MAESTRO layers.",
            f"The analyst mapped the endpoints to {layer_context}. Flow data classification, protocol, authentication, and boundary metadata should be reviewed; no attack path or control failure is asserted.",
            target or source, [_text(flow.get("id"))],
        )

    events.sort(key=lambda event: (event.get("layer_code", ""), event.get("element_name", "").casefold(), event.get("id", "")))
    omitted = max(0, len(events) - 100)
    return events[:100], omitted


def build_threat_model(
    architecture: dict[str, Any],
    business_context: str,
    catalog: dict[str, Any],
    previous: dict[str, Any] | None = None,
) -> dict[str, Any]:
    components = architecture.get("components", [])
    flows = architecture.get("flows", [])
    by_id = {item["id"]: item for item in components if item.get("id")}
    exposures = [item for item in components if item.get("internet_exposed")]
    jewels = [item for item in components if item.get("crown_jewel")]
    outgoing: dict[str, list[dict[str, Any]]] = {}
    incoming: dict[str, list[dict[str, Any]]] = {}
    for flow in flows:
        outgoing.setdefault(_text(flow.get("source")), []).append(flow)
        incoming.setdefault(_text(flow.get("target")), []).append(flow)

    previous_events = {
        item.get("id"): item for item in (previous or {}).get("events", []) if item.get("id")
    }
    previous_simulations = {
        item.get("id"): item for item in (previous or {}).get("illustrative_simulations", []) if item.get("id")
    }
    events: list[dict[str, Any]] = []
    seen_events: set[str] = set()

    def add_event(
        category: str,
        element_ids: list[str],
        element_name: str,
        scenario: str,
        basis: str,
        techniques: list[str],
        component: dict[str, Any] | None = None,
        flow_ids: list[str] | None = None,
        related_jewel: str = "",
        flow_context: dict[str, Any] | None = None,
    ) -> None:
        event_id = _stable_id(category, element_ids)
        if event_id in seen_events:
            return
        seen_events.add(event_id)
        prior = previous_events.get(event_id, {})
        item = component or {}
        saved_cards = prior.get("csa_cards") if isinstance(prior.get("csa_cards"), dict) else {}
        asset_name = related_jewel or _text(item.get("name")) or element_name
        business_impact = _text(item.get("business_impact")) or "Business impact not provided; review with the system owner."
        asset_card = {
            "name": asset_name[:300],
            "component": _text(item.get("name"))[:300],
            "crown_jewel": bool(item.get("crown_jewel")) or bool(related_jewel),
            "data_sensitivity": _text(item.get("data_sensitivity")) or _text((flow_context or {}).get("data_sensitivity")) or "Unknown",
            "trust_zone": _text(item.get("trust_zone")) or "Unknown",
            "cloud_provider": _text(item.get("cloud_provider")) or "Not specified",
            "cloud_service_model": _text(item.get("cloud_service_model")) or "Not specified",
        }
        impact_card = f"Potential technical impact: {STRIDE_LM[category]['property']}. Business impact: {business_impact}"
        csa_cards = {
            "threat": scenario[:1800],
            "vulnerability": _text(saved_cards.get("vulnerability"))[:2000] if "vulnerability" in saved_cards else ("Unconfirmed condition to validate: " + basis[:1800]),
            "asset": asset_card,
            "impact": _text(saved_cards.get("impact"))[:1200] if "impact" in saved_cards else impact_card[:1200],
            "existing_controls": _text(saved_cards.get("existing_controls"))[:1200] if "existing_controls" in saved_cards else _text(item.get("existing_controls"))[:1200],
            "control_references": _text(saved_cards.get("control_references"))[:600],
            "suggested_controls": MITIGATIONS[category],
        }
        event = {
            "id": event_id,
            "category": category,
            "category_name": STRIDE_LM[category]["name"],
            "security_property": STRIDE_LM[category]["property"],
            "element_name": element_name[:300],
            "element_ids": element_ids[:20],
            "flow_ids": (flow_ids or [])[:20],
            "flow_context": {
                key: (value[:500] if isinstance(value, str) else value)
                for key, value in (flow_context or {}).items()
            },
            "related_crown_jewel": related_jewel[:300],
            "scenario": scenario[:1800],
            "architecture_basis": basis[:1200],
            "priority": _priority(item, category) if component else "P2",
            "techniques": [_technique(attack_id, catalog) for attack_id in techniques],
            "suggested_controls": MITIGATIONS[category],
            "csa_cards": csa_cards,
            "status": prior.get("status") if prior.get("status") in REVIEW_STATUSES else "Needs review",
            "analyst_notes": _text(prior.get("analyst_notes"))[:2000],
        }
        events.append(event)

    for component in components:
        component_id = _text(component.get("id"))
        name = _text(component.get("name")) or "Unnamed component"
        kind = _text(component.get("kind")).lower()
        auth = _text(component.get("authentication"))
        sensitivity = _text(component.get("data_sensitivity")).lower()
        trust_zone = _text(component.get("trust_zone"))
        exposed = bool(component.get("internet_exposed"))
        jewel = bool(component.get("crown_jewel"))
        links = outgoing.get(component_id, []) + incoming.get(component_id, [])
        connected = bool(links)
        store_like = any(word in kind for word in ("database", "storage", "repository", "backup", "queue"))
        high_sensitivity = any(word in sensitivity for word in ("restricted", "confidential", "secret", "sensitive", "high"))

        if exposed or auth and auth.lower() not in {"unknown", "none", "not specified"} or "identity" in kind:
            add_event(
                "S", [component_id], name,
                f"An attacker may impersonate a user or workload that can reach {name} by abusing credentials or an exposed authentication path.",
                f"Authentication is recorded as '{auth or 'unknown'}'; internet exposure is {'marked' if exposed else 'not marked'} in the reviewed model.",
                TECHNIQUES["S"], component,
            )
        if connected or store_like or jewel:
            add_event(
                "T", [component_id], name,
                f"A compromised identity or connected workload may alter data, configuration, or code associated with {name}.",
                f"The component has {'reviewed connections' if connected else 'no recorded connections'} and is {'marked as a crown jewel' if jewel else 'not marked as a crown jewel'}.",
                TECHNIQUES["T"], component,
                [flow.get("id", "") for flow in links],
            )
        if jewel or "identity" in kind or "auth" in kind or "audit" in _text(component.get("details")).lower():
            add_event(
                "R", [component_id], name,
                f"If protected audit records are absent or incomplete, a user or workload may deny an action involving {name} without enough evidence to investigate it.",
                "The architecture description does not establish tamper-resistant audit coverage; confirm event fields, retention, and access controls with the system owner.",
                TECHNIQUES["R"], component,
            )
        if high_sensitivity or jewel or store_like:
            add_event(
                "I", [component_id], name,
                f"Sensitive data associated with {name} may be accessed or transferred by an unauthorized identity or workload.",
                f"The component is {'marked as a crown jewel' if jewel else 'classified as ' + (sensitivity or 'unknown')}; verify its access paths and data handling controls.",
                TECHNIQUES["I"], component,
                [flow.get("id", "") for flow in links],
            )
        if exposed or any(word in kind for word in ("api", "web", "gateway", "service")):
            add_event(
                "D", [component_id], name,
                f"An attacker may degrade the availability of {name} through excessive or resource-intensive requests.",
                "The component is internet-exposed or its type indicates a request-serving service; confirm upstream capacity, throttling, and recovery controls.",
                TECHNIQUES["D"], component,
            )
        if exposed or "identity" in kind or "admin" in name.lower() or auth.lower() in {"unknown", "none"}:
            add_event(
                "E", [component_id], name,
                f"A weakness in authorization or privilege boundaries around {name} may let an attacker gain capabilities beyond the intended role.",
                f"Authentication is recorded as '{auth or 'unknown'}'; validate privilege separation and administrative paths.",
                TECHNIQUES["E"], component,
            )

    for flow in flows:
        flow_id = _text(flow.get("id"))
        source = by_id.get(_text(flow.get("source")), {})
        target = by_id.get(_text(flow.get("target")), {})
        source_name = _text(source.get("name")) or "Unknown source"
        target_name = _text(target.get("name")) or "Unknown destination"
        label = _text(flow.get("label")) or _text(flow.get("purpose")) or "data flow"
        sensitivity = _text(flow.get("data_sensitivity")).lower()
        protection = _text(flow.get("transport_protection")).lower()
        flow_auth = _text(flow.get("authentication"))
        boundary = flow.get("crosses_trust_boundary") is True
        context = {
            "purpose": _text(flow.get("purpose")),
            "data_type": _text(flow.get("data_type")),
            "data_sensitivity": _text(flow.get("data_sensitivity")) or "Unknown",
            "protocol": _text(flow.get("protocol")) or "Unknown",
            "transport_protection": _text(flow.get("transport_protection")) or "Unknown",
            "authentication": flow_auth or "Unknown",
            "crosses_trust_boundary": boundary,
        }
        evidence = (
            f"Reviewed flow {flow_id}: {source_name} → {target_name}; {label}. "
            f"Sensitivity={context['data_sensitivity']}; transport protection={context['transport_protection']}; "
            f"protocol={context['protocol']}; authentication={context['authentication']}; "
            f"trust-boundary crossing={'marked' if boundary else 'not marked'}."
        )
        risk_component = target if target.get("crown_jewel") else source
        if boundary and flow_auth.lower() in {"", "unknown", "none", "not specified", "not applicable"}:
            add_event(
                "S", [flow_id], f"{source_name} → {target_name}",
                f"An untrusted party or workload may be able to impersonate a permitted participant on the {label} connection from {source_name} to {target_name}.",
                evidence + " Confirm the identity mechanism, mutual authentication requirements, and which principals can initiate this flow.",
                TECHNIQUES["S"], risk_component, [flow_id], flow_context=context,
            )
        if sensitivity in {"confidential", "restricted"} and protection != "encrypted":
            protection_note = "marked unencrypted" if protection == "unencrypted" else "not confirmed as encrypted"
            add_event(
                "I", [flow_id], f"{source_name} → {target_name}",
                f"Confidential or restricted data on the {label} connection may be exposed in transit because transport protection is {protection_note}.",
                evidence + " Validate the data classification, encryption in transit, key handling, and any protected network segments before treating this as a gap.",
                TECHNIQUES["I"], risk_component, [flow_id], flow_context=context,
            )
        if boundary and protection in {"unencrypted", "unknown"}:
            transport_note = "marked unencrypted" if protection == "unencrypted" else "not specified"
            add_event(
                "T", [flow_id], f"{source_name} → {target_name}",
                f"Data or commands on the boundary-crossing {label} connection may be altered in transit because transport integrity protection is {transport_note}.",
                evidence + " Confirm protocol integrity protections, endpoint validation, and whether application-level signing or equivalent controls apply.",
                TECHNIQUES["T"], risk_component, [flow_id], flow_context=context,
            )

    route_pairs = [
        (exposure, jewel) for exposure in exposures for jewel in jewels
        if exposure["id"] != jewel["id"]
    ]
    route_searches = 0
    path_search_truncated = False
    simulations: list[dict[str, Any]] = []
    simulation_omitted = 0
    flows_by_id = {_text(flow.get("id")): flow for flow in flows if _text(flow.get("id"))}
    for pair_index, (exposure, jewel) in enumerate(route_pairs):
        if pair_index >= MAX_ROUTE_SEARCHES:
            path_search_truncated = True
            break
        routes, truncated = _routes_to_jewel(exposure["id"], jewel["id"], flows)
        route_searches += 1
        path_search_truncated = path_search_truncated or truncated
        for nodes, flow_ids in routes:
            route_id = _stable_id("SIM", [exposure["id"], jewel["id"], *flow_ids])
            prior_simulation = previous_simulations.get(route_id, {})
            if len(simulations) < MAX_ILLUSTRATIVE_SIMULATIONS:
                steps = []
                questions = [
                    "Confirm every modeled connection exists and is permitted in this direction.",
                    "Validate identity, segmentation, and authorization controls at each handoff.",
                    "Identify telemetry that could confirm or refute each modeled transition.",
                ]
                for sequence, flow_id in enumerate(flow_ids, start=1):
                    flow = flows_by_id.get(flow_id, {})
                    source_component = by_id.get(_text(flow.get("source")), {})
                    target_component = by_id.get(_text(flow.get("target")), {})
                    protection = _text(flow.get("transport_protection")) or "Unknown"
                    sensitivity_value = _text(flow.get("data_sensitivity")) or "Unknown"
                    authentication_value = _text(flow.get("authentication")) or "Unknown"
                    boundary_value = flow.get("crosses_trust_boundary") is True
                    attention = []
                    if boundary_value and authentication_value.casefold() in {"unknown", "none", "not specified"}:
                        attention.append("Boundary crossing marked; flow authentication is unknown or absent")
                    if sensitivity_value.casefold() in {"confidential", "restricted"} and protection.casefold() != "encrypted":
                        attention.append("Sensitive data marked; encryption in transit is not confirmed")
                    if boundary_value and protection.casefold() == "unencrypted":
                        attention.append("Boundary crossing and unencrypted transport are both marked")
                    steps.append({
                        "sequence": sequence,
                        "flow_id": flow_id,
                        "source": _text(source_component.get("name")) or _text(flow.get("source")),
                        "target": _text(target_component.get("name")) or _text(flow.get("target")),
                        "label": _text(flow.get("label")) or _text(flow.get("purpose")) or "Data flow",
                        "data_type": _text(flow.get("data_type")) or "Not specified",
                        "data_sensitivity": sensitivity_value,
                        "protocol": _text(flow.get("protocol")) or "Unknown",
                        "transport_protection": protection,
                        "authentication": authentication_value,
                        "crosses_trust_boundary": boundary_value,
                        "attention": attention,
                    })
                if any(step["attention"] for step in steps):
                    questions.append("Validate the flagged flow attributes and any compensating controls with the system owner.")
                simulations.append({
                    "id": route_id,
                    "entry_component": _text(exposure.get("name")) or exposure["id"],
                    "crown_jewel": _text(jewel.get("name")) or jewel["id"],
                    "component_path": [_text(by_id[node].get("name")) or node for node in nodes if node in by_id],
                    "steps": steps,
                    "scenario": f"Illustrative modeled route from {exposure.get('name', exposure['id'])} to crown jewel {jewel.get('name', jewel['id'])}, following only the directed connections in the reviewed architecture.",
                    "assumptions": "This is a deterministic route illustration, not an attack simulation. It does not execute code, send traffic, validate access, inspect customer telemetry, or establish exploitability.",
                    "validation_questions": questions[:5],
                    "status": prior_simulation.get("status") if prior_simulation.get("status") in REVIEW_STATUSES else "Needs review",
                    "analyst_notes": _text(prior_simulation.get("analyst_notes"))[:2000],
                })
            else:
                simulation_omitted += 1
            for node_id in nodes:
                component = by_id.get(node_id)
                if not component:
                    continue
                route_names = [by_id[node].get("name", node) for node in nodes if node in by_id]
                add_event(
                    "LM",
                    [node_id, jewel["id"]],
                    component.get("name", node_id),
                    f"If the internet-exposed component {exposure.get('name', exposure['id'])} is compromised, the diagram shows a route through this component toward crown jewel {jewel.get('name', jewel['id'])}.",
                    f"Modeled path: {' → '.join(route_names)}. Confirm each connection direction, trust boundary, service identity, and segmentation rule. This is not evidence that the path is exploitable or was traversed.",
                    TECHNIQUES["LM"],
                    component,
                    flow_ids,
                    str(jewel.get("name", "")),
                )

    maestro_events, maestro_omitted = _build_maestro_events(components, flows, previous)

    priority_order = {"P1": 0, "P2": 1, "P3": 2}
    category_order = {category: index for index, category in enumerate(STRIDE_LM)}
    events.sort(key=lambda event: (
        priority_order.get(event.get("priority"), 3),
        category_order.get(event.get("category"), 99),
        event.get("element_name", "").casefold(),
        event.get("id", ""),
    ))
    omitted = max(0, len(events) - MAX_THREAT_EVENTS)
    events = events[:MAX_THREAT_EVENTS]
    counts = {category: 0 for category in STRIDE_LM}
    for event in events:
        counts[event["category"]] += 1
    return {
        "created_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "method": "STRIDE-LM architecture review candidates",
        "business_context": _text(business_context)[:4000],
        "catalog_sha256": catalog.get("sha256", ""),
        "catalog_retrieved_at": catalog.get("retrieved_at", ""),
        "event_count": len(events),
        "omitted_events": omitted,
        "category_counts": counts,
        "path_searches": route_searches,
        "path_search_truncated": path_search_truncated,
        "limitations": (
            "Generated candidates are not confirmed vulnerabilities or incidents. Review architecture fields, trust boundaries, and every scenario with the system owner. No customer telemetry was queried."
            + (" Path enumeration reached its processing budget; some exposed-to-crown-jewel routes may be absent." if path_search_truncated else "")
            + " At most three modeled routes are reported for each exposed-component and crown-jewel pair."
        ),
        "events": events,
        "illustrative_simulations": simulations,
        "illustrative_simulations_omitted": simulation_omitted,
        "maestro_method": "CSA MAESTRO seven-layer architecture review prompts, using analyst component mappings",
        "maestro_source_url": MAESTRO_SOURCE,
        "cloud_threat_model_source_url": CLOUD_THREAT_MODEL_SOURCE,
        "maestro_events": maestro_events,
        "maestro_omitted_events": maestro_omitted,
    }
