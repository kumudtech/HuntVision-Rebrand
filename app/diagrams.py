from __future__ import annotations

import base64
import html
import io
import re
import urllib.parse
import zipfile
import zlib
from xml.etree.ElementTree import Element

from defusedxml import ElementTree as SafeET

MAX_XML_BYTES = 12 * 1024 * 1024
MAX_COMPONENTS = 500
MAX_FLOWS = 2000
MAESTRO_LAYER_IDS = {"L1", "L2", "L3", "L4", "L5", "L6", "L7"}


def _tag(element: Element) -> str:
    return element.tag.rsplit("}", 1)[-1]


def _clean_label(value: str) -> str:
    value = html.unescape(value or "")
    value = re.sub(r"<br\s*/?>", " ", value, flags=re.IGNORECASE)
    value = re.sub(r"<[^>]*>", " ", value)
    value = re.sub(r"\s+", " ", value).strip()
    return value[:500]


def _read_zip_xml(data: bytes) -> bytes | None:
    if not data.startswith(b"PK"):
        return None
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as archive:
            candidates = [info for info in archive.infolist()
                          if not info.is_dir() and info.filename.lower().endswith((".drawio", ".xml"))]
            for info in candidates:
                if info.file_size > MAX_XML_BYTES or info.compress_size == 0 and info.file_size > 0:
                    raise ValueError("The diagram archive contains an oversized XML file.")
                if info.compress_size and info.file_size / info.compress_size > 150:
                    raise ValueError("The diagram archive has an unsafe compression ratio.")
                with archive.open(info) as member:
                    content = member.read(MAX_XML_BYTES + 1)
                if len(content) > MAX_XML_BYTES:
                    raise ValueError("The diagram XML is larger than the 12 MB processing limit.")
                return content
    except zipfile.BadZipFile as exc:
        raise ValueError("The uploaded archive is not a valid draw.io file.") from exc
    return None


def _inflate_diagram(text: str) -> bytes:
    try:
        encoded = urllib.parse.unquote(text.strip())
        packed = base64.b64decode(encoded, validate=True)
        inflater = zlib.decompressobj(-15)
        output = inflater.decompress(packed, MAX_XML_BYTES + 1)
        if len(output) > MAX_XML_BYTES or inflater.unconsumed_tail:
            raise ValueError("The compressed diagram expands beyond the 12 MB processing limit.")
        output += inflater.flush()
        if len(output) > MAX_XML_BYTES:
            raise ValueError("The compressed diagram expands beyond the 12 MB processing limit.")
        if not inflater.eof:
            raise ValueError("The compressed diagram is incomplete.")
        return output
    except (ValueError, zlib.error) as exc:
        if isinstance(exc, ValueError) and str(exc).startswith("The "):
            raise
        raise ValueError("The draw.io diagram could not be decoded. Save it as uncompressed XML and try again.") from exc


def _parse_xml(data: bytes) -> Element:
    if len(data) > MAX_XML_BYTES:
        raise ValueError("The diagram XML is larger than the 12 MB processing limit.")
    try:
        return SafeET.fromstring(data, forbid_dtd=True)
    except Exception as exc:
        raise ValueError("The file is not valid draw.io XML. Export the diagram as XML and try again.") from exc


def _models(root: Element) -> list[Element]:
    if _tag(root) == "mxGraphModel":
        return [root]
    models: list[Element] = []
    for element in root.iter():
        if _tag(element) == "mxGraphModel":
            models.append(element)
        elif _tag(element) == "diagram" and not list(element) and (element.text or "").strip():
            decoded = _inflate_diagram(element.text or "")
            nested = _parse_xml(decoded)
            if _tag(nested) == "mxGraphModel":
                models.append(nested)
            else:
                models.extend(_models(nested))
    return models


def _kind(label: str, style: str) -> str:
    text = f"{label} {style}".lower()
    labels = (
        (("identity", "identity provider", "idp", "sso", "directory", "auth"), "identity"),
        (("database", "sql", "postgres", "mysql", "dynamodb", "rds"), "database"),
        (("storage", "bucket", "blob", "object store", "file share"), "storage"),
        (("firewall", "waf", "gateway", "load balancer", "proxy"), "network boundary"),
        (("api", "application", "web app", "service", "microservice"), "application"),
        (("cloud", "aws", "azure", "gcp", "saas", "third party", "vendor"), "external service"),
        (("user", "employee", "administrator", "customer", "operator"), "user"),
        (("endpoint", "laptop", "workstation", "server", "host"), "compute"),
    )
    for needles, name in labels:
        if any(needle in text for needle in needles):
            return name
    return "component"


def parse_drawio(data: bytes) -> dict:
    data = _read_zip_xml(data) or data
    root = _parse_xml(data)
    models = _models(root)
    if not models and _tag(root) == "mxfile":
        raise ValueError("No readable draw.io page was found in the upload.")
    if not models:
        raise ValueError("No draw.io graph model was found. Upload a .drawio file or export the diagram as XML.")

    components: dict[str, dict] = {}
    raw_edges: list[dict] = []
    parent_of: dict[str, str] = {}
    cell_parents: set[str] = set()
    for model in models:
        object_wrappers = {}
        for possible_wrapper in model.iter():
            if _tag(possible_wrapper) in {"object", "UserObject"}:
                for child in list(possible_wrapper):
                    if _tag(child) == "mxCell":
                        object_wrappers[child] = possible_wrapper
        for wrapper in model.iter():
            if _tag(wrapper) != "mxCell":
                continue
            attrs = wrapper.attrib
            cell_id = attrs.get("id", "")
            if not cell_id or cell_id in {"0", "1"}:
                continue
            parent = attrs.get("parent", "")
            if parent:
                parent_of[cell_id] = parent
                cell_parents.add(parent)
            object_node = object_wrappers.get(wrapper)
            label = _clean_label(attrs.get("value", ""))
            if not label and object_node is not None:
                label = _clean_label(object_node.attrib.get("label") or object_node.attrib.get("name") or "")
            if attrs.get("edge") == "1":
                raw_edges.append({
                    "id": cell_id,
                    "source": attrs.get("source", ""),
                    "target": attrs.get("target", ""),
                    "label": label,
                })
            elif attrs.get("vertex") == "1":
                style = attrs.get("style", "")
                components[cell_id] = {
                    "id": cell_id,
                    "name": label or f"Component {cell_id}",
                    "kind": _kind(label, style),
                    "trust_zone": "",
                    "internet_exposed": any(word in f"{label} {style}".lower()
                                             for word in ("internet", "public facing", "public-facing", "external")),
                    "authentication": "Unknown",
                    "data_sensitivity": "Unknown",
                    "crown_jewel": False,
                    "details": "",
                }

    # Parent vertices with children are treated as zones; their children inherit that label.
    for component_id, component in list(components.items()):
        if component_id in cell_parents:
            continue
        parent_id = parent_of.get(component_id, "")
        if parent_id in components and parent_id != component_id:
            component["trust_zone"] = components[parent_id]["name"]

    flows = []
    for edge in raw_edges:
        if edge["source"] in components and edge["target"] in components:
            flows.append({
                "id": edge["id"],
                "source": edge["source"],
                "target": edge["target"],
                "label": edge["label"],
            })
    if not components:
        raise ValueError("No labeled architecture components were found in the diagram.")
    if len(components) > MAX_COMPONENTS or len(flows) > MAX_FLOWS:
        raise ValueError("The diagram exceeds the MVP limit of 500 components or 2,000 connections.")
    return validate_architecture({"components": list(components.values()), "flows": flows})


def validate_architecture(value: object) -> dict:
    if not isinstance(value, dict):
        raise ValueError("Architecture data must be a JSON object.")
    components = value.get("components")
    flows = value.get("flows", [])
    if not isinstance(components, list) or not isinstance(flows, list):
        raise ValueError("Architecture data needs components and flows lists.")
    if not components or len(components) > MAX_COMPONENTS or len(flows) > MAX_FLOWS:
        raise ValueError("Architecture must contain 1–500 components and no more than 2,000 connections.")
    cleaned_components = []
    ids: set[str] = set()
    text_fields = ("name", "kind", "trust_zone", "authentication", "data_sensitivity", "details")
    for i, component in enumerate(components):
        if not isinstance(component, dict):
            raise ValueError(f"Component {i + 1} is not an object.")
        component_id = str(component.get("id") or f"component-{i + 1}")[:100]
        if component_id in ids:
            raise ValueError("Component IDs must be unique.")
        ids.add(component_id)
        item = {key: str(component.get(key, "") or "")[:1000] for key in text_fields}
        item["id"] = component_id
        item["name"] = item["name"].strip()[:200]
        if not item["name"]:
            raise ValueError(f"Component {i + 1} needs a name.")
        item["internet_exposed"] = component.get("internet_exposed") is True
        item["crown_jewel"] = component.get("crown_jewel") is True
        raw_layers = component.get("maestro_layers", [])
        item["maestro_layers"] = sorted({str(layer).upper() for layer in raw_layers if str(layer).upper() in MAESTRO_LAYER_IDS})[:7] if isinstance(raw_layers, list) else []
        item["cloud_provider"] = str(component.get("cloud_provider", "") or "")[:120]
        item["cloud_service_model"] = str(component.get("cloud_service_model", "") or "")[:80]
        item["business_impact"] = str(component.get("business_impact", "") or "")[:600]
        item["existing_controls"] = str(component.get("existing_controls", "") or "")[:1200]
        cleaned_components.append(item)
    cleaned_flows = []
    flow_ids: set[str] = set()
    components_by_id = {component["id"]: component for component in cleaned_components}
    sensitivity_values = {"unknown", "public", "internal", "confidential", "restricted"}
    protection_values = {"unknown", "encrypted", "unencrypted"}
    for i, flow in enumerate(flows):
        if not isinstance(flow, dict):
            raise ValueError(f"Connection {i + 1} is not an object.")
        source, target = str(flow.get("source", "")), str(flow.get("target", ""))
        if source not in ids or target not in ids:
            raise ValueError(f"Connection {i + 1} points to a component that is not in this assessment.")
        flow_id = str(flow.get("id") or f"flow-{i + 1}")[:100]
        if not flow_id or flow_id in flow_ids:
            raise ValueError("Connection IDs must be unique.")
        flow_ids.add(flow_id)
        source_zone = components_by_id[source].get("trust_zone", "").strip()
        target_zone = components_by_id[target].get("trust_zone", "").strip()
        inferred_boundary = bool(source_zone and target_zone and source_zone.casefold() != target_zone.casefold())
        sensitivity = str(flow.get("data_sensitivity", "Unknown") or "Unknown").strip()
        if sensitivity.casefold() not in sensitivity_values:
            sensitivity = "Unknown"
        protection = str(flow.get("transport_protection", "Unknown") or "Unknown").strip()
        if protection.casefold() not in protection_values:
            protection = "Unknown"
        boundary_crossing = flow.get("crosses_trust_boundary") is True if "crosses_trust_boundary" in flow else inferred_boundary
        cleaned_flows.append({
            "id": flow_id,
            "source": source,
            "target": target,
            "label": str(flow.get("label", "") or "")[:500],
            "purpose": str(flow.get("purpose", "") or "")[:500],
            "data_type": str(flow.get("data_type", "") or "")[:200],
            "data_sensitivity": sensitivity.title(),
            "protocol": str(flow.get("protocol", "") or "")[:120],
            "transport_protection": protection.title(),
            "authentication": str(flow.get("authentication", "") or "")[:250],
            "crosses_trust_boundary": boundary_crossing,
        })
    result = {"components": cleaned_components, "flows": cleaned_flows}
    extraction = value.get("extraction")
    if isinstance(extraction, dict):
        method = str(extraction.get("method", ""))[:40]
        source_format = str(extraction.get("source_format", ""))[:20]
        notes = extraction.get("notes", [])
        if method and isinstance(notes, list):
            result["extraction"] = {
                "method": method,
                "source_format": source_format,
                "notes": [str(note)[:300] for note in notes[:5]],
            }
    return result
