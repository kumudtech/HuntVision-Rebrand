from __future__ import annotations

import hashlib
import json
import os
import re
import tempfile
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from app import store

ATTACK_URL = "https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/enterprise-attack/enterprise-attack.json"
CATALOG_KIND = "attack_enterprise"
ATTACK_CATALOGS = {
    "attack_enterprise": {
        "domain": "enterprise-attack",
        "url": ATTACK_URL,
        "title": "Enterprise",
    },
    "attack_ics": {
        "domain": "ics-attack",
        "url": "https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/ics-attack/ics-attack.json",
        "title": "ICS",
    },
    "attack_mobile": {
        "domain": "mobile-attack",
        "url": "https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/mobile-attack/mobile-attack.json",
        "title": "Mobile",
    },
}
MAX_SOURCE_BYTES = 75 * 1024 * 1024


def catalog_path(sha256: str | None = None, kind: str = CATALOG_KIND) -> Path:
    if kind not in ATTACK_CATALOGS:
        raise ValueError("Unknown ATT&CK catalog domain.")
    if sha256:
        if not re.fullmatch(r"[a-f0-9]{64}", sha256):
            raise ValueError("Catalog digest must be a 64-character SHA-256 value.")
        return store.data_dir() / "catalogs" / kind / f"{sha256}.json"
    if kind == CATALOG_KIND:
        return store.data_dir() / "attack_catalog.json"
    return store.data_dir() / "catalogs" / kind / "active.json"


def _empty_catalog(kind: str = CATALOG_KIND) -> dict[str, Any]:
    source = ATTACK_CATALOGS[kind]
    return {
        "catalog_id": "",
        "catalog_kind": kind,
        "domain": source["domain"],
        "source_url": source["url"],
        "retrieved_at": "",
        "sha256": "",
        "technique_count": 0,
        "techniques": {},
        "profiles": {"groups": {}, "software": {}, "campaigns": {}},
    }


def _read_json(path: Path) -> dict[str, Any] | None:
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return None
    return value if isinstance(value, dict) else None


def _write_snapshot(value: dict[str, Any]) -> None:
    kind = str(value.get("catalog_kind") or CATALOG_KIND)
    target = catalog_path(value.get("sha256"), kind)
    target.parent.mkdir(parents=True, exist_ok=True)
    existing = _read_json(target) if target.exists() else None
    if existing and int(existing.get("normalization_version", 1) or 1) >= int(value.get("normalization_version", 1) or 1):
        return
    with tempfile.NamedTemporaryFile(
        mode="w", encoding="utf-8", dir=target.parent, prefix=".catalog-", suffix=".tmp", delete=False
    ) as temporary:
        temporary.write(json.dumps(value, ensure_ascii=False, separators=(",", ":")))
        temp_path = Path(temporary.name)
    try:
        os.replace(temp_path, target)
    finally:
        temp_path.unlink(missing_ok=True)


def _load_legacy_catalog() -> dict[str, Any] | None:
    legacy = _read_json(catalog_path())
    if not legacy or not legacy.get("sha256"):
        return legacy
    if not re.fullmatch(r"[a-f0-9]{64}", str(legacy["sha256"])):
        return None
    legacy.setdefault("catalog_id", f"{CATALOG_KIND}:{legacy['sha256']}")
    legacy.setdefault("catalog_kind", CATALOG_KIND)
    legacy.setdefault("domain", ATTACK_CATALOGS[CATALOG_KIND]["domain"])
    legacy.setdefault("profiles", {"groups": {}, "software": {}, "campaigns": {}})
    _write_snapshot(legacy)
    store.record_catalog_snapshot(
        CATALOG_KIND,
        str(legacy.get("source_url") or ATTACK_URL),
        str(legacy.get("retrieved_at") or datetime.now(timezone.utc).isoformat(timespec="seconds")),
        str(legacy["sha256"]),
        int(legacy.get("technique_count", len(legacy.get("techniques", {})))),
    )
    return legacy


def load_catalog(sha256: str | None = None, kind: str = CATALOG_KIND) -> dict[str, Any]:
    if kind not in ATTACK_CATALOGS:
        raise ValueError("Unknown ATT&CK catalog domain.")
    snapshot = store.get_catalog_snapshot(kind, sha256) if sha256 else store.get_catalog_snapshot(kind)
    if snapshot:
        value = _read_json(catalog_path(snapshot["sha256"], kind))
        if value:
            return value

    if kind == CATALOG_KIND:
        legacy = _load_legacy_catalog()
        if legacy and (not sha256 or legacy.get("sha256") == sha256):
            return legacy
    return _empty_catalog(kind)


def _external_id(obj: dict[str, Any], prefix: str) -> str:
    return next(
        (
            str(ref.get("external_id"))
            for ref in (obj.get("external_references") or [])
            if ref.get("source_name") == "mitre-attack"
            and str(ref.get("external_id", "")).startswith(prefix)
        ),
        "",
    )


def _attack_url(obj: dict[str, Any], attack_id: str, kind: str = "techniques") -> str:
    return next(
        (
            str(ref.get("url", ""))
            for ref in (obj.get("external_references") or [])
            if ref.get("source_name") == "mitre-attack" and ref.get("external_id") == attack_id
        ),
        f"https://attack.mitre.org/{kind}/{attack_id.replace('.', '/')}/",
    )


def _profile_kind(obj: dict[str, Any], domain: str) -> tuple[str, str] | None:
    object_type = obj.get("type")
    if object_type == "intrusion-set":
        return "groups", "G"
    if object_type == "campaign":
        return "campaigns", "C"
    if object_type in {"malware", "tool", "software"} and domain in (obj.get("x_mitre_domains") or []):
        return "software", "S"
    return None


def _build_catalog(
    source: dict[str, Any], raw: bytes, retrieved_at: str, catalog_kind: str = CATALOG_KIND,
    source_url: str | None = None, release_version: str = "",
) -> dict[str, Any]:
    catalog_source = ATTACK_CATALOGS[catalog_kind]
    domain = catalog_source["domain"]
    kill_chain_name = {
        "enterprise-attack": "mitre-attack",
        "ics-attack": "mitre-ics-attack",
        "mobile-attack": "mitre-mobile-attack",
    }.get(domain, "mitre-attack")
    techniques: dict[str, dict[str, Any]] = {}
    mitigations: dict[str, dict[str, Any]] = {}
    data_components: dict[str, dict[str, Any]] = {}
    data_sources: dict[str, dict[str, Any]] = {}
    detection_strategies: dict[str, dict[str, Any]] = {}
    analytics: dict[str, dict[str, Any]] = {}
    assets: dict[str, dict[str, Any]] = {}
    profiles: dict[str, dict[str, dict[str, Any]]] = {"groups": {}, "software": {}, "campaigns": {}}
    objects_by_ref: dict[str, tuple[str, str]] = {}

    for obj in source.get("objects", []):
        if not isinstance(obj, dict) or obj.get("revoked") or obj.get("x_mitre_deprecated"):
            continue
        domains = obj.get("x_mitre_domains") or []
        if domain not in domains:
            continue
        stix_id = str(obj.get("id", ""))
        if obj.get("type") == "attack-pattern":
            attack_id = _external_id(obj, "T")
            if not attack_id:
                continue
            tactics = sorted(
                {
                    str(phase.get("phase_name", "")).replace("-", " ").title()
                    for phase in (obj.get("kill_chain_phases") or [])
                    if phase.get("kill_chain_name") == kill_chain_name
                }
            )
            techniques[attack_id] = {
                "id": attack_id,
                "name": str(obj.get("name", ""))[:300],
                "description": str(obj.get("description", ""))[:4000],
                "detection": str(obj.get("x_mitre_detection", ""))[:4000],
                "tactics": tactics,
                "platforms": sorted(str(value)[:80] for value in (obj.get("x_mitre_platforms") or [])[:30]),
                "data_sources": sorted(str(value)[:180] for value in (obj.get("x_mitre_data_sources") or [])[:30]),
                "mitigation_ids": [],
                "data_components": [],
                "analytic_ids": [],
                "detection_strategy_ids": [],
                "url": _attack_url(obj, attack_id),
            }
            objects_by_ref[stix_id] = ("techniques", attack_id)
            continue

        object_type = str(obj.get("type", ""))
        generic_kind = {
            "x-mitre-data-component": "data_components",
            "x-mitre-data-source": "data_sources",
            "x-mitre-detection-strategy": "detection_strategies",
            "x-mitre-analytic": "analytics",
            "x-mitre-asset": "assets",
        }.get(object_type)
        if generic_kind:
            prefix = {
                "data_components": "DC", "data_sources": "DS",
                "detection_strategies": "DS", "analytics": "AN", "assets": "A",
            }[generic_kind]
            external_id = _external_id(obj, prefix)
            if not external_id:
                extension_id = {
                    "data_components": "x_mitre_data_component_id",
                    "data_sources": "x_mitre_data_source_id",
                    "detection_strategies": "x_mitre_detection_strategy_id",
                    "analytics": "x_mitre_analytic_id",
                    "assets": "x_mitre_asset_id",
                }[generic_kind]
                external_id = str(obj.get(extension_id, "")).strip()
            if not external_id:
                external_id = f"{prefix}-{stix_id.rsplit('-', 1)[-1][:16]}"
            collection = {
                "data_components": data_components,
                "data_sources": data_sources,
                "detection_strategies": detection_strategies,
                "analytics": analytics,
                "assets": assets,
            }[generic_kind]
            collection[external_id] = {
                "id": external_id,
                "name": str(obj.get("name", external_id))[:300],
                "description": str(obj.get("description", ""))[:2400],
                "technique_ids": [],
                "related_ids": [],
                "analytic_refs": [
                    str(value) for value in (obj.get("x_mitre_analytic_refs") or [])
                    if isinstance(value, str)
                ] if generic_kind == "detection_strategies" else [],
                "log_source_references": [
                    dict(value) for value in (obj.get("x_mitre_log_source_references") or [])
                    if isinstance(value, dict)
                ] if generic_kind == "analytics" else [],
                "log_sources": [
                    dict(value) for value in (obj.get("x_mitre_log_sources") or [])
                    if isinstance(value, dict)
                ] if generic_kind == "data_components" else [],
                "data_source_ref": str(obj.get("x_mitre_data_source_ref") or "")
                    if generic_kind == "data_components" else "",
                "url": _attack_url(obj, external_id, generic_kind.replace("_", "-")),
            }
            objects_by_ref[stix_id] = (generic_kind, external_id)
            continue

        if object_type == "course-of-action":
            if domain not in domains:
                continue
            mitigation_id = _external_id(obj, "M")
            if mitigation_id:
                mitigations[mitigation_id] = {
                    "id": mitigation_id,
                    "name": str(obj.get("name", mitigation_id))[:300],
                    "description": str(obj.get("description", ""))[:2400],
                    "technique_ids": [],
                    "url": _attack_url(obj, mitigation_id, "mitigations"),
                }
                objects_by_ref[stix_id] = ("mitigations", mitigation_id)
            continue

        kind_prefix = _profile_kind(obj, domain)
        if not kind_prefix:
            continue
        kind, prefix = kind_prefix
        external_id = _external_id(obj, prefix)
        if not external_id:
            continue
        aliases = obj.get("aliases") or []
        if not isinstance(aliases, list):
            aliases = []
        url_kind = {"groups": "groups", "software": "software", "campaigns": "campaigns"}[kind]
        profiles[kind][external_id] = {
            "id": external_id,
            "name": str(obj.get("name", ""))[:300],
            "description": str(obj.get("description", ""))[:1600],
            "aliases": sorted({str(value).strip()[:160] for value in aliases if isinstance(value, str) and value.strip()})[:20],
            "software_type": str(obj.get("x_mitre_type") or obj.get("type") or "")[:40] if kind == "software" else "",
            "platforms": sorted(str(value)[:80] for value in (obj.get("x_mitre_platforms") or [])[:30]),
            "first_seen": str(obj.get("first_seen") or obj.get("x_mitre_first_seen") or "")[:30],
            "last_seen": str(obj.get("last_seen") or obj.get("x_mitre_last_seen") or "")[:30],
            "technique_ids": [],
            "software_ids": [],
            "url": _attack_url(obj, external_id, url_kind),
        }
        objects_by_ref[stix_id] = (kind, external_id)

    data_sources_by_component: dict[str, set[str]] = {}
    for component_id, component in data_components.items():
        source_ref = str(component.get("data_source_ref") or "")
        source_obj = objects_by_ref.get(source_ref)
        if source_obj and source_obj[0] == "data_sources":
            data_sources_by_component.setdefault(component_id, set()).add(source_obj[1])

    for strategy in detection_strategies.values():
        for analytic_ref in strategy.get("analytic_refs", []):
            analytic_obj = objects_by_ref.get(analytic_ref)
            if analytic_obj and analytic_obj[0] == "analytics":
                strategy["related_ids"].append(analytic_obj[1])
    for analytic in analytics.values():
        for log_ref in analytic.get("log_source_references", []):
            component_ref = str(log_ref.get("x_mitre_data_component_ref") or "")
            component_obj = objects_by_ref.get(component_ref)
            if component_obj and component_obj[0] == "data_components":
                log_ref["data_component_id"] = component_obj[1]
                analytic["related_ids"].append(component_obj[1])
                data_components[component_obj[1]]["related_ids"].append(analytic["id"])

    for relation in source.get("objects", []):
        if not isinstance(relation, dict) or relation.get("type") != "relationship" or relation.get("revoked"):
            continue
        if relation.get("relationship_type") != "has":
            continue
        source_obj = objects_by_ref.get(str(relation.get("source_ref", "")))
        target_obj = objects_by_ref.get(str(relation.get("target_ref", "")))
        if source_obj and target_obj and source_obj[0] == "data_sources" and target_obj[0] == "data_components":
            data_sources_by_component.setdefault(target_obj[1], set()).add(source_obj[1])

    def link_component(technique_id: str, component_id: str, analytic_id: str = "") -> None:
        component = data_components.get(component_id)
        technique = techniques.get(technique_id)
        if not component or not technique:
            return
        technique["data_components"].append(component_id)
        component["technique_ids"].append(technique_id)
        source_ids = data_sources_by_component.get(component_id, set())
        component.setdefault("data_source_ids", []).extend(source_ids)
        technique["data_sources"].extend(
            str(data_sources.get(source_id, {}).get("name") or source_id)
            for source_id in source_ids
        )
        if analytic_id:
            technique["analytic_ids"].append(analytic_id)
            component.setdefault("analytic_ids", []).append(analytic_id)

    for relation in source.get("objects", []):
        if not isinstance(relation, dict) or relation.get("type") != "relationship" or relation.get("revoked"):
            continue
        source_ref = str(relation.get("source_ref", ""))
        target_ref = str(relation.get("target_ref", ""))
        source_obj = objects_by_ref.get(source_ref)
        target_obj = objects_by_ref.get(target_ref)
        relationship = relation.get("relationship_type")
        if not source_obj or not target_obj:
            continue
        source_kind, source_id = source_obj
        target_kind, target_id = target_obj
        if relationship == "uses" and target_kind == "techniques":
            if source_kind in profiles:
                profiles[source_kind][source_id]["technique_ids"].append(target_id)
        elif relationship == "uses" and source_kind == "groups" and target_kind == "software":
            profiles["groups"][source_id]["software_ids"].append(target_id)
        elif relationship in {"attributed-to", "associated-with"} and source_kind == "campaigns" and target_kind == "groups":
            profiles["campaigns"][source_id].setdefault("group_ids", []).append(target_id)
        elif relationship in {"attributed-to", "associated-with"} and source_kind == "groups" and target_kind == "campaigns":
            profiles["campaigns"][target_id].setdefault("group_ids", []).append(source_id)
        elif relationship == "mitigates" and source_kind == "mitigations" and target_kind == "techniques":
            techniques[target_id]["mitigation_ids"].append(source_id)
            mitigations[source_id]["technique_ids"].append(target_id)
        elif relationship == "detects" and source_kind == "data_components" and target_kind == "techniques":
            link_component(target_id, source_id)
        elif relationship == "detects" and source_kind == "detection_strategies" and target_kind == "techniques":
            techniques[target_id]["detection_strategy_ids"].append(source_id)
            detection_strategies[source_id]["technique_ids"].append(target_id)
            for analytic_id in detection_strategies[source_id].get("related_ids", []):
                analytic = analytics.get(analytic_id)
                if not analytic:
                    continue
                analytic["technique_ids"].append(target_id)
                techniques[target_id]["analytic_ids"].append(analytic_id)
                for component_id in analytic.get("related_ids", []):
                    link_component(target_id, component_id, analytic_id)
        elif relationship in {"detects", "uses"} and source_kind == "analytics" and target_kind == "techniques":
            techniques[target_id]["analytic_ids"].append(source_id)
            analytics[source_id]["technique_ids"].append(target_id)
            for component_id in analytics[source_id].get("related_ids", []):
                link_component(target_id, component_id, source_id)
        elif relationship in {"includes", "uses", "detects"} and source_kind in {"detection_strategies", "analytics", "data_components"} and target_kind in {"analytics", "data_components", "data_sources"}:
            left = {"detection_strategies": detection_strategies, "analytics": analytics, "data_components": data_components}[source_kind]
            left[source_id]["related_ids"].append(target_id)
        elif relationship in {"targets", "targeted-by"} and source_kind == "techniques" and target_kind == "assets":
            techniques[source_id].setdefault("asset_ids", []).append(target_id)
            assets[target_id]["technique_ids"].append(source_id)

    for kind in profiles:
        for entry in profiles[kind].values():
            entry["technique_ids"] = sorted(set(entry["technique_ids"]))
            entry["software_ids"] = sorted(set(entry["software_ids"]))
            entry["group_ids"] = sorted(set(entry.get("group_ids", [])))
    for entry in techniques.values():
        entry["mitigation_ids"] = sorted(set(entry["mitigation_ids"]))
        entry["mitigations"] = [mitigations[item]["name"] for item in entry["mitigation_ids"] if item in mitigations]
        entry["data_components"] = sorted(set(entry["data_components"]))
        entry["data_sources"] = sorted(set(entry["data_sources"]))
        entry["analytic_ids"] = sorted(set(entry.get("analytic_ids", [])))
        entry["detection_strategy_ids"] = sorted(set(entry.get("detection_strategy_ids", [])))
        entry["asset_ids"] = sorted(set(entry.get("asset_ids", [])))
    for collection in (mitigations, data_components, data_sources, detection_strategies, analytics, assets):
        for entry in collection.values():
            entry["technique_ids"] = sorted(set(entry.get("technique_ids", [])))
            entry["related_ids"] = sorted(set(entry.get("related_ids", [])))
            if "analytic_ids" in entry:
                entry["analytic_ids"] = sorted(set(entry["analytic_ids"]))
            if "data_source_ids" in entry:
                entry["data_source_ids"] = sorted(set(entry["data_source_ids"]))

    digest = hashlib.sha256(raw).hexdigest()
    return {
        "catalog_id": f"{catalog_kind}:{digest}",
        "normalization_version": 4,
        "catalog_kind": catalog_kind,
        "domain": domain,
        "source_url": source_url or catalog_source["url"],
        "release_version": release_version,
        "retrieved_at": retrieved_at,
        "sha256": digest,
        "technique_count": len(techniques),
        "profiles": profiles,
        "techniques": techniques,
        "mitigations": mitigations,
        "data_components": data_components,
        "data_sources": data_sources,
        "detection_strategies": detection_strategies,
        "analytics": analytics,
        "assets": assets,
    }


def sync_catalog(kind: str = CATALOG_KIND, version: str | None = None) -> dict[str, Any]:
    if kind not in ATTACK_CATALOGS:
        raise ValueError("Unknown ATT&CK catalog domain.")
    source = ATTACK_CATALOGS[kind]
    release_version = str(version or "").strip().removeprefix("v")
    if release_version and release_version != "latest" and not re.fullmatch(r"\d+\.\d+(?:-beta)?", release_version):
        raise ValueError("Choose a supported ATT&CK release version.")
    if release_version and release_version != "latest":
        source_url = (
            "https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/"
            f"{source['domain']}/{source['domain']}-{release_version}.json"
        )
    else:
        source_url = source["url"]
        release_version = ""
    request = urllib.request.Request(source_url, headers={"User-Agent": "HuntVision/0.2 data-sync"})
    with urllib.request.urlopen(request, timeout=45) as response:
        raw = response.read(MAX_SOURCE_BYTES + 1)
    if len(raw) > MAX_SOURCE_BYTES:
        raise RuntimeError("The upstream ATT&CK bundle exceeds the 75 MB sync limit.")
    source = json.loads(raw)
    if not isinstance(source, dict) or not isinstance(source.get("objects"), list):
        raise RuntimeError("The upstream ATT&CK response is not a valid STIX bundle.")
    retrieved_at = datetime.now(timezone.utc).isoformat(timespec="seconds")
    result = _build_catalog(source, raw, retrieved_at, kind, source_url, release_version)
    _write_snapshot(result)
    recorded = store.record_catalog_snapshot(
        kind,
        source_url,
        retrieved_at,
        result["sha256"],
        result["technique_count"],
    )
    # The snapshot file is immutable by digest. Return its original retrieval time if this exact
    # content was already ingested, while the database records the latest check separately.
    stored = _read_json(catalog_path(result["sha256"], kind)) or result
    stored["last_checked_at"] = recorded["last_checked_at"]
    return stored
