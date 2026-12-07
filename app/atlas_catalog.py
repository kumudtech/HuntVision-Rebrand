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
from urllib.parse import urlparse

import yaml

from app import store

ATLAS_KIND = "atlas"
ATLAS_LATEST_URL = "https://raw.githubusercontent.com/mitre-atlas/atlas-data/main/dist/v6/ATLAS-latest.yaml"
ATLAS_BASE_URL = "https://raw.githubusercontent.com/mitre-atlas/atlas-data/main/dist/v6/"
ATLAS_LICENSE_URL = "https://github.com/mitre-atlas/atlas-data/blob/main/LICENSE"
MAX_ATLAS_SOURCE_BYTES = 10 * 1024 * 1024
MAX_ATLAS_ENTRIES = 5000
MAX_ATLAS_RELATIONSHIPS = 25000


def atlas_catalog_path(sha256: str | None = None) -> Path:
    if sha256 and not re.fullmatch(r"[a-f0-9]{64}", sha256):
        raise ValueError("ATLAS snapshot digest must be a 64-character SHA-256 value.")
    name = f"{sha256}.json" if sha256 else "active.json"
    return store.data_dir() / "catalogs" / ATLAS_KIND / name


def _read_snapshot(path: Path) -> dict[str, Any] | None:
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return None
    return value if isinstance(value, dict) else None


def _write_snapshot(value: dict[str, Any]) -> None:
    target = atlas_catalog_path(value.get("sha256"))
    target.parent.mkdir(parents=True, exist_ok=True)
    if target.exists():
        return
    with tempfile.NamedTemporaryFile(
        mode="w", encoding="utf-8", dir=target.parent, prefix=".atlas-", suffix=".tmp", delete=False
    ) as temporary:
        temporary.write(json.dumps(value, ensure_ascii=False, separators=(",", ":")))
        temp_path = Path(temporary.name)
    try:
        os.replace(temp_path, target)
    finally:
        temp_path.unlink(missing_ok=True)


def load_atlas_catalog(sha256: str | None = None) -> dict[str, Any]:
    record = store.get_catalog_snapshot(ATLAS_KIND, sha256) if sha256 else store.get_catalog_snapshot(ATLAS_KIND)
    if record:
        value = _read_snapshot(atlas_catalog_path(record["sha256"]))
        if value:
            return value
    return {
        "catalog_kind": ATLAS_KIND,
        "framework": "MITRE ATLAS",
        "domain": "atlas",
        "source_url": ATLAS_LATEST_URL,
        "license_url": ATLAS_LICENSE_URL,
        "retrieved_at": "",
        "sha256": "",
        "content_version": "",
        "format_version": "",
        "techniques": {},
        "tactics": {},
        "mitigations": {},
        "technique_count": 0,
    }


def _fetch(url: str) -> bytes:
    request = urllib.request.Request(url, headers={"User-Agent": "HuntVision/0.2 reference-sync"})
    with urllib.request.urlopen(request, timeout=45) as response:
        if urlparse(response.geturl()).hostname != "raw.githubusercontent.com":
            raise RuntimeError("ATLAS reference download redirected outside the approved GitHub raw host.")
        body = response.read(MAX_ATLAS_SOURCE_BYTES + 1)
    if len(body) > MAX_ATLAS_SOURCE_BYTES:
        raise RuntimeError("The upstream ATLAS catalog exceeds the 10 MB sync limit.")
    return body


def _mapping(
    value: object, label: str, maximum: int = MAX_ATLAS_ENTRIES, id_pattern: str | None = None
) -> dict[str, dict[str, Any]]:
    if not isinstance(value, dict) or len(value) > maximum:
        raise RuntimeError(f"The upstream ATLAS {label} collection is invalid or exceeds its entry limit.")
    result: dict[str, dict[str, Any]] = {}
    for key, item in value.items():
        if not isinstance(key, str) or not isinstance(item, dict) or (id_pattern and not re.fullmatch(id_pattern, key)):
            raise RuntimeError(f"The upstream ATLAS {label} collection contains an invalid record.")
        result[key[:120]] = item
    return result


def _relationship_items(value: object) -> list[dict[str, Any]]:
    if not isinstance(value, list):
        return []
    return [item for item in value if isinstance(item, dict)]


def _build_atlas_catalog(source: object, raw: bytes, retrieved_at: str, source_url: str) -> dict[str, Any]:
    if not isinstance(source, dict):
        raise RuntimeError("The upstream ATLAS response is not a valid YAML mapping.")
    format_version = str(source.get("format-version", ""))
    if not re.fullmatch(r"6\.\d+\.\d+", format_version):
        raise RuntimeError("Only the supported version 6 ATLAS export format can be synchronized.")
    collection = source.get("collection")
    if not isinstance(collection, dict) or not re.fullmatch(r"\d{4}\.\d{2}(?:\.\d+)?", str(collection.get("version", ""))):
        raise RuntimeError("The upstream ATLAS collection has no valid content version.")

    tactics = _mapping(source.get("tactics"), "tactics", id_pattern=r"AML\.TA\d{4}")
    technique_records = _mapping(source.get("techniques"), "techniques", id_pattern=r"AML\.T\d{4}(?:\.\d{3})?")
    mitigation_records = _mapping(source.get("mitigations"), "mitigations", id_pattern=r"AML\.M\d{4}")
    case_studies = _mapping(source.get("case-studies", {}), "case studies", id_pattern=r"AML\.CS\d{4}")
    entities = _mapping(source.get("entities", {}), "entities", id_pattern=r"AML\.E\d{4}")
    software_records = _mapping(source.get("software", {}), "software", id_pattern=r"AML\.S\d{4}")
    relationships = source.get("relationships", {})
    if not isinstance(relationships, dict) or len(relationships) > MAX_ATLAS_ENTRIES:
        raise RuntimeError("The upstream ATLAS relationship index is invalid or exceeds its entry limit.")
    relationship_count = sum(
        len(_relationship_items(items))
        for by_type in relationships.values() if isinstance(by_type, dict)
        for items in by_type.values()
    )
    if relationship_count > MAX_ATLAS_RELATIONSHIPS:
        raise RuntimeError("The upstream ATLAS relationship count exceeds the processing limit.")

    tactic_names = {key: str(item.get("name", key))[:250] for key, item in tactics.items()}
    mitigation_names = {key: str(item.get("name", key))[:250] for key, item in mitigation_records.items()}
    def links_for(object_id: str, relationship_type: str) -> list[dict[str, Any]]:
        links = relationships.get(object_id, {})
        if not isinstance(links, dict):
            return []
        return [
            link for link in _relationship_items(links.get(relationship_type))
            if link.get("relationship-type") == relationship_type
        ]

    techniques: dict[str, dict[str, Any]] = {}
    for technique_id, item in technique_records.items():
        if item.get("object-type") != "technique" or not item.get("name"):
            continue
        links = relationships.get(technique_id, {})
        links = links if isinstance(links, dict) else {}
        tactic_ids = sorted({
            str(link.get("target", "")) for link in _relationship_items(links.get("achieves"))
            if link.get("relationship-type") == "achieves" and str(link.get("target", "")) in tactics
        })
        technique_mitigations = []
        for mitigation_id, mitigation_links in relationships.items():
            if mitigation_id not in mitigation_records or not isinstance(mitigation_links, dict):
                continue
            for link in _relationship_items(mitigation_links.get("mitigates")):
                if link.get("relationship-type") == "mitigates" and link.get("target") == technique_id:
                    technique_mitigations.append(mitigation_id)
        case_study_ids = []
        for case_id, case_links in relationships.items():
            if case_id not in case_studies or not isinstance(case_links, dict):
                continue
            if any(
                link.get("relationship-type") == "employs" and link.get("target") == technique_id
                for link in _relationship_items(case_links.get("employs"))
            ):
                case_study_ids.append(case_id)
        attack_reference = item.get("attack-reference")
        if not isinstance(attack_reference, dict):
            attack_reference = {}
        techniques[technique_id] = {
            "id": technique_id,
            "name": str(item.get("name", ""))[:300],
            "description": str(item.get("description", ""))[:4000],
            "maturity": str(item.get("maturity", ""))[:40],
            "platforms": sorted({str(value)[:80] for value in item.get("platforms", [])[:30] if isinstance(value, str)}),
            "tactic_ids": tactic_ids,
            "tactics": [tactic_names[key] for key in tactic_ids],
            "mitigation_ids": sorted(set(technique_mitigations))[:50],
            "mitigations": [mitigation_names[key] for key in sorted(set(technique_mitigations))[:50]],
            "case_study_ids": sorted(set(case_study_ids))[:50],
            "attack_reference": {
                "id": str(attack_reference.get("id", ""))[:40],
                "url": str(attack_reference.get("url", ""))[:500],
            },
            "url": f"https://atlas.mitre.org/techniques/{technique_id}",
        }
    if not techniques:
        raise RuntimeError("The upstream ATLAS export contains no usable techniques.")

    atlas_profiles: dict[str, dict[str, dict[str, Any]]] = {
        "case_studies": {}, "entities": {}, "software": {},
    }
    entity_purposes: dict[str, set[str]] = {}
    for case_id, item in case_studies.items():
        employed = links_for(case_id, "employs")
        attributed = links_for(case_id, "attributed-to")
        uses = links_for(case_id, "uses")
        technique_ids = sorted({str(link.get("target", "")) for link in employed if str(link.get("target", "")) in techniques})
        entity_ids = sorted({str(link.get("target", "")) for link in attributed if str(link.get("target", "")) in entities})
        purposes = sorted({str(link.get("activity-purpose", ""))[:80] for link in attributed if link.get("activity-purpose")})
        software_ids = sorted({str(link.get("target", "")) for link in uses if str(link.get("target", "")) in software_records})
        for link in attributed:
            entity_id = str(link.get("target", ""))
            purpose = str(link.get("activity-purpose", "")).strip()
            if entity_id in entities and purpose:
                entity_purposes.setdefault(entity_id, set()).add(purpose[:80])
        atlas_profiles["case_studies"][case_id] = {
            "id": case_id,
            "name": str(item.get("name", case_id))[:300],
            "description": str(item.get("description", ""))[:2000],
            "type": str(item.get("type", ""))[:40],
            "start_date": str(item.get("start-date", ""))[:40],
            "end_date": str(item.get("end-date", ""))[:40],
            "actor": str(item.get("actor", ""))[:300],
            "target": str(item.get("target", ""))[:300],
            "reporter": str(item.get("reporter", ""))[:300],
            "technique_ids": technique_ids,
            "entity_ids": entity_ids,
            "software_ids": software_ids,
            "activity_purposes": purposes,
            "url": f"https://atlas.mitre.org/case-studies/{case_id}",
        }

    entity_techniques: dict[str, set[str]] = {}
    entity_software: dict[str, set[str]] = {}
    for entity_id, item in entities.items():
        for relationship_type in ("uses",):
            for link in links_for(entity_id, relationship_type):
                target = str(link.get("target", ""))
                if target in techniques:
                    entity_techniques.setdefault(entity_id, set()).add(target)
                elif target in software_records:
                    entity_software.setdefault(entity_id, set()).add(target)
                purpose = str(link.get("activity-purpose", "")).strip()
                if purpose:
                    entity_purposes.setdefault(entity_id, set()).add(purpose[:80])
        atlas_profiles["entities"][entity_id] = {
            "id": entity_id,
            "name": str(item.get("name", entity_id))[:300],
            "description": str(item.get("description", ""))[:1800],
            "entity_type": str(item.get("entity-type", ""))[:80],
            "associated_entities": [str(value)[:180] for value in item.get("associated-entities", [])[:15] if isinstance(value, str)],
            "technique_ids": [],
            "software_ids": [],
            "activity_purposes": [],
            "url": f"https://atlas.mitre.org/entities/{entity_id}",
        }

    for entity_id, profile_entry in atlas_profiles["entities"].items():
        profile_entry["technique_ids"] = sorted(entity_techniques.get(entity_id, set()))
        profile_entry["software_ids"] = sorted(entity_software.get(entity_id, set()))
        profile_entry["activity_purposes"] = sorted(entity_purposes.get(entity_id, set()))

    for software_id, item in software_records.items():
        implemented = links_for(software_id, "implements")
        technique_ids = sorted({str(link.get("target", "")) for link in implemented if str(link.get("target", "")) in techniques})
        attack_reference = item.get("attack-reference") if isinstance(item.get("attack-reference"), dict) else {}
        atlas_profiles["software"][software_id] = {
            "id": software_id,
            "name": str(item.get("name", software_id))[:300],
            "description": str(item.get("description", ""))[:1600],
            "software_type": str(item.get("software-type", ""))[:40],
            "software_categories": [str(value)[:80] for value in item.get("software-categories", [])[:20] if isinstance(value, str)],
            "aliases": [str(value)[:160] for value in item.get("aliases", [])[:15] if isinstance(value, str)],
            "technique_ids": technique_ids,
            "attack_reference": {
                "id": str(attack_reference.get("id", ""))[:40],
                "url": str(attack_reference.get("url", ""))[:500],
            },
            "url": f"https://atlas.mitre.org/software/{software_id}",
        }
    # Entity-to-software relationships can add techniques implemented by that software.
    for entity in atlas_profiles["entities"].values():
        linked_techniques = {
            technique_id
            for software_id in entity["software_ids"]
            for technique_id in atlas_profiles["software"].get(software_id, {}).get("technique_ids", [])
        }
        entity["technique_ids"] = sorted(set(entity["technique_ids"]) | linked_techniques)
    for case in atlas_profiles["case_studies"].values():
        associated_techniques = {
            technique_id
            for entity_id in case["entity_ids"]
            for technique_id in atlas_profiles["entities"].get(entity_id, {}).get("technique_ids", [])
        }
        associated_techniques |= {
            technique_id
            for software_id in case["software_ids"]
            for technique_id in atlas_profiles["software"].get(software_id, {}).get("technique_ids", [])
        }
        case["technique_ids"] = sorted(set(case["technique_ids"]) | associated_techniques)

    digest = hashlib.sha256(raw).hexdigest()
    version = str(collection["version"])
    return {
        "catalog_id": f"{ATLAS_KIND}:{version}:{digest}",
        "catalog_kind": ATLAS_KIND,
        "framework": "MITRE ATLAS",
        "domain": "atlas",
        "source_url": source_url,
        "license_url": ATLAS_LICENSE_URL,
        "retrieved_at": retrieved_at,
        "sha256": digest,
        "content_version": version,
        "format_version": format_version,
        "technique_count": len(techniques),
        "tactics": {
            key: {"id": key, "name": tactic_names[key], "description": str(item.get("description", ""))[:2000]}
            for key, item in tactics.items()
        },
        "mitigations": {
            key: {"id": key, "name": mitigation_names[key], "description": str(item.get("description", ""))[:2500]}
            for key, item in mitigation_records.items()
        },
        "profiles": atlas_profiles,
        "techniques": techniques,
    }


def sync_atlas_catalog(version: str | None = None) -> dict[str, Any]:
    release = str(version or "").strip().removeprefix("v")
    if release and release != "latest" and not re.fullmatch(r"\d{4}\.\d{2}(?:\.\d+)?", release):
        raise ValueError("Choose a supported ATLAS release version.")
    if release and release != "latest":
        source_url = ATLAS_BASE_URL + f"ATLAS-{release}.yaml"
    else:
        pointer = _fetch(ATLAS_LATEST_URL).decode("utf-8", "strict").strip()
        if not re.fullmatch(r"ATLAS-\d{4}\.\d{2}(?:\.\d+)?\.yaml", pointer):
            raise RuntimeError("The upstream ATLAS latest-version pointer is invalid.")
        source_url = ATLAS_BASE_URL + pointer
    raw = _fetch(source_url)
    try:
        source = yaml.safe_load(raw)
    except yaml.YAMLError as exc:
        raise RuntimeError("The upstream ATLAS YAML could not be parsed safely.") from exc
    retrieved_at = datetime.now(timezone.utc).isoformat(timespec="seconds")
    result = _build_atlas_catalog(source, raw, retrieved_at, source_url)
    _write_snapshot(result)
    recorded = store.record_catalog_snapshot(
        ATLAS_KIND, source_url, retrieved_at, result["sha256"], result["technique_count"]
    )
    stored = _read_snapshot(atlas_catalog_path(result["sha256"])) or result
    stored["last_checked_at"] = recorded["last_checked_at"]
    return stored
