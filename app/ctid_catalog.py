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

from app import store

CTID_KIND = "ctid_mappings"
CTID_REPOSITORY = "https://github.com/center-for-threat-informed-defense/mappings-explorer"
CTID_TREE_URL = "https://api.github.com/repos/center-for-threat-informed-defense/mappings-explorer/git/trees/main?recursive=1"
CTID_RAW_BASE = "https://raw.githubusercontent.com/center-for-threat-informed-defense/mappings-explorer/main/"
CTID_LICENSE_URL = "https://github.com/center-for-threat-informed-defense/mappings-explorer/blob/main/LICENSE.txt"
MAX_TREE_BYTES = 8 * 1024 * 1024
MAX_MAPPING_BYTES = 8 * 1024 * 1024
MAX_MAPPING_ROWS = 50000
MAX_SOURCES = 4


def ctid_catalog_path(sha256: str | None = None) -> Path:
    if sha256 and not re.fullmatch(r"[a-f0-9]{64}", sha256):
        raise ValueError("CTID snapshot digest must be a 64-character SHA-256 value.")
    return store.data_dir() / "catalogs" / CTID_KIND / (f"{sha256}.json" if sha256 else "active.json")


def _read_snapshot(path: Path) -> dict[str, Any] | None:
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return None
    return value if isinstance(value, dict) else None


def _write_snapshot(value: dict[str, Any]) -> None:
    target = ctid_catalog_path(value.get("sha256"))
    target.parent.mkdir(parents=True, exist_ok=True)
    if target.exists():
        return
    with tempfile.NamedTemporaryFile(
        mode="w", encoding="utf-8", dir=target.parent, prefix=".ctid-", suffix=".tmp", delete=False
    ) as temporary:
        temporary.write(json.dumps(value, ensure_ascii=False, separators=(",", ":")))
        temp_path = Path(temporary.name)
    try:
        os.replace(temp_path, target)
    finally:
        temp_path.unlink(missing_ok=True)


def _empty_catalog() -> dict[str, Any]:
    return {
        "catalog_kind": CTID_KIND,
        "framework": "CTID Mappings Explorer",
        "repository": CTID_REPOSITORY,
        "license_url": CTID_LICENSE_URL,
        "source_urls": [],
        "source_hashes": {},
        "retrieved_at": "",
        "sha256": "",
        "attack_version": "",
        "nist": {"metadata": {}, "by_technique": {}, "by_control": {}, "not_mappable": {}},
        "kev": {"metadata": {}, "by_domain": {"enterprise": {"by_technique": {}, "by_cve": {}}, "mobile": {"by_technique": {}, "by_cve": {}}}},
        "nist_control_count": 0,
        "kev_cve_count": 0,
    }


def load_ctid_catalog(sha256: str | None = None) -> dict[str, Any]:
    record = store.get_catalog_snapshot(CTID_KIND, sha256) if sha256 else store.get_catalog_snapshot(CTID_KIND)
    if record:
        value = _read_snapshot(ctid_catalog_path(record["sha256"]))
        if value:
            return value
    return _empty_catalog()


def _fetch(url: str, expected_host: str, maximum: int) -> bytes:
    request = urllib.request.Request(url, headers={"User-Agent": "HuntVision/0.2 reference-sync"})
    with urllib.request.urlopen(request, timeout=45) as response:
        if urlparse(response.geturl()).hostname != expected_host:
            raise RuntimeError(f"CTID download redirected outside the approved host {expected_host}.")
        raw = response.read(maximum + 1)
    if len(raw) > maximum:
        raise RuntimeError("An upstream CTID response exceeded its configured size limit.")
    return raw


def _version_tuple(value: str) -> tuple[int, ...]:
    return tuple(int(part) for part in value.split("."))


def _control_id(value: object) -> str:
    text = str(value or "").strip().upper()
    match = re.fullmatch(r"([A-Z]{2})-0*(\d+)(?:\(0*(\d+)\))?", text)
    if not match:
        return text[:80]
    base = f"{match.group(1)}-{int(match.group(2))}"
    return f"{base}({int(match.group(3))})" if match.group(3) is not None else base


def _decode_mapping(raw: bytes, label: str) -> tuple[dict[str, Any], dict[str, Any]]:
    try:
        value = json.loads(raw)
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise RuntimeError(f"The CTID {label} source is not valid JSON.") from exc
    if not isinstance(value, dict) or not isinstance(value.get("metadata"), dict):
        raise RuntimeError(f"The CTID {label} source has invalid mapping metadata.")
    rows = value.get("mapping_objects")
    if not isinstance(rows, list) or not rows or len(rows) > MAX_MAPPING_ROWS:
        raise RuntimeError(f"The CTID {label} source has an invalid or oversized mapping list.")
    return value["metadata"], rows


def _add_index(index: dict[str, list[dict[str, Any]]], key: str, item: dict[str, Any]) -> None:
    if key:
        index.setdefault(key, []).append(item)


def _normalize_nist(metadata: dict[str, Any], rows: list[Any]) -> dict[str, Any]:
    by_technique: dict[str, list[dict[str, Any]]] = {}
    by_control: dict[str, list[dict[str, Any]]] = {}
    not_mappable: dict[str, list[dict[str, Any]]] = {}
    for row in rows:
        if not isinstance(row, dict):
            continue
        technique_id = str(row.get("attack_object_id", ""))
        control_id = _control_id(row.get("capability_id"))
        status = str(row.get("status", ""))[:40]
        if not re.fullmatch(r"T\d{4}(?:\.\d{3})?", technique_id):
            continue
        if status == "non_mappable":
            _add_index(not_mappable, technique_id, {
                "technique_id": technique_id,
                "technique_name": str(row.get("attack_object_name", ""))[:300],
                "note": str(row.get("comments", ""))[:1200],
            })
            continue
        if row.get("mapping_type") != "mitigates" or not control_id:
            continue
        entry = {
            "control_id": control_id,
            "control_name": str(row.get("capability_description", ""))[:400],
            "family_id": str(row.get("capability_group", ""))[:40],
            "technique_id": technique_id,
            "technique_name": str(row.get("attack_object_name", ""))[:300],
            "status": status,
            "note": str(row.get("comments", ""))[:1200],
            "references": [str(value)[:500] for value in row.get("references", [])[:10] if isinstance(value, str)],
        }
        _add_index(by_technique, technique_id, entry)
        _add_index(by_control, control_id, entry)
    for index in (by_technique, by_control, not_mappable):
        for values in index.values():
            values.sort(key=lambda item: (item.get("control_id", ""), item.get("technique_id", "")))
    return {"metadata": metadata, "by_technique": by_technique, "by_control": by_control, "not_mappable": not_mappable}


def _normalize_kev(metadata: dict[str, Any], rows: list[Any], domain: str) -> dict[str, Any]:
    by_technique: dict[str, list[dict[str, Any]]] = {}
    by_cve: dict[str, list[dict[str, Any]]] = {}
    for row in rows:
        if not isinstance(row, dict):
            continue
        technique_id = str(row.get("attack_object_id", ""))
        cve_id = str(row.get("capability_id", ""))
        if not re.fullmatch(r"T\d{4}(?:\.\d{3})?", technique_id) or not re.fullmatch(r"CVE-\d{4}-\d{4,19}", cve_id):
            continue
        entry = {
            "cve_id": cve_id,
            "technique_id": technique_id,
            "technique_name": str(row.get("attack_object_name", ""))[:300],
            "role": str(row.get("mapping_type", ""))[:60],
            "description": str(row.get("capability_description", ""))[:500],
            "note": str(row.get("comments", ""))[:1200],
            "references": [str(value)[:500] for value in row.get("references", [])[:10] if isinstance(value, str)],
            "status": str(row.get("status", ""))[:40],
        }
        _add_index(by_technique, technique_id, entry)
        _add_index(by_cve, cve_id, entry)
    for values in by_technique.values():
        values.sort(key=lambda item: (item["role"], item["cve_id"]))
    for values in by_cve.values():
        values.sort(key=lambda item: (item["role"], item["technique_id"]))
    return {"metadata": metadata, "domain": domain, "by_technique": by_technique, "by_cve": by_cve}


def _discover_sources() -> tuple[str, dict[str, str]]:
    raw_tree = _fetch(CTID_TREE_URL, "api.github.com", MAX_TREE_BYTES)
    try:
        tree_data = json.loads(raw_tree)
    except json.JSONDecodeError as exc:
        raise RuntimeError("The CTID repository file listing is not valid JSON.") from exc
    tree = tree_data.get("tree") if isinstance(tree_data, dict) else None
    if not isinstance(tree, list) or tree_data.get("truncated"):
        raise RuntimeError("The CTID repository listing is unavailable or incomplete.")
    nist_pattern = re.compile(r"^mappings/nist_800_53/attack-(\d+(?:\.\d+)+)/nist_800_53-rev5/enterprise/[^/]+\.json$")
    kev_pattern = re.compile(r"^mappings/kev/attack-(\d+(?:\.\d+)+)/kev-(\d{2}\.\d{2}\.\d{4})/(enterprise|mobile)/[^/]+\.json$")
    nist_files: list[tuple[tuple[int, ...], str, str]] = []
    kev_files: list[tuple[tuple[int, ...], object, str, str]] = []
    for item in tree:
        if not isinstance(item, dict):
            continue
        path = str(item.get("path", ""))
        if not path.endswith(".json"):
            continue
        match = nist_pattern.fullmatch(path)
        if match:
            nist_files.append((_version_tuple(match.group(1)), match.group(1), path))
            continue
        match = kev_pattern.fullmatch(path)
        if match:
            try:
                date_value = datetime.strptime(match.group(2), "%m.%d.%Y").date()
            except ValueError:
                continue
            kev_files.append((_version_tuple(match.group(1)), date_value, match.group(3), path))
    if not nist_files or not kev_files:
        raise RuntimeError("The CTID repository has no supported NIST 800-53 Rev 5 or KEV mapping file.")
    latest_attack_version = max(item[0] for item in nist_files)
    nist_path = max((item for item in nist_files if item[0] == latest_attack_version), key=lambda item: item[2])[2]
    same_attack_kev = [item for item in kev_files if item[0] == latest_attack_version]
    if not same_attack_kev:
        raise RuntimeError("CTID has no KEV mappings for its latest available ATT&CK version.")
    selected: dict[str, str] = {}
    for domain in ("enterprise", "mobile"):
        options = [item for item in same_attack_kev if item[2] == domain]
        if options:
            selected[domain] = max(options, key=lambda item: (item[1], item[3]))[3]
    selected["nist"] = nist_path
    return ".".join(str(value) for value in latest_attack_version), selected


def sync_ctid_mappings() -> dict[str, Any]:
    attack_version, paths = _discover_sources()
    raw_sources: dict[str, bytes] = {}
    for key, path in paths.items():
        raw_sources[key] = _fetch(CTID_RAW_BASE + path, "raw.githubusercontent.com", MAX_MAPPING_BYTES)
    nist_metadata, nist_rows = _decode_mapping(raw_sources["nist"], "NIST 800-53")
    if nist_metadata.get("mapping_framework") != "nist_800_53" or nist_metadata.get("mapping_framework_version") != "rev5":
        raise RuntimeError("The discovered CTID NIST mapping is not SP 800-53 Revision 5.")
    if str(nist_metadata.get("attack_version", "")) != attack_version:
        raise RuntimeError("The CTID NIST mapping does not match the discovered ATT&CK version.")
    nist = _normalize_nist(nist_metadata, nist_rows)
    kev_domains: dict[str, dict[str, Any]] = {}
    kev_metadata: dict[str, Any] = {}
    total_kev_mappings = 0
    for domain in ("enterprise", "mobile"):
        if domain not in raw_sources:
            continue
        metadata, rows = _decode_mapping(raw_sources[domain], f"{domain} KEV")
        if metadata.get("mapping_framework") != "kev" or str(metadata.get("attack_version", "")) != attack_version:
            raise RuntimeError(f"The discovered CTID {domain} KEV mapping does not match the selected ATT&CK version.")
        kev_domains[domain] = _normalize_kev(metadata, rows, domain)
        kev_metadata[domain] = metadata
        total_kev_mappings += len(rows)

    source_hashes = {key: hashlib.sha256(raw).hexdigest() for key, raw in raw_sources.items()}
    hasher = hashlib.sha256()
    for key in sorted(raw_sources):
        hasher.update(key.encode("utf-8"))
        hasher.update(b"\0")
        hasher.update(raw_sources[key])
    digest = hasher.hexdigest()
    retrieved_at = datetime.now(timezone.utc).isoformat(timespec="seconds")
    result = {
        "catalog_id": f"{CTID_KIND}:{attack_version}:{digest}",
        "catalog_kind": CTID_KIND,
        "framework": "CTID Mappings Explorer",
        "repository": CTID_REPOSITORY,
        "license_url": CTID_LICENSE_URL,
        "retrieved_at": retrieved_at,
        "sha256": digest,
        "attack_version": attack_version,
        "source_paths": paths,
        "source_urls": {key: CTID_RAW_BASE + path for key, path in paths.items()},
        "source_hashes": source_hashes,
        "nist": nist,
        "kev": {"metadata": kev_metadata, "by_domain": kev_domains},
        "nist_mapping_rows": len(nist_rows),
        "nist_control_count": len(nist["by_control"]),
        "kev_mapping_rows": total_kev_mappings,
        "kev_cve_count": len({cve for domain_data in kev_domains.values() for cve in domain_data["by_cve"]}),
    }
    _write_snapshot(result)
    count = result["nist_mapping_rows"] + result["kev_mapping_rows"]
    recorded = store.record_catalog_snapshot(CTID_KIND, CTID_REPOSITORY, retrieved_at, digest, count)
    stored = _read_snapshot(ctid_catalog_path(digest)) or result
    stored["last_checked_at"] = recorded["last_checked_at"]
    return stored
