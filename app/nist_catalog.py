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

NIST_KIND = "nist_800_53"
NIST_REPOSITORY = "https://github.com/usnistgov/oscal-content"
NIST_RELEASES_API = "https://api.github.com/repos/usnistgov/oscal-content/releases/latest"
NIST_LICENSE_URL = "https://github.com/usnistgov/oscal-content/blob/main/LICENSE.md"
NIST_CATALOG_PATH = "nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_catalog.json"
MAX_NIST_BYTES = 15 * 1024 * 1024
MAX_NIST_CONTROLS = 5000


def nist_catalog_path(sha256: str | None = None) -> Path:
    if sha256 and not re.fullmatch(r"[a-f0-9]{64}", sha256):
        raise ValueError("NIST snapshot digest must be a 64-character SHA-256 value.")
    return store.data_dir() / "catalogs" / NIST_KIND / (f"{sha256}.json" if sha256 else "active.json")


def _read_snapshot(path: Path) -> dict[str, Any] | None:
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return None
    return value if isinstance(value, dict) else None


def _write_snapshot(value: dict[str, Any]) -> None:
    target = nist_catalog_path(value.get("sha256"))
    target.parent.mkdir(parents=True, exist_ok=True)
    if target.exists():
        return
    with tempfile.NamedTemporaryFile(
        mode="w", encoding="utf-8", dir=target.parent, prefix=".nist-", suffix=".tmp", delete=False
    ) as temporary:
        temporary.write(json.dumps(value, ensure_ascii=False, separators=(",", ":")))
        temp_path = Path(temporary.name)
    try:
        os.replace(temp_path, target)
    finally:
        temp_path.unlink(missing_ok=True)


def _empty_catalog() -> dict[str, Any]:
    return {
        "catalog_kind": NIST_KIND,
        "framework": "NIST SP 800-53 Rev. 5",
        "repository": NIST_REPOSITORY,
        "license_url": NIST_LICENSE_URL,
        "sha256": "",
        "retrieved_at": "",
        "content_version": "",
        "oscal_version": "",
        "last_modified": "",
        "families": [],
        "controls": {},
        "control_count": 0,
        "active_control_count": 0,
    }


def load_nist_catalog(sha256: str | None = None) -> dict[str, Any]:
    record = store.get_catalog_snapshot(NIST_KIND, sha256) if sha256 else store.get_catalog_snapshot(NIST_KIND)
    if record:
        value = _read_snapshot(nist_catalog_path(record["sha256"]))
        if value:
            return value
    return _empty_catalog()


def _fetch(url: str, expected_host: str, maximum: int) -> bytes:
    request = urllib.request.Request(url, headers={"User-Agent": "HuntVision/0.2 reference-sync", "Accept": "application/json"})
    with urllib.request.urlopen(request, timeout=60) as response:
        if urlparse(response.geturl()).hostname != expected_host:
            raise RuntimeError(f"NIST download redirected outside the approved host {expected_host}.")
        raw = response.read(maximum + 1)
    if len(raw) > maximum:
        raise RuntimeError("The NIST OSCAL catalog exceeds the configured 15 MB sync limit.")
    return raw


def _control_label(control: dict[str, Any]) -> str:
    props = control.get("props", [])
    if isinstance(props, list):
        for prop in props:
            if isinstance(prop, dict) and prop.get("name") == "label" and not prop.get("class"):
                label = str(prop.get("value", "")).strip().upper()
                if re.fullmatch(r"[A-Z]{2}-\d+(?:\(\d+\))*", label):
                    return label
    raw_id = str(control.get("id", "")).strip().lower()
    match = re.fullmatch(r"([a-z]{2})-(\d+)(?:\.(\d+))?", raw_id)
    if not match:
        raise RuntimeError("A NIST control has an unsupported identifier format.")
    identifier = f"{match.group(1).upper()}-{int(match.group(2))}"
    if match.group(3):
        identifier += f"({int(match.group(3))})"
    return identifier


def _status(control: dict[str, Any]) -> str:
    for prop in control.get("props", []):
        if isinstance(prop, dict) and prop.get("name") == "status":
            value = str(prop.get("value", "")).strip().lower()
            if value in {"withdrawn", "draft", "active"}:
                return value
    return "active"


def _statement(control: dict[str, Any]) -> str:
    statements = []

    def collect(parts: list[Any]) -> None:
        for part in parts:
            if not isinstance(part, dict):
                continue
            prose = part.get("prose")
            if isinstance(prose, str) and prose.strip():
                statements.append(prose.strip())
            nested = part.get("parts", [])
            if isinstance(nested, list):
                collect(nested)

    for part in control.get("parts", []):
        if isinstance(part, dict) and part.get("name") == "statement":
            nested = part.get("parts", [])
            if isinstance(nested, list):
                collect(nested)
            if isinstance(part.get("prose"), str) and part["prose"].strip():
                statements.insert(0, part["prose"].strip())
    text = " ".join(statements)
    text = re.sub(r"\{\{\s*insert:\s*param,\s*[^}]+}}", "[organization-defined parameter]", text)
    text = re.sub(r"\s+", " ", text).strip()
    return text[:12000]


def _normalize(raw: bytes, source_url: str, release_tag: str) -> dict[str, Any]:
    try:
        document = json.loads(raw)
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise RuntimeError("The NIST OSCAL catalog is not valid JSON.") from exc
    catalog = document.get("catalog") if isinstance(document, dict) else None
    if not isinstance(catalog, dict) or not isinstance(catalog.get("metadata"), dict):
        raise RuntimeError("The NIST file is not an OSCAL catalog document.")
    metadata = catalog["metadata"]
    groups = catalog.get("groups")
    if not isinstance(groups, list) or not groups or len(groups) > 100:
        raise RuntimeError("The NIST OSCAL catalog has no valid control-family groups.")
    version = str(metadata.get("version", ""))
    oscal_version = str(metadata.get("oscal-version", ""))
    if not re.fullmatch(r"\d+\.\d+(?:\.\d+)?", version) or not re.fullmatch(r"\d+\.\d+\.\d+", oscal_version):
        raise RuntimeError("The NIST catalog does not provide supported content and OSCAL versions.")

    families: list[dict[str, Any]] = []
    all_controls: dict[str, dict[str, Any]] = {}
    total = 0
    for group in groups:
        if not isinstance(group, dict):
            continue
        family_id = str(group.get("id", "")).strip().upper()
        family_name = str(group.get("title", "")).strip()
        if not re.fullmatch(r"[A-Z]{2}", family_id) or not family_name:
            continue
        raw_controls = group.get("controls", [])
        if not isinstance(raw_controls, list):
            continue
        family_controls: list[dict[str, Any]] = []
        for control in raw_controls:
            if not isinstance(control, dict) or control.get("class") not in {"SP800-53", "SP800-53-enhancement"}:
                continue
            total += 1
            if total > MAX_NIST_CONTROLS:
                raise RuntimeError("The NIST catalog exceeds the supported control count.")
            control_id = _control_label(control)
            parent = ""
            parent_match = re.fullmatch(r"([A-Z]{2}-\d+)\((\d+)\)", control_id)
            if parent_match:
                parent = parent_match.group(1)
            item = {
                "id": control_id,
                "oscal_id": str(control.get("id", ""))[:120],
                "title": str(control.get("title", ""))[:500],
                "family_id": family_id,
                "family_name": family_name[:200],
                "parent_id": parent,
                "is_enhancement": control.get("class") == "SP800-53-enhancement",
                "status": _status(control),
                "statement": _statement(control),
            }
            if control_id in all_controls:
                raise RuntimeError("The NIST catalog contains duplicate normalized control identifiers.")
            all_controls[control_id] = item
            family_controls.append(item)
        if family_controls:
            families.append({"id": family_id, "name": family_name[:200], "controls": family_controls})
    if not all_controls:
        raise RuntimeError("The NIST catalog did not contain supported SP 800-53 controls.")
    retrieved_at = datetime.now(timezone.utc).isoformat(timespec="seconds")
    return {
        "catalog_id": f"{NIST_KIND}:{version}:{hashlib.sha256(raw).hexdigest()}",
        "catalog_kind": NIST_KIND,
        "framework": "NIST SP 800-53 Rev. 5",
        "repository": NIST_REPOSITORY,
        "license_url": NIST_LICENSE_URL,
        "source_url": source_url,
        "release_tag": release_tag,
        "retrieved_at": retrieved_at,
        "sha256": hashlib.sha256(raw).hexdigest(),
        "content_version": version,
        "oscal_version": oscal_version,
        "last_modified": str(metadata.get("last-modified", ""))[:80],
        "title": str(metadata.get("title", ""))[:500],
        "families": families,
        "controls": all_controls,
        "control_count": len(all_controls),
        "active_control_count": sum(1 for item in all_controls.values() if item["status"] == "active"),
    }


def sync_nist_catalog() -> dict[str, Any]:
    release_raw = _fetch(NIST_RELEASES_API, "api.github.com", 1024 * 1024)
    try:
        release = json.loads(release_raw)
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise RuntimeError("The official NIST OSCAL release metadata is not valid JSON.") from exc
    tag = str(release.get("tag_name", "")) if isinstance(release, dict) else ""
    if not re.fullmatch(r"v\d+\.\d+\.\d+", tag):
        raise RuntimeError("The official NIST OSCAL release has an unsupported tag name.")
    source_url = f"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/{tag}/{NIST_CATALOG_PATH}"
    raw = _fetch(source_url, "raw.githubusercontent.com", MAX_NIST_BYTES)
    result = _normalize(raw, source_url, tag)
    _write_snapshot(result)
    recorded = store.record_catalog_snapshot(NIST_KIND, source_url, result["retrieved_at"], result["sha256"], result["control_count"])
    stored = _read_snapshot(nist_catalog_path(result["sha256"])) or result
    stored["last_checked_at"] = recorded["last_checked_at"]
    return stored
