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

KEV_KIND = "cisa_kev"
KEV_SOURCE_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
KEV_LICENSE_URL = "https://github.com/cisagov/kev-data/blob/develop/LICENSE"
MAX_KEV_BYTES = 15 * 1024 * 1024
MAX_KEV_ENTRIES = 10000


def kev_catalog_path(sha256: str | None = None) -> Path:
    if sha256 and not re.fullmatch(r"[a-f0-9]{64}", sha256):
        raise ValueError("CISA KEV snapshot digest must be a 64-character SHA-256 value.")
    return store.data_dir() / "catalogs" / KEV_KIND / (f"{sha256}.json" if sha256 else "active.json")


def _read_snapshot(path: Path) -> dict[str, Any] | None:
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return None
    return value if isinstance(value, dict) else None


def _write_snapshot(value: dict[str, Any]) -> None:
    target = kev_catalog_path(value.get("sha256"))
    target.parent.mkdir(parents=True, exist_ok=True)
    if target.exists():
        return
    with tempfile.NamedTemporaryFile(
        mode="w", encoding="utf-8", dir=target.parent, prefix=".kev-", suffix=".tmp", delete=False
    ) as temporary:
        temporary.write(json.dumps(value, ensure_ascii=False, separators=(",", ":")))
        temp_path = Path(temporary.name)
    try:
        os.replace(temp_path, target)
    finally:
        temp_path.unlink(missing_ok=True)


def load_kev_catalog(sha256: str | None = None) -> dict[str, Any]:
    record = store.get_catalog_snapshot(KEV_KIND, sha256) if sha256 else store.get_catalog_snapshot(KEV_KIND)
    if record:
        value = _read_snapshot(kev_catalog_path(record["sha256"]))
        if value:
            return value
    return {
        "catalog_kind": KEV_KIND,
        "framework": "CISA KEV",
        "source_url": KEV_SOURCE_URL,
        "license_url": KEV_LICENSE_URL,
        "retrieved_at": "",
        "sha256": "",
        "catalog_version": "",
        "date_released": "",
        "count": 0,
        "vulnerabilities": {},
    }


def sync_kev_catalog() -> dict[str, Any]:
    request = urllib.request.Request(KEV_SOURCE_URL, headers={"User-Agent": "HuntVision/0.2 reference-sync"})
    with urllib.request.urlopen(request, timeout=45) as response:
        if urlparse(response.geturl()).hostname not in {"www.cisa.gov", "cisa.gov"}:
            raise RuntimeError("CISA KEV download redirected outside the approved CISA host.")
        raw = response.read(MAX_KEV_BYTES + 1)
    if len(raw) > MAX_KEV_BYTES:
        raise RuntimeError("The CISA KEV feed exceeds the 15 MB sync limit.")
    try:
        source = json.loads(raw)
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise RuntimeError("The CISA KEV feed is not valid JSON.") from exc
    if not isinstance(source, dict) or not isinstance(source.get("vulnerabilities"), list):
        raise RuntimeError("The CISA KEV feed does not match its documented JSON structure.")
    catalog_version = str(source.get("catalogVersion", ""))
    if not re.fullmatch(r"\d{4}\.\d{2}\.\d{2}", catalog_version):
        raise RuntimeError("The CISA KEV feed has no valid catalog version.")
    raw_entries = source["vulnerabilities"]
    declared_count = source.get("count")
    if (not isinstance(declared_count, int) or isinstance(declared_count, bool)
            or not raw_entries or len(raw_entries) > MAX_KEV_ENTRIES or declared_count != len(raw_entries)):
        raise RuntimeError("The CISA KEV catalog count is invalid or exceeds its entry limit.")
    vulnerabilities: dict[str, dict[str, Any]] = {}
    for item in raw_entries:
        if not isinstance(item, dict):
            raise RuntimeError("The CISA KEV feed contains a malformed vulnerability record.")
        cve_id = str(item.get("cveID", ""))
        if not re.fullmatch(r"CVE-\d{4}-\d{4,19}", cve_id) or cve_id in vulnerabilities:
            raise RuntimeError("The CISA KEV feed contains an invalid or duplicate CVE identifier.")
        vulnerabilities[cve_id] = {
            "cve_id": cve_id,
            "vendor_project": str(item.get("vendorProject", ""))[:250],
            "product": str(item.get("product", ""))[:400],
            "name": str(item.get("vulnerabilityName", ""))[:500],
            "date_added": str(item.get("dateAdded", ""))[:20],
            "description": str(item.get("shortDescription", ""))[:1500],
            "required_action": str(item.get("requiredAction", ""))[:1500],
            "due_date": str(item.get("dueDate", ""))[:20],
            "known_ransomware_campaign_use": str(item.get("knownRansomwareCampaignUse", "Unknown"))[:30],
            "cwes": [str(value)[:40] for value in item.get("cwes", [])[:30] if isinstance(value, str)],
            "notes": str(item.get("notes", ""))[:1000],
            "nvd_url": f"https://nvd.nist.gov/vuln/detail/{cve_id}",
            "cisa_url": "https://www.cisa.gov/known-exploited-vulnerabilities-catalog",
        }
    retrieved_at = datetime.now(timezone.utc).isoformat(timespec="seconds")
    digest = hashlib.sha256(raw).hexdigest()
    result = {
        "catalog_id": f"{KEV_KIND}:{catalog_version}:{digest}",
        "catalog_kind": KEV_KIND,
        "framework": "CISA KEV",
        "source_url": KEV_SOURCE_URL,
        "license_url": KEV_LICENSE_URL,
        "retrieved_at": retrieved_at,
        "sha256": digest,
        "catalog_version": catalog_version,
        "date_released": str(source.get("dateReleased", ""))[:40],
        "count": len(vulnerabilities),
        "vulnerabilities": vulnerabilities,
    }
    _write_snapshot(result)
    recorded = store.record_catalog_snapshot(KEV_KIND, KEV_SOURCE_URL, retrieved_at, digest, len(vulnerabilities))
    stored = _read_snapshot(kev_catalog_path(digest)) or result
    stored["last_checked_at"] = recorded["last_checked_at"]
    return stored
