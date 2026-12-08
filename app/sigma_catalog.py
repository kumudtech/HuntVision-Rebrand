from __future__ import annotations

import hashlib
import json
import os
import re
import tarfile
import tempfile
import urllib.request
from datetime import datetime, timezone
from io import BytesIO
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

import yaml

from app import store

SIGMA_KIND = "sigma"
SIGMA_REPOSITORY = "https://github.com/SigmaHQ/sigma"
SIGMA_COMMIT_API = "https://api.github.com/repos/SigmaHQ/sigma/commits/master"
SIGMA_LICENSE_URL = "https://github.com/SigmaHQ/Detection-Rule-License/blob/main/LICENSE.Detection.Rules.md"
SIGMA_ARCHIVE_BASE = "https://codeload.github.com/SigmaHQ/sigma/tar.gz/"
MAX_SIGMA_ARCHIVE_BYTES = 80 * 1024 * 1024
MAX_SIGMA_RULE_BYTES = 512 * 1024
MAX_SIGMA_TOTAL_RULE_BYTES = 40 * 1024 * 1024
MAX_SIGMA_RULES = 12000
ATTACK_TAG = re.compile(r"^attack\.(t\d{4}(?:\.\d{3})?)$", re.IGNORECASE)


def sigma_catalog_path(sha256: str | None = None) -> Path:
    if sha256 and not re.fullmatch(r"[a-f0-9]{64}", sha256):
        raise ValueError("Sigma snapshot digest must be a 64-character SHA-256 value.")
    return store.data_dir() / "catalogs" / SIGMA_KIND / (f"{sha256}.json" if sha256 else "active.json")


def _read_snapshot(path: Path) -> dict[str, Any] | None:
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return None
    return value if isinstance(value, dict) else None


def _write_snapshot(value: dict[str, Any]) -> None:
    target = sigma_catalog_path(value.get("sha256"))
    target.parent.mkdir(parents=True, exist_ok=True)
    if target.exists():
        return
    with tempfile.NamedTemporaryFile(
        mode="w", encoding="utf-8", dir=target.parent, prefix=".sigma-", suffix=".tmp", delete=False
    ) as temporary:
        temporary.write(json.dumps(value, ensure_ascii=False, separators=(",", ":")))
        temp_path = Path(temporary.name)
    try:
        os.replace(temp_path, target)
    finally:
        temp_path.unlink(missing_ok=True)


def _empty_catalog() -> dict[str, Any]:
    return {
        "catalog_kind": SIGMA_KIND,
        "framework": "SigmaHQ",
        "repository": SIGMA_REPOSITORY,
        "license_url": SIGMA_LICENSE_URL,
        "source_url": SIGMA_REPOSITORY,
        "retrieved_at": "",
        "commit": "",
        "sha256": "",
        "rule_count": 0,
        "by_technique": {},
    }


def load_sigma_catalog(sha256: str | None = None) -> dict[str, Any]:
    record = store.get_catalog_snapshot(SIGMA_KIND, sha256) if sha256 else store.get_catalog_snapshot(SIGMA_KIND)
    if record:
        value = _read_snapshot(sigma_catalog_path(record["sha256"]))
        if value:
            return value
    return _empty_catalog()


class _HashingLimitReader:
    def __init__(self, source, maximum: int):
        self.source = source
        self.maximum = maximum
        self.count = 0
        self.digest = hashlib.sha256()

    def read(self, size: int = -1) -> bytes:
        remaining = self.maximum - self.count
        request_size = remaining + 1 if size is None or size < 0 else min(size, remaining + 1)
        raw = self.source.read(request_size)
        self.count += len(raw)
        if self.count > self.maximum:
            raise RuntimeError("The Sigma source archive exceeds the configured 80 MB download limit.")
        self.digest.update(raw)
        return raw


def _fetch(url: str, expected_host: str, maximum: int) -> bytes:
    request = urllib.request.Request(
        url, headers={"User-Agent": "HuntVision/0.2 reference-sync", "Accept": "application/vnd.github+json"}
    )
    with urllib.request.urlopen(request, timeout=90) as response:
        if urlparse(response.geturl()).hostname != expected_host:
            raise RuntimeError(f"Sigma download redirected outside the approved host {expected_host}.")
        raw = response.read(maximum + 1)
    if len(raw) > maximum:
        raise RuntimeError("A Sigma metadata response exceeded its configured size limit.")
    return raw


def _rule_records(raw: bytes, path: str, commit: str) -> list[dict[str, Any]]:
    if len(raw) > MAX_SIGMA_RULE_BYTES:
        return []
    try:
        documents = yaml.safe_load_all(BytesIO(raw))
        parsed = list(documents)
    except (yaml.YAMLError, UnicodeDecodeError):
        return []
    records: list[dict[str, Any]] = []
    for rule in parsed:
        if not isinstance(rule, dict) or not isinstance(rule.get("title"), str):
            continue
        raw_tags = rule.get("tags", [])
        tags = [str(tag).strip().lower() for tag in raw_tags] if isinstance(raw_tags, list) else []
        attack_ids = sorted({match.group(1).upper() for tag in tags if (match := ATTACK_TAG.fullmatch(tag))})
        if not attack_ids:
            continue
        rule_id = str(rule.get("id", "")).strip()
        if not rule_id:
            rule_id = hashlib.sha256(path.encode("utf-8") + b"\0" + str(rule["title"]).encode("utf-8")).hexdigest()[:24]
        author_value = rule.get("author", "")
        if isinstance(author_value, list):
            author = ", ".join(str(item).strip() for item in author_value if str(item).strip())
        else:
            author = str(author_value).strip()
        if not author:
            author = "Not stated in source; SigmaHQ repository"
        logsource = rule.get("logsource", {})
        if not isinstance(logsource, dict):
            logsource = {}
        folder = path.split("/", 1)[0]
        record = {
            "id": rule_id[:128],
            "title": str(rule["title"]).strip()[:500],
            "description": str(rule.get("description", "")).strip()[:1800],
            "author": author[:500],
            "status": str(rule.get("status", "unspecified"))[:40],
            "level": str(rule.get("level", "unspecified"))[:40],
            "date": str(rule.get("date", ""))[:30],
            "modified": str(rule.get("modified", ""))[:30],
            "license": str(rule.get("license", "DRL-1.1 repository default"))[:100],
            "attack_ids": attack_ids,
            "tags": tags[:80],
            "logsource": {str(key)[:80]: str(value)[:200] for key, value in logsource.items() if isinstance(value, (str, int, float, bool))},
            "references": [str(value)[:800] for value in rule.get("references", [])[:12] if isinstance(value, str)] if isinstance(rule.get("references", []), list) else [],
            "rule_type": folder.removeprefix("rules-").replace("-", " ").title() if folder.startswith("rules-") else "Generic detection",
            "source_path": path,
            "source_url": f"{SIGMA_REPOSITORY}/blob/{commit}/{path}",
        }
        records.append(record)
    return records


def sync_sigma_catalog() -> dict[str, Any]:
    metadata_raw = _fetch(SIGMA_COMMIT_API, "api.github.com", 2 * 1024 * 1024)
    try:
        metadata = json.loads(metadata_raw)
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise RuntimeError("Sigma commit metadata is not valid JSON.") from exc
    commit = str(metadata.get("sha", "")) if isinstance(metadata, dict) else ""
    if not re.fullmatch(r"[a-f0-9]{40}", commit):
        raise RuntimeError("Sigma did not return a supported commit identifier.")
    archive_url = SIGMA_ARCHIVE_BASE + commit
    request = urllib.request.Request(archive_url, headers={"User-Agent": "HuntVision/0.2 reference-sync"})
    with urllib.request.urlopen(request, timeout=120) as response:
        if urlparse(response.geturl()).hostname != "codeload.github.com":
            raise RuntimeError("Sigma archive redirected outside the approved codeload host.")
        reader = _HashingLimitReader(response, MAX_SIGMA_ARCHIVE_BYTES)
        try:
            with tarfile.open(fileobj=reader, mode="r|gz") as tar:
                by_technique: dict[str, dict[str, str]] = {}
                rules_by_id: dict[str, dict[str, Any]] = {}
                archive_prefix = f"sigma-{commit}/"
                selected_roots = ("rules/", "rules-threat-hunting/", "rules-emerging-threats/", "rules-dfir/")
                rule_bytes = 0
                record_count = 0
                for member in tar:
                    name = member.name
                    if not member.isfile() or not name.startswith(archive_prefix):
                        continue
                    relative = name[len(archive_prefix):]
                    if not relative.startswith(selected_roots) or not relative.lower().endswith((".yml", ".yaml")):
                        continue
                    if member.size <= 0 or member.size > MAX_SIGMA_RULE_BYTES:
                        continue
                    rule_bytes += member.size
                    if rule_bytes > MAX_SIGMA_TOTAL_RULE_BYTES:
                        raise RuntimeError("Sigma rule content exceeds the configured 40 MB processing limit.")
                    stream = tar.extractfile(member)
                    if stream is None:
                        continue
                    raw = stream.read(MAX_SIGMA_RULE_BYTES + 1)
                    for record in _rule_records(raw, relative, commit):
                        record_count += 1
                        if record_count > MAX_SIGMA_RULES:
                            raise RuntimeError("Sigma archive exceeds the 12,000 ATT&CK-tagged rule limit.")
                        rules_by_id.setdefault(record["id"], record)
                        for technique_id in record["attack_ids"]:
                            by_technique.setdefault(technique_id, {}).setdefault(record["id"], record["id"])
                if not by_technique:
                    raise RuntimeError("No ATT&CK-tagged Sigma rules were found in the supported rule folders.")
                while reader.read(64 * 1024):
                    pass
        except (tarfile.TarError, OSError) as exc:
            raise RuntimeError("The Sigma source archive is invalid or could not be read.") from exc
    level_order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "informational": 4}
    normalized = {
        technique_id: sorted(
            (rule_id for rule_id in rule_ids if rule_id in rules_by_id),
            key=lambda rule_id: (level_order.get(rules_by_id[rule_id].get("level", "").lower(), 5), rules_by_id[rule_id].get("title", "").lower(), rule_id),
        )
        for technique_id, rule_ids in by_technique.items()
    }
    retrieved_at = datetime.now(timezone.utc).isoformat(timespec="seconds")
    source_archive_digest = reader.digest.hexdigest()
    canonical_snapshot = json.dumps(
        {"commit": commit, "rules": rules_by_id, "by_technique": normalized},
        ensure_ascii=False, sort_keys=True, separators=(",", ":"),
    ).encode("utf-8")
    archive_digest = hashlib.sha256(canonical_snapshot).hexdigest()
    result = {
        "catalog_id": f"{SIGMA_KIND}:{commit}:{archive_digest}",
        "catalog_kind": SIGMA_KIND,
        "framework": "SigmaHQ",
        "repository": SIGMA_REPOSITORY,
        "license_url": SIGMA_LICENSE_URL,
        "source_url": f"{SIGMA_REPOSITORY}/tree/{commit}",
        "retrieved_at": retrieved_at,
        "commit": commit,
        "sha256": archive_digest,
        "source_archive_sha256": source_archive_digest,
        "rule_count": len(rules_by_id),
        "technique_count": len(normalized),
        "rules": rules_by_id,
        "by_technique": normalized,
    }
    _write_snapshot(result)
    recorded = store.record_catalog_snapshot(SIGMA_KIND, result["source_url"], retrieved_at, archive_digest, len(rules_by_id))
    stored = _read_snapshot(sigma_catalog_path(archive_digest)) or result
    stored["last_checked_at"] = recorded["last_checked_at"]
    return stored
