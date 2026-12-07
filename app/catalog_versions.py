from __future__ import annotations

import re
import threading
import time
import urllib.request
from urllib.parse import urlparse

import yaml

from app.catalog import ATTACK_CATALOGS

ATTACK_INDEX_URL = "https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/index.md"
ATLAS_MANIFEST_URL = "https://raw.githubusercontent.com/mitre-atlas/atlas-data/main/dist/manifest.yaml"
MAX_VERSION_INDEX_BYTES = 2 * 1024 * 1024
VERSION_CACHE_SECONDS = 60 * 60

_CACHE: dict[str, tuple[float, list[str]]] = {}
_TEXT_CACHE: dict[str, tuple[float, str]] = {}
_CACHE_LOCK = threading.RLock()


def _fetch_text(url: str) -> str:
    request = urllib.request.Request(url, headers={"User-Agent": "HuntVision/0.2 version-index"})
    with urllib.request.urlopen(request, timeout=3) as response:
        if urlparse(response.geturl()).hostname != "raw.githubusercontent.com":
            raise RuntimeError("The version index redirected outside the approved GitHub raw host.")
        raw = response.read(MAX_VERSION_INDEX_BYTES + 1)
    if len(raw) > MAX_VERSION_INDEX_BYTES:
        raise RuntimeError("The version index exceeds its configured size limit.")
    return raw.decode("utf-8", "strict")


def _cached_versions(key: str, load_versions) -> list[str]:
    now = time.monotonic()
    with _CACHE_LOCK:
        cached = _CACHE.get(key)
        if cached and now - cached[0] < VERSION_CACHE_SECONDS:
            return list(cached[1])
        try:
            versions = load_versions()
        except Exception:
            if cached:
                return list(cached[1])
            _CACHE[key] = (now, [])
            return []
        clean = list(dict.fromkeys(version for version in versions if version))
        _CACHE[key] = (now, clean)
        return list(clean)


def _cached_text(key: str, url: str) -> str:
    now = time.monotonic()
    with _CACHE_LOCK:
        cached = _TEXT_CACHE.get(key)
        if cached and now - cached[0] < VERSION_CACHE_SECONDS:
            return cached[1]
        try:
            text = _fetch_text(url)
        except Exception:
            if cached:
                return cached[1]
            raise
        _TEXT_CACHE[key] = (now, text)
        return text


def available_attack_versions(kind: str) -> list[str]:
    source = ATTACK_CATALOGS.get(kind)
    if not source:
        return []

    def load_versions() -> list[str]:
        text = _cached_text("attack-index", ATTACK_INDEX_URL)
        pattern = re.compile(
            rf"\[{re.escape(source['title'])} ATT&CK v(\d+\.\d+(?:-beta)?)\]"
            rf"\(https://raw\.githubusercontent\.com/mitre-attack/attack-stix-data/master/"
            rf"{re.escape(source['domain'])}/{re.escape(source['domain'])}-\1\.json\)"
        )
        return pattern.findall(text)

    return _cached_versions(f"attack:{kind}", load_versions)


def available_atlas_versions() -> list[str]:
    def load_versions() -> list[str]:
        manifest = yaml.safe_load(_cached_text("atlas-manifest", ATLAS_MANIFEST_URL))
        if not isinstance(manifest, list):
            raise RuntimeError("The ATLAS version manifest has an unsupported structure.")
        releases = []
        for entry in manifest:
            if not isinstance(entry, dict):
                continue
            release = str(entry.get("release", ""))
            if not re.fullmatch(r"\d{4}\.\d{2}(?:\.\d+)?", release):
                continue
            versions = entry.get("versions")
            if not isinstance(versions, list):
                continue
            if any(
                isinstance(item, dict)
                and re.fullmatch(r"6\.\d+\.\d+", str(item.get("format-version", "")))
                and item.get("path") == f"v6/ATLAS-{release}.yaml"
                for item in versions
            ):
                releases.append(release)
        return releases

    return _cached_versions("atlas", load_versions)
