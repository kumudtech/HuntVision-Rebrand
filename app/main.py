from __future__ import annotations

import json
import hashlib
import csv
import io
import os
import re
import secrets
import sqlite3
import time
import zipfile
from contextlib import asynccontextmanager
from copy import deepcopy
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import quote, urlsplit

from fastapi import FastAPI, File, Request, UploadFile
from fastapi.responses import HTMLResponse, RedirectResponse, Response
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from starlette.concurrency import run_in_threadpool
from starlette.middleware.trustedhost import TrustedHostMiddleware

from app import store
from app.atlas_catalog import ATLAS_KIND, load_atlas_catalog, sync_atlas_catalog
from app.catalog import ATTACK_CATALOGS, CATALOG_KIND, load_catalog, sync_catalog
from app.catalog_versions import available_attack_versions, available_atlas_versions
from app.ctid_catalog import CTID_KIND, load_ctid_catalog, sync_ctid_mappings
from app.kev_catalog import KEV_KIND, load_kev_catalog, sync_kev_catalog
from app.nist_catalog import NIST_KIND, load_nist_catalog, sync_nist_catalog
from app.sigma_catalog import SIGMA_KIND, load_sigma_catalog, sync_sigma_catalog
from app.coverage import CONTROL_REVIEW_STATUSES, mapped_control_review
from app.hunt_planning import POSTURE_STATUSES, build_technique_matrix, build_war_room_workspace
from app.diagrams import parse_drawio, validate_architecture
from app.hunting import build_hunt_plan
from app.reports import (
    build_dfd_export,
    build_nist_maturity_assessment,
    build_presentation,
    build_security_architecture_review,
    build_workbook,
)
from app.security import encrypt_json, hash_password, verify_password
from app.telemetry import TELEMETRY_STATUSES, telemetry_checklist, telemetry_counts, telemetry_sources
from app.threat_model import REVIEW_STATUSES, build_threat_model
from app.visual_diagrams import parse_visual_diagram

ROOT = Path(__file__).resolve().parent
MAX_UPLOAD = max(1024, min(int(os.environ.get("THV_MAX_UPLOAD_BYTES", "15728640")), 50 * 1024 * 1024))
SESSION_HOURS = max(1, min(int(os.environ.get("THV_SESSION_HOURS", "12")), 72))
COOKIE_SECURE = os.environ.get("THV_SECURE_COOKIE", "true").lower() in {"1", "true", "yes"}
COOKIE_NAME = "__Host-threatvision" if COOKIE_SECURE else "threatvision"
ALLOWED_HOSTS = [item.strip() for item in os.environ.get("THV_ALLOWED_HOSTS", "localhost,127.0.0.1").split(",") if item.strip()]
ASSESSMENT_TABS = {
    "architecture-map": "Architecture Map",
    "asset-list": "Asset List",
    "crown-jewels": "Crown Jewels",
    "data": "Threat Library",
    "war-room": "Hunt Planning",
    "threat-modelling": "Threat Modeling",
    "cyber-simulation": "Tabletop Exercise",
    "reports": "Reports",
}
@asynccontextmanager
async def lifespan(_: FastAPI):
    if os.name != "nt":
        os.umask(0o077)
    store.initialize()
    # Fail at startup instead of accepting customer data if the encryption key is absent or invalid.
    encrypt_json({"startup": "key-check"})
    yield


app = FastAPI(title="HuntVision", docs_url=None, redoc_url=None, openapi_url=None, lifespan=lifespan)
app.add_middleware(TrustedHostMiddleware, allowed_hosts=ALLOWED_HOSTS)
app.mount("/static", StaticFiles(directory=str(ROOT / "static")), name="static")
templates = Jinja2Templates(directory=str(ROOT / "templates"))

@app.middleware("http")
async def security_headers(request: Request, call_next):
    response = await call_next(request)
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("X-Frame-Options", "DENY")
    response.headers.setdefault("Referrer-Policy", "same-origin")
    response.headers.setdefault("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
    response.headers.setdefault(
        "Content-Security-Policy",
        "default-src 'self'; img-src 'self' data:; style-src 'self'; script-src 'self'; "
        "object-src 'none'; base-uri 'self'; frame-ancestors 'none'; form-action 'self'",
    )
    if request.url.scheme == "https":
        response.headers.setdefault("Strict-Transport-Security", "max-age=31536000")
    response.headers.setdefault("Cache-Control", "no-store")
    return response


def _cookie_options() -> dict:
    return {"httponly": True, "secure": COOKIE_SECURE, "samesite": "lax", "path": "/"}


def _session(request: Request) -> dict | None:
    token = request.cookies.get(COOKIE_NAME)
    if not token:
        return None
    session = store.get_session(token)
    if session:
        session["token"] = token
    return session


def _same_origin(request: Request) -> bool:
    source = request.headers.get("origin") or request.headers.get("referer")
    if not source:
        return False
    try:
        parsed = urlsplit(source)
    except ValueError:
        return False
    host = request.headers.get("host", "").lower()
    forwarded_scheme = request.headers.get("x-forwarded-proto", "").split(",", 1)[0].strip().lower()
    scheme = forwarded_scheme or request.url.scheme.lower()
    return parsed.scheme.lower() == scheme and parsed.netloc.lower() == host


def _csrf_ok(request: Request, session: dict, form: dict) -> bool:
    supplied = str(form.get("csrf_token", ""))
    return _same_origin(request) and secrets.compare_digest(supplied, session["csrf_token"])


def _login_failure_key(request: Request, username: str) -> str:
    address = request.client.host if request.client else "unknown"
    raw_key = f"{address}:{username.lower()[:64]}".encode("utf-8")
    return hashlib.sha256(raw_key).hexdigest()


def _login_blocked(key: str) -> bool:
    return store.login_rate_limit_failures(key, 900) >= 5


def _login_failed(key: str) -> None:
    store.record_login_failure(key, 900)


def _clear_login_failures(key: str) -> None:
    store.clear_login_failures(key)


def _action_allowed(session: dict, action: str, project_id: str, limit: int, window_seconds: int) -> bool:
    key = ":".join((action, str(session.get("tenant_id", "")), str(session.get("user_id", "")), project_id))
    return store.consume_action_limit(key, limit, window_seconds)


def _login_page(request: Request, error: str = "", status_code: int = 200, notice: str = ""):
    return templates.TemplateResponse(
        request=request,
        name="login.html",
        context={"session": None, "error": error, "notice": notice},
        status_code=status_code,
    )


def _project_or_404(project_id: str, session: dict) -> dict:
    if session.get("role") == "platform_admin":
        if (
            not session.get("platform_context_tenant_id")
            or session.get("platform_context_project_id") != project_id
        ):
            from fastapi import HTTPException
            raise HTTPException(status_code=404, detail="Open this customer assessment from Platform operations first")
    project = store.get_project(project_id, session["tenant_id"])
    if not project:
        from fastapi import HTTPException
        raise HTTPException(status_code=404, detail="Assessment not found")
    return project


def _architecture_map_data(project: dict) -> dict:
    architecture = project.get("architecture") or {}
    components = architecture.get("components", []) if isinstance(architecture, dict) else []
    flows = architecture.get("flows", []) if isinstance(architecture, dict) else []
    visible = components[:32]
    node_width, node_height = 218, 76
    column_gap, row_gap = 24, 50
    left, top = 28, 28
    nodes = []
    positions = {}
    for index, component in enumerate(visible):
        column, row = index % 4, index // 4
        node = {
            "id": component.get("id", ""),
            "name": component.get("name", "Unnamed component"),
            "kind": component.get("kind", "Component"),
            "trust_zone": component.get("trust_zone", ""),
            "crown_jewel": bool(component.get("crown_jewel")),
            "internet_exposed": bool(component.get("internet_exposed")),
            "data_sensitivity": component.get("data_sensitivity", "Unknown"),
            "authentication": component.get("authentication", "Unknown"),
            "details": component.get("details", ""),
            "x": left + column * (node_width + column_gap),
            "y": top + row * (node_height + row_gap),
        }
        nodes.append(node)
        positions[node["id"]] = node

    edges = []
    for flow in flows:
        source, target = positions.get(flow.get("source")), positions.get(flow.get("target"))
        if not source or not target:
            continue
        forward = target["x"] > source["x"]
        x1 = source["x"] + (node_width if forward else 0)
        y1 = source["y"] + node_height / 2
        x2 = target["x"] + (0 if forward else node_width)
        y2 = target["y"] + node_height / 2
        bend = max(30, abs(x2 - x1) * .42)
        c1 = x1 + (bend if forward else -bend)
        c2 = x2 - (bend if forward else -bend)
        edges.append({
            "id": flow.get("id", ""), "label": flow.get("label", ""),
            "source": source["id"], "target": target["id"],
            "path": f"M {x1:g} {y1:g} C {c1:g} {y1:g}, {c2:g} {y2:g}, {x2:g} {y2:g}",
        })

    threat_model = project.get("threat_model") if isinstance(project.get("threat_model"), dict) else {}
    by_name = {str(item.get("name", "")).casefold(): item.get("id", "") for item in components}
    candidates = []
    events = threat_model.get("events", []) + threat_model.get("maestro_events", [])
    for event in events[:80]:
        related_ids = set()
        if event.get("component_id"):
            related_ids.add(str(event["component_id"]))
        related_ids.update(str(item) for item in event.get("element_ids", []) if item)
        jewel_name = str(event.get("related_crown_jewel", "")).strip()
        if jewel_name and jewel_name.casefold() in by_name:
            related_ids.add(by_name[jewel_name.casefold()])
        candidates.append({
            "id": event.get("id", ""),
            "title": event.get("scenario") or event.get("element_name") or "Threat-model candidate",
            "status": event.get("status", "Needs review"),
            "framework": event.get("framework", "Threat Modeling"),
            "component_ids": sorted(related_ids),
        })
    findings = project.get("findings")
    hunt_findings = findings.get("findings", []) if isinstance(findings, dict) else []
    for finding in hunt_findings[:80]:
        related_ids = set()
        for name in finding.get("related_crown_jewels", []):
            component_id = by_name.get(str(name).casefold())
            if component_id:
                related_ids.add(component_id)
        component_id = finding.get("component_id") or finding.get("asset_id")
        if component_id:
            related_ids.add(str(component_id))
        candidates.append({
            "id": finding.get("id", ""),
            "title": finding.get("hypothesis") or finding.get("title") or "Hunt-plan lead",
            "status": finding.get("status", "Needs review"),
            "framework": "Hunt Planning",
            "component_ids": sorted(related_ids),
        })

    rows = max(1, (len(nodes) + 3) // 4)
    return {
        "nodes": nodes, "edges": edges,
        "width": left * 2 + 4 * node_width + 3 * column_gap,
        "height": top * 2 + rows * node_height + max(0, rows - 1) * row_gap,
        "flow_count": len(flows),
        "omitted_components": max(0, len(components) - len(nodes)),
        "omitted_flows": max(0, len(flows) - len(edges)),
        "threat_candidates": candidates[:32],
    }


def _platform_admin_session(request: Request) -> dict | None:
    session = _session(request)
    if not session:
        return None
    if session.get("role") != "platform_admin":
        from fastapi import HTTPException
        raise HTTPException(status_code=403, detail="Platform administrator access required")
    return session


def _workspace_admin_session(request: Request) -> dict | None:
    session = _session(request)
    if not session:
        return None
    if session.get("role") != "admin":
        from fastapi import HTTPException
        raise HTTPException(status_code=403, detail="Customer administrator access required")
    return session


def _admin_password(form: dict) -> str:
    password = str(form.get("password", ""))
    confirmation = str(form.get("password_confirm", ""))
    if password != confirmation:
        raise ValueError("Passwords do not match.")
    if len(password) < 14 or len(password) > 256:
        raise ValueError("Use a password between 14 and 256 characters.")
    return password


def _admin_username(value: object) -> str:
    username = str(value or "").strip().lower()
    if not re.fullmatch(r"[a-z0-9][a-z0-9._@+-]{1,63}", username):
        raise ValueError("Username must be 2–64 lowercase letters, numbers, or . _ @ + - characters.")
    return username


def _platform_admin_reauth(request: Request, session: dict, current_password: str, action: str) -> str:
    attempt_key = _login_failure_key(request, f"{action}:{session['username']}")
    if _login_blocked(attempt_key):
        return "Password verification is temporarily locked. Try again in 15 minutes."
    actor = store.get_user(session["username"])
    if (
        not actor
        or not actor.get("active")
        or actor["id"] != session["user_id"]
        or len(current_password) > 256
        or not verify_password(current_password, actor["password_hash"])
    ):
        _login_failed(attempt_key)
        return "Your current password was not accepted."
    _clear_login_failures(attempt_key)
    return ""


def _admin_redirect(message: str, error: bool = False, destination: str = "/platform") -> RedirectResponse:
    key = "error" if error else "notice"
    return RedirectResponse(f"{destination}?{key}={quote(message)}", status_code=303)


def _workspace_team_redirect(message: str, error: bool = False) -> RedirectResponse:
    key = "error" if error else "notice"
    return RedirectResponse(f"/workspace/team?{key}={quote(message)}", status_code=303)


def _threat_library_context(
    session: dict, dataset_filter: str, type_filter: str, q: str
) -> dict:
    attack_catalogs = {kind: load_catalog(kind=kind) for kind in ATTACK_CATALOGS}
    atlas_catalog = load_atlas_catalog()
    ctid_catalog = load_ctid_catalog()
    kev_catalog = load_kev_catalog()
    nist_catalog = load_nist_catalog()
    sigma_catalog = load_sigma_catalog()
    source_specs = [
        (kind, f"MITRE ATT&CK {source['title']}", attack_catalogs[kind], "techniques")
        for kind, source in ATTACK_CATALOGS.items()
    ] + [
        (ATLAS_KIND, "MITRE ATLAS", atlas_catalog, "techniques"),
        (CTID_KIND, "CTID mappings", ctid_catalog, "mapping rows"),
        (KEV_KIND, "CISA KEV", kev_catalog, "vulnerabilities"),
        (NIST_KIND, "NIST SP 800-53 Rev. 5", nist_catalog, "controls and enhancements"),
        (SIGMA_KIND, "SigmaHQ", sigma_catalog, "ATT&CK-tagged rules"),
    ]
    catalog_sources = []
    sync_endpoints = {
        **{kind: "/platform/catalogs/attack/sync" for kind in ATTACK_CATALOGS},
        ATLAS_KIND: "/platform/catalogs/atlas/sync",
        CTID_KIND: "/platform/catalogs/ctid/sync",
        KEV_KIND: "/platform/catalogs/kev/sync",
        NIST_KIND: "/platform/catalogs/nist/sync",
        SIGMA_KIND: "/platform/catalogs/sigma/sync",
    }
    source_descriptions = {
        **{kind: "MITRE ATT&CK tactics, techniques, and associated adversary profiles." for kind in ATTACK_CATALOGS},
        ATLAS_KIND: "MITRE's AI and machine-learning threat techniques, entities, software, and case studies.",
        CTID_KIND: "CTID relationships from ATT&CK techniques to NIST controls and selected CVEs.",
        KEV_KIND: "CISA's public catalog of vulnerabilities known to be exploited in the wild.",
        NIST_KIND: "The official SP 800-53 Rev. 5 control catalog and enhancements.",
        SIGMA_KIND: "ATT&CK-tagged Sigma detection-rule metadata; rules are not executed by HuntVision.",
    }
    attack_terms = "https://attack.mitre.org/resources/terms-of-use/"
    attack_versions = {
        kind: available_attack_versions(kind)
        for kind in ATTACK_CATALOGS
    } if session.get("role") == "platform_admin" else {}
    atlas_versions = available_atlas_versions() if session.get("role") == "platform_admin" else []
    latest_only_labels = {
        CTID_KIND: "Latest mapping set",
        KEV_KIND: "Current KEV feed",
        NIST_KIND: "Latest NIST release",
        SIGMA_KIND: "Latest repository commit",
    }
    for kind, title, data, count_label in source_specs:
        snapshot = store.get_catalog_snapshot(kind)
        snapshots = store.list_catalog_snapshots(kind)
        if kind in ATTACK_CATALOGS:
            versions = attack_versions.get(kind, [])
        elif kind == ATLAS_KIND:
            versions = atlas_versions
        else:
            versions = []
        version_options = [
            {"value": version, "label": f"v{version}{' (latest)' if index == 0 else ''}"}
            for index, version in enumerate(versions)
        ]
        has_release_versions = bool(versions) and kind in {*ATTACK_CATALOGS, ATLAS_KIND}
        if not version_options and kind in {*ATTACK_CATALOGS, ATLAS_KIND}:
            version_options = [{"value": "latest", "label": "Latest available"}]
        elif not version_options:
            version_options = [{"value": "latest", "label": latest_only_labels[kind]}]
        if not snapshot:
            version_label = "Not synced"
        elif kind in ATTACK_CATALOGS:
            release = data.get("release_version")
            version_label = f"v{release} · snapshot {snapshot['sha256'][:10]}" if release else f"Snapshot {snapshot['sha256'][:10]}"
        elif kind == ATLAS_KIND:
            version_label = f"ATLAS {data.get('content_version') or 'active'}"
        elif kind == CTID_KIND:
            version_label = f"ATT&CK {data.get('attack_version') or 'mapping'}"
        elif kind == KEV_KIND:
            version_label = f"KEV {data.get('catalog_version') or 'active'}"
        elif kind == NIST_KIND:
            version_label = f"Rev. 5 · {data.get('content_version') or 'active'}"
        else:
            version_label = f"Commit {(data.get('commit') or snapshot['sha256'])[:10]}"
        if kind in ATTACK_CATALOGS:
            stored_release = str(data.get("release_version") or "")
            stored_version_label = f"v{stored_release}" if stored_release else ("Rolling snapshot" if snapshot else version_label)
            latest_release = versions[0] if versions else ""
            latest_version_label = f"v{latest_release} (latest)" if latest_release else ""
        elif kind == ATLAS_KIND:
            stored_release = str(data.get("content_version") or "")
            stored_version_label = f"ATLAS {stored_release}" if stored_release else version_label
            latest_release = versions[0] if versions else ""
            latest_version_label = f"ATLAS {latest_release} (latest)" if latest_release else ""
        else:
            stored_release = ""
            stored_version_label = version_label
            latest_release = ""
            latest_version_label = ""
        if not snapshot:
            status_label, status_state = "Not synced", "empty"
            pulled_label = "—"
        else:
            status_label, status_state = "Synced", "ready"
            pulled_at = datetime.fromisoformat(snapshot["retrieved_at"].replace("Z", "+00:00"))
            if pulled_at.tzinfo is None:
                pulled_at = pulled_at.replace(tzinfo=timezone.utc)
            pulled_label = pulled_at.astimezone(timezone.utc).strftime("%b %d, %Y · %I:%M %p UTC").replace(" 0", " ")
        if snapshot and latest_release and stored_release:
            is_up_to_date = stored_release.removeprefix("v") == latest_release.removeprefix("v")
            status_label, status_state = (
                ("Up to date", "up-to-date") if is_up_to_date else ("Update available", "update-available")
            )
        records_label = f"{snapshot['object_count']:,} {count_label}" if snapshot else "No active records"
        catalog_sources.append({
            "kind": kind,
            "title": title,
            "snapshot": snapshot,
            "catalog": data,
            "count_label": count_label,
            "records_label": records_label,
            "stored_version_label": stored_version_label,
            "latest_version_label": latest_version_label,
            "pulled_label": pulled_label,
            "status_label": status_label,
            "status_state": status_state,
            "snapshots": snapshots,
            "snapshots_count": len(snapshots),
            "version_label": version_label,
            "version_options": version_options,
            "selected_version": version_options[0]["value"],
            "pull_button_label": "Pull release" if has_release_versions else "Pull latest",
            "sync_endpoint": sync_endpoints[kind],
            "description": source_descriptions[kind],
            "sync_kind": kind if kind in ATTACK_CATALOGS else "",
            "license_url": attack_terms if kind in ATTACK_CATALOGS else data.get("license_url", ""),
        })

    cleaned_query = q.strip()[:100]
    context = {
        "session": session,
        "active_tab": "data",
        "current_project_id": None,
        "catalog_sources": catalog_sources,
        "catalog_source_groups": [
            {
                "title": title,
                "palette": palette,
                "sources": [source for source in catalog_sources if source["kind"] in kinds],
            }
            for title, kinds, palette in (
                ("ATT&CK domains and AI threats", {*ATTACK_CATALOGS, ATLAS_KIND}, "threat"),
                ("Threat-informed mappings", {CTID_KIND, KEV_KIND}, "mapping"),
                ("Controls and detection rules", {NIST_KIND, SIGMA_KIND}, "control"),
            )
        ],
        "attack_catalogs": attack_catalogs,
        "stored_inventory_columns": _stored_inventory_columns(attack_catalogs, atlas_catalog),
        "stored_inventory_rows": _stored_inventory_rows(attack_catalogs, atlas_catalog),
        "mapping_summary": _catalog_mapping_summary(ctid_catalog, nist_catalog, kev_catalog),
        "catalog_storage_bytes": _catalog_storage_bytes(),
        "catalog_snapshot_count": sum(item["snapshots_count"] for item in catalog_sources),
        "catalog_search_query": cleaned_query,
        "catalog_search_dataset": dataset_filter,
        "catalog_search_type": type_filter,
        "catalog_search_results": [],
        "catalog_search_result_count": 0,
        "catalog_dataset_options": _catalog_dataset_options(),
        "catalog_record_type_options": _catalog_record_type_options(),
    }
    dataset_values = {key for key, _ in context["catalog_dataset_options"]}
    type_values = {key for key, _ in context["catalog_record_type_options"]}
    if dataset_filter not in dataset_values:
        dataset_filter = "all"
        context["catalog_search_dataset"] = dataset_filter
    if type_filter not in type_values:
        type_filter = "all"
        context["catalog_search_type"] = type_filter
    if len(cleaned_query) >= 2:
        search_result = _search_local_catalogs(
            attack_catalogs, atlas_catalog, ctid_catalog, nist_catalog,
            kev_catalog, sigma_catalog, cleaned_query, dataset_filter, type_filter,
        )
        context["catalog_search_results"] = search_result["records"]
        context["catalog_search_result_count"] = search_result["count"]
    return context


def _catalog_dataset_options() -> list[tuple[str, str]]:
    return [("all", "All datasets")] + [
        (kind, f"ATT&CK {source['title']}") for kind, source in ATTACK_CATALOGS.items()
    ] + [
        (ATLAS_KIND, "MITRE ATLAS"), (CTID_KIND, "CTID mappings"),
        (NIST_KIND, "NIST SP 800-53"), (KEV_KIND, "CISA KEV"),
        (SIGMA_KIND, "SigmaHQ"),
    ]


def _catalog_record_type_options() -> list[tuple[str, str]]:
    return [
        ("all", "All types"), ("technique", "Technique"), ("group", "Group / entity"),
        ("software", "Software"), ("campaign", "Campaign / case study"),
        ("mitigation", "Mitigation"), ("control", "NIST control"),
        ("vulnerability", "Vulnerability / CVE"), ("detection_rule", "Detection rule"),
        ("mapping", "CTID mapping"),
    ]


def _search_local_catalogs(
    attack_catalogs: dict, atlas: dict, ctid: dict, nist: dict, kev: dict,
    sigma: dict, query: str, dataset_filter: str, type_filter: str,
) -> dict:
    records: list[dict] = []
    dataset_labels = {key: label for key, label in _catalog_dataset_options()}
    tokens = query.casefold().split()

    def add(dataset: str, record_type: str, record_id: str, name: str, description: str = "", url: str = "", keywords: str = "") -> None:
        if dataset_filter not in {"all", dataset} or type_filter not in {"all", record_type}:
            return
        searchable = f"{record_id} {name} {description} {keywords}".casefold()
        if all(token in searchable for token in tokens):
            records.append({
                "dataset": dataset_labels.get(dataset, dataset),
                "record_type": record_type,
                "record_type_label": dict(_catalog_record_type_options()).get(record_type, record_type.title()),
                "id": record_id,
                "name": name or record_id,
                "description": description[:420],
                "url": url,
            })

    def add_named_map(dataset: str, record_type: str, items: dict, description_key: str = "description") -> None:
        if dataset_filter not in {"all", dataset} or type_filter not in {"all", record_type}:
            return
        for record_id, item in items.items():
            keyword_parts = []
            for key in (
                "aliases", "tactics", "platforms", "technique_ids", "software_ids",
                "attack_ids", "tags", "cwes", "vendor_project", "product",
                "level", "status", "author", "rule_type", "family_name",
                "entity_type", "type", "activity_purposes",
            ):
                value = item.get(key, "")
                if isinstance(value, (list, tuple, set)):
                    keyword_parts.extend(str(part) for part in value)
                elif value:
                    keyword_parts.append(str(value))
            add(
                dataset, record_type, str(item.get("id") or record_id),
                str(item.get("name") or item.get("title") or record_id),
                str(item.get(description_key, "")), str(item.get("url", "")),
                " ".join(keyword_parts),
            )

    for kind, catalog in attack_catalogs.items():
        add_named_map(kind, "technique", catalog.get("techniques", {}))
        profiles = catalog.get("profiles", {})
        for profile_type, record_type in (("groups", "group"), ("software", "software"), ("campaigns", "campaign")):
            add_named_map(kind, record_type, profiles.get(profile_type, {}))
    add_named_map(ATLAS_KIND, "technique", atlas.get("techniques", {}))
    atlas_profiles = atlas.get("profiles", {})
    add_named_map(ATLAS_KIND, "group", atlas_profiles.get("entities", {}))
    add_named_map(ATLAS_KIND, "software", atlas_profiles.get("software", {}))
    add_named_map(ATLAS_KIND, "campaign", atlas_profiles.get("case_studies", {}))
    add_named_map(ATLAS_KIND, "mitigation", atlas.get("mitigations", {}))
    add_named_map(NIST_KIND, "control", nist.get("controls", {}), "statement")
    add_named_map(KEV_KIND, "vulnerability", kev.get("vulnerabilities", {}))
    add_named_map(SIGMA_KIND, "detection_rule", sigma.get("rules", {}), "description")

    nist_mappings = ctid.get("nist", {}).get("by_control", {})
    for control_id, mappings in nist_mappings.items():
        example = mappings[0] if mappings else {}
        technique_ids = sorted({entry.get("technique_id", "") for entry in mappings if entry.get("technique_id")})
        add(
            CTID_KIND, "mapping", control_id,
            str(example.get("control_name") or control_id),
            f"Related ATT&CK techniques: {', '.join(technique_ids[:20])}",
            (example.get("references") or [""])[0],
        )
    for technique_id, notes in ctid.get("nist", {}).get("not_mappable", {}).items():
        example = notes[0] if notes else {}
        add(
            CTID_KIND, "mapping", technique_id,
            str(example.get("technique_name") or technique_id),
            f"CTID marks this technique as non-mappable to NIST SP 800-53.{(' ' + example.get('note', '')) if example.get('note') else ''}",
        )
    kev_mappings: dict[str, set[str]] = {}
    kev_names: dict[str, str] = {}
    for domain in ctid.get("kev", {}).get("by_domain", {}).values():
        for cve_id, mappings in domain.get("by_cve", {}).items():
            kev_mappings.setdefault(cve_id, set()).update(entry.get("technique_id", "") for entry in mappings)
            kev_names.setdefault(cve_id, next((entry.get("description", "") for entry in mappings if entry.get("description")), cve_id))
    for cve_id, technique_ids in kev_mappings.items():
        add(CTID_KIND, "mapping", cve_id, kev_names.get(cve_id, cve_id),
            f"ATT&CK techniques: {', '.join(sorted(technique_ids)[:20])}")

    records.sort(key=lambda row: (row["dataset"], row["record_type_label"], row["id"].casefold()))
    return {"records": records[:50], "count": len(records)}


def _stored_inventory_columns(attack_catalogs: dict, atlas: dict) -> list[dict]:
    columns = []
    for kind, source in ATTACK_CATALOGS.items():
        catalog = attack_catalogs[kind]
        snapshot = store.get_catalog_snapshot(kind)
        columns.append({"kind": kind, "label": source["title"], "version": f"Snapshot {snapshot['sha256'][:8]}" if snapshot else "Not synced", "retrieved_at": snapshot["retrieved_at"] if snapshot else "", "available": bool(snapshot)})
    atlas_snapshot = store.get_catalog_snapshot(ATLAS_KIND)
    columns.append({"kind": ATLAS_KIND, "label": "ATLAS", "version": f"v{atlas.get('content_version') or '—'}" if atlas_snapshot else "Not synced", "retrieved_at": atlas_snapshot["retrieved_at"] if atlas_snapshot else "", "available": bool(atlas_snapshot)})
    return columns


def _stored_inventory_rows(attack_catalogs: dict, atlas: dict) -> list[dict]:
    labels = ["Techniques", "Groups", "Entities", "Software", "Campaigns", "Case studies", "Mitigations", "Data components", "Stored relationship references"]
    counts: dict[str, dict[str, int]] = {label: {} for label in labels}

    def set_counts(column: str, catalog: dict, atlas_source: bool = False) -> None:
        profiles = catalog.get("profiles", {})
        techniques = catalog.get("techniques", {})
        mitigation_ids = {item for technique in techniques.values() for item in technique.get("mitigation_ids", [])}
        component_ids = {item for technique in techniques.values() for item in technique.get("data_components", [])}
        profile_relationships = sum(
            len(item.get("technique_ids", [])) + len(item.get("software_ids", []))
            + len(item.get("entity_ids", []))
            for group in profiles.values() for item in group.values()
        )
        technique_relationships = sum(
            len(item.get("mitigation_ids", [])) + len(item.get("data_components", []))
            + len(item.get("case_study_ids", []))
            for item in techniques.values()
        )
        counts["Techniques"][column] = len(techniques)
        counts["Groups"][column] = len(profiles.get("groups", {})) if not atlas_source else None
        counts["Entities"][column] = len(profiles.get("entities", {})) if atlas_source else None
        counts["Software"][column] = len(profiles.get("software", {}))
        counts["Campaigns"][column] = len(profiles.get("campaigns", {})) if not atlas_source else None
        counts["Case studies"][column] = len(profiles.get("case_studies", {})) if atlas_source else None
        counts["Mitigations"][column] = len(catalog.get("mitigations", {})) if atlas_source else len(mitigation_ids)
        counts["Data components"][column] = len(component_ids) if not atlas_source else None
        counts["Stored relationship references"][column] = profile_relationships + technique_relationships

    for kind, source in ATTACK_CATALOGS.items():
        set_counts(source["title"], attack_catalogs[kind])
    set_counts("ATLAS", atlas, atlas_source=True)
    columns = _stored_inventory_columns(attack_catalogs, atlas)
    return [{"label": row, "values": [counts[row].get(column["label"], "—") if column["available"] else "—" for column in columns]} for row in labels]


def _catalog_mapping_summary(ctid: dict, nist: dict, kev: dict) -> list[dict]:
    nist_map = ctid.get("nist", {})
    kev_map = ctid.get("kev", {}).get("by_domain", {})
    kev_techniques = {technique for domain in kev_map.values() for technique in domain.get("by_technique", {})}
    nist_descriptions = sum(bool(entries and entries[0].get("control_name")) for entries in nist_map.get("by_control", {}).values())
    return [
        {"dataset": "CTID → NIST SP 800-53", "available": bool(ctid.get("sha256")), "version": f"ATT&CK {ctid.get('attack_version') or '—'} · Rev. 5", "mappings": ctid.get("nist_mapping_rows", 0), "unique": ctid.get("nist_control_count", 0), "techniques": len(nist_map.get("by_technique", {})), "unmapped": len(nist_map.get("not_mappable", {})), "detail": f"{nist_descriptions} control descriptions"},
        {"dataset": "CTID → KEV / CVE", "available": bool(ctid.get("sha256")), "version": f"ATT&CK {ctid.get('attack_version') or '—'}", "mappings": ctid.get("kev_mapping_rows", 0), "unique": ctid.get("kev_cve_count", 0), "techniques": len(kev_techniques), "unmapped": "—", "detail": "Enterprise and Mobile associations"},
        {"dataset": "NIST SP 800-53 catalog", "available": bool(nist.get("sha256")), "version": f"Rev. 5 · {nist.get('content_version') or '—'}", "mappings": nist.get("control_count", 0), "unique": nist.get("active_control_count", 0), "techniques": "—", "unmapped": "—", "detail": "Controls and enhancements · active count shown"},
        {"dataset": "CISA KEV feed", "available": bool(kev.get("sha256")), "version": kev.get("catalog_version") or "—", "mappings": kev.get("count", 0), "unique": kev.get("count", 0), "techniques": "—", "unmapped": "—", "detail": f"Released {kev.get('date_released') or 'date not supplied'}"},
    ]


def _catalog_storage_bytes() -> int:
    root = store.data_dir() / "catalogs"
    if not root.exists():
        return 0
    total = 0
    for path in root.rglob("*.json"):
        try:
            total += path.stat().st_size
        except OSError:
            continue
    return total


def _customer_dashboard(request: Request, session: dict, error: str = "", status_code: int = 200):
    projects = store.list_projects(session["tenant_id"])
    totals = {"assets": 0, "crown_jewels": 0, "open_hunt_leads": 0, "hunt_plans": 0}
    for item in projects:
        project = store.get_project(item["id"], session["tenant_id"])
        architecture = project.get("architecture", {}) if project else {}
        components = architecture.get("components", []) if isinstance(architecture, dict) else []
        findings = project.get("findings") if project else None
        hunt_findings = findings.get("findings", []) if isinstance(findings, dict) else []
        item["asset_count"] = len(components)
        item["crown_jewel_count"] = sum(bool(component.get("crown_jewel")) for component in components)
        item["hunt_lead_count"] = len(hunt_findings)
        item["open_hunt_lead_count"] = sum(
            str(lead.get("status", "Needs review")).casefold() in {"needs review", "open"}
            for lead in hunt_findings
        )
        totals["assets"] += item["asset_count"]
        totals["crown_jewels"] += item["crown_jewel_count"]
        totals["open_hunt_leads"] += item["open_hunt_lead_count"]
        totals["hunt_plans"] += bool(findings)
        timestamp = int(item.get("updated_at") or 0)
        item["updated_label"] = datetime.fromtimestamp(timestamp, timezone.utc).strftime("%b %d, %Y") if timestamp else "Recently"
        if not item["has_architecture"]:
            item["next_step_label"] = "Add architecture"
            item["next_step_href"] = f"/projects/{item['id']}/sections/threat-modelling#diagram-upload"
            item["activity_label"] = "Assessment created"
        elif not item["crown_jewel_count"]:
            item["next_step_label"] = "Mark crown jewels"
            item["next_step_href"] = f"/projects/{item['id']}/sections/threat-modelling#architecture-panel"
            item["activity_label"] = "Architecture ready for review"
        elif not findings:
            item["next_step_label"] = "Build hunt plan"
            item["next_step_href"] = f"/projects/{item['id']}/sections/war-room"
            item["activity_label"] = "Crown jewels selected"
        else:
            item["next_step_label"] = "Review hunt leads"
            item["next_step_href"] = f"/projects/{item['id']}/sections/war-room#hunt-hypotheses"
            item["activity_label"] = f"{len(hunt_findings)} hunt leads ready for review"
    next_project = projects[0] if projects else None
    return templates.TemplateResponse(
        request=request,
        name="dashboard.html",
        context={"session": session, "projects": projects, "risk_summary": totals, "next_project": next_project, "error": error},
        status_code=status_code,
    )


def _report_filename(project_name: str, suffix: str) -> str:
    slug = re.sub(r"[^a-z0-9]+", "-", project_name.lower()).strip("-")[:48] or "assessment"
    return f"huntvision-{slug}.{suffix}"


@app.get("/healthz")
def healthz():
    return {"status": "ok"}


@app.get("/login", response_class=HTMLResponse)
def login(request: Request, notice: str = ""):
    if _session(request):
        return RedirectResponse("/", status_code=303)
    notices = {"password-changed": "Password updated. Sign in again with your new password."}
    return _login_page(request, notice=notices.get(notice, ""))


@app.post("/login", response_class=HTMLResponse)
async def login_submit(request: Request):
    form = await request.form()
    if not _same_origin(request):
        return _login_page(request, "Please sign in from this site.", 403)
    username = str(form.get("username", "")).strip().lower()
    password = str(form.get("password", ""))
    key = _login_failure_key(request, username)
    if _login_blocked(key):
        return _login_page(request, "Too many attempts. Try again in 15 minutes.", 429)
    if len(username) > 64 or len(password) > 256:
        _login_failed(key)
        return _login_page(request, "Username or password was not accepted.", 401)
    user = store.get_user(username)
    if not user or not user.get("active") or not verify_password(password, user["password_hash"]):
        _login_failed(key)
        return _login_page(request, "Username or password was not accepted.", 401)
    _clear_login_failures(key)
    token = store.new_token()
    csrf_token = store.new_token()
    expires_at = int(time.time()) + SESSION_HOURS * 3600
    store.create_session(user["id"], user["tenant_id"], token, csrf_token, expires_at)
    response = RedirectResponse("/", status_code=303)
    response.set_cookie(COOKIE_NAME, token, max_age=SESSION_HOURS * 3600, **_cookie_options())
    return response


@app.get("/account/security", response_class=HTMLResponse)
def account_security(request: Request, notice: str = ""):
    session = _session(request)
    if not session:
        return RedirectResponse("/login", status_code=303)
    notices = {"password-changed": "Password updated. Sign in again with your new password."}
    return templates.TemplateResponse(
        request=request,
        name="account_security.html",
        context={"session": session, "error": "", "notice": notices.get(notice, "")},
    )


@app.post("/account/security/password")
async def account_change_password(request: Request):
    session = _session(request)
    if not session:
        return RedirectResponse("/login", status_code=303)
    form = await request.form()
    if not _csrf_ok(request, session, form):
        from fastapi import HTTPException
        raise HTTPException(status_code=403, detail="Request verification failed")

    user = store.get_user(session["username"])
    if not user or not user.get("active") or user["id"] != session["user_id"]:
        return RedirectResponse("/login", status_code=303)

    attempt_key = _login_failure_key(request, f"self-password-change:{user['username']}")
    if _login_blocked(attempt_key):
        return templates.TemplateResponse(
            request=request,
            name="account_security.html",
            context={"session": session, "error": "Too many password checks. Try again in 15 minutes.", "notice": ""},
            status_code=429,
        )
    current_password = str(form.get("current_password", ""))
    if len(current_password) > 256 or not verify_password(current_password, user["password_hash"]):
        _login_failed(attempt_key)
        return templates.TemplateResponse(
            request=request,
            name="account_security.html",
            context={"session": session, "error": "Current password was not accepted.", "notice": ""},
            status_code=401,
        )
    _clear_login_failures(attempt_key)

    try:
        password = _admin_password(form)
        if verify_password(password, user["password_hash"]):
            raise ValueError("Choose a new password different from your current password.")
    except ValueError as exc:
        return templates.TemplateResponse(
            request=request,
            name="account_security.html",
            context={"session": session, "error": str(exc), "notice": ""},
            status_code=400,
        )
    if not store.update_password(user["username"], hash_password(password)):
        return templates.TemplateResponse(
            request=request,
            name="account_security.html",
            context={"session": session, "error": "Password could not be updated. Please try again.", "notice": ""},
            status_code=400,
        )
    response = RedirectResponse("/login?notice=password-changed", status_code=303)
    response.delete_cookie(COOKIE_NAME, path="/", secure=COOKIE_SECURE, httponly=True, samesite="lax")
    return response


@app.post("/logout")
async def logout(request: Request):
    session = _session(request)
    if not session:
        return RedirectResponse("/login", status_code=303)
    form = await request.form()
    if not _csrf_ok(request, session, form):
        from fastapi import HTTPException
        raise HTTPException(status_code=403, detail="Request verification failed")
    if session.get("role") == "platform_admin" and session.get("platform_context_tenant_id"):
        store.record_platform_access_event(
            session["user_id"], session["username"], session["platform_context_tenant_id"],
            session.get("platform_context_project_id"), "closed",
        )
    store.delete_session(session["token"])
    response = RedirectResponse("/login", status_code=303)
    response.delete_cookie(COOKIE_NAME, path="/", secure=COOKIE_SECURE, httponly=True, samesite="lax")
    return response


@app.get("/", response_class=HTMLResponse)
def dashboard(request: Request):
    session = _session(request)
    if not session:
        return RedirectResponse("/login", status_code=303)
    if session.get("role") == "platform_admin":
        return RedirectResponse("/platform", status_code=303)
    return _customer_dashboard(request, session)


@app.get("/workspace", response_class=HTMLResponse)
def customer_workspace(request: Request):
    session = _session(request)
    if not session:
        return RedirectResponse("/login", status_code=303)
    return _customer_dashboard(request, session)


@app.get("/workspace/sections/{tab}", response_class=HTMLResponse)
def open_workspace_section(
    request: Request, tab: str, error: str = "", notice: str = "",
    dataset: str = "all", record_type: str = "all", q: str = "", project_id: str = "",
):
    session = _session(request)
    if not session:
        return RedirectResponse("/login", status_code=303)
    if tab not in {*ASSESSMENT_TABS, "blog"}:
        from fastapi import HTTPException
        raise HTTPException(status_code=404, detail="Workspace section not found")
    if tab == "data":
        context = _threat_library_context(session, dataset, record_type, q)
        context.update({"error": error, "notice": _catalog_notice(notice)})
        return templates.TemplateResponse(request=request, name="threat_library.html", context=context)
    if tab == "blog":
        return templates.TemplateResponse(
            request=request,
            name="blog.html",
            context={"session": session, "active_tab": "blog"},
        )
    if tab in {"architecture-map", "asset-list", "crown-jewels"}:
        projects = store.list_projects(session["tenant_id"])
        if not projects:
            return templates.TemplateResponse(
                request=request,
                name="workspace_discovery.html",
                context={"session": session, "active_tab": tab, "project": None, "projects": []},
            )
        selected = project_id or projects[0]["id"]
        return RedirectResponse(f"/projects/{selected}/sections/{tab}", status_code=303)
    projects = store.list_projects(session["tenant_id"])
    if not projects:
        return RedirectResponse("/workspace", status_code=303)
    return RedirectResponse(f"/projects/{projects[0]['id']}/sections/{tab}", status_code=303)


def _catalog_notice(notice: str) -> str:
    return {
        "catalog-synced": "The selected ATT&CK snapshot is active for every workspace. Existing assessment reports keep their saved versions.",
        "atlas-synced": "The active ATLAS snapshot is available to every workspace. Existing reports keep their saved versions.",
        "ctid-synced": "The active CTID mappings are available to every workspace.",
        "kev-synced": "The active CISA KEV catalog is available to every workspace.",
        "nist-synced": "The active NIST SP 800-53 catalog is available to every workspace.",
        "sigma-synced": "The active SigmaHQ reference snapshot is available to every workspace.",
        "bulk-sync-complete": "All selected shared reference sources were updated. Existing assessments remain pinned to their saved snapshots.",
        "bulk-sync-partial": "Some sources could not be updated. Successful updates are available; retry any failed source.",
    }.get(notice, "")


@app.get("/platform", response_class=HTMLResponse)
def platform_dashboard(request: Request, error: str = "", notice: str = ""):
    session = _platform_admin_session(request)
    if not session:
        return RedirectResponse("/login", status_code=303)
    notices = {"customer-created": "Customer workspace and its first admin account were created."}
    return templates.TemplateResponse(
        request=request,
        name="platform_admin.html",
        context={
            "session": session,
            "tenants": store.list_tenants_with_users(),
            "platform_access_events": [
                {
                    **event,
                    "display_time": datetime.fromtimestamp(event["occurred_at"], timezone.utc).strftime("%b %d, %Y %H:%M UTC"),
                }
                for event in store.list_platform_access_events(12)
            ],
            "admin_view": "customers",
            "error": error,
            "notice": notices.get(notice, ""),
        },
    )


@app.get("/platform/customers/{tenant_id}/assessments", response_class=HTMLResponse)
def platform_customer_assessments(request: Request, tenant_id: str):
    session = _platform_admin_session(request)
    if not session:
        return RedirectResponse("/login", status_code=303)
    tenant = store.get_tenant_by_id(tenant_id)
    if not tenant:
        from fastapi import HTTPException
        raise HTTPException(status_code=404, detail="Customer workspace not found")
    return templates.TemplateResponse(
        request=request,
        name="platform_customer_assessments.html",
        context={
            "session": session,
            "tenant": tenant,
            "projects": store.list_projects(tenant_id),
        },
    )


@app.get("/platform/hunt-planning", response_class=HTMLResponse)
def platform_hunt_planning(request: Request):
    session = _platform_admin_session(request)
    if not session:
        return RedirectResponse("/login", status_code=303)
    customer_workspaces = []
    for tenant in store.list_tenants_with_users():
        projects = store.list_projects(tenant["id"])
        if projects:
            customer_workspaces.append({"tenant": tenant, "projects": projects})
    assessment_count = sum(len(workspace["projects"]) for workspace in customer_workspaces)
    return templates.TemplateResponse(
        request=request,
        name="platform_hunt_planning.html",
        context={"session": session, "customer_workspaces": customer_workspaces, "assessment_count": assessment_count},
    )


@app.post("/platform/customers/{tenant_id}/assessments/{project_id}/open")
async def platform_open_customer_assessment(request: Request, tenant_id: str, project_id: str):
    session = _platform_admin_session(request)
    if not session:
        return RedirectResponse("/login", status_code=303)
    form = await request.form()
    if not _csrf_ok(request, session, form):
        from fastapi import HTTPException
        raise HTTPException(status_code=403, detail="Request verification failed")
    if not store.get_tenant_by_id(tenant_id) or not store.project_belongs_to_tenant(project_id, tenant_id):
        from fastapi import HTTPException
        raise HTTPException(status_code=404, detail="Assessment not found in this customer workspace")
    previous_context = (
        session.get("platform_context_tenant_id"),
        session.get("platform_context_project_id"),
    )
    if not store.set_platform_customer_context(session["token"], tenant_id, project_id):
        from fastapi import HTTPException
        raise HTTPException(status_code=403, detail="Platform customer context could not be opened")
    if previous_context[0]:
        store.record_platform_access_event(
            session["user_id"], session["username"], previous_context[0], previous_context[1], "closed",
        )
    store.record_platform_access_event(session["user_id"], session["username"], tenant_id, project_id, "opened")
    return RedirectResponse(f"/projects/{project_id}/sections/threat-modelling", status_code=303)


@app.post("/platform/exit-customer-context")
async def platform_exit_customer_context(request: Request):
    session = _platform_admin_session(request)
    if not session:
        return RedirectResponse("/login", status_code=303)
    form = await request.form()
    if not _csrf_ok(request, session, form):
        from fastapi import HTTPException
        raise HTTPException(status_code=403, detail="Request verification failed")
    tenant_id, project_id = store.clear_platform_customer_context(session["token"])
    if tenant_id:
        store.record_platform_access_event(session["user_id"], session["username"], tenant_id, project_id, "closed")
    return RedirectResponse("/platform", status_code=303)


@app.get("/platform/users", response_class=HTMLResponse)
def platform_users(request: Request, error: str = "", notice: str = ""):
    session = _platform_admin_session(request)
    if not session:
        return RedirectResponse("/login", status_code=303)
    notices = {
        "user-created": "User account created.",
        "role-updated": "User role updated; the user must sign in again.",
        "password-reset": "Password reset; all sessions for that user were revoked.",
        "user-deleted": "Customer login deleted and its active sessions revoked. Workspace assessments were retained.",
        "platform-admin-created": "Platform administrator account created.",
        "platform-default-changed": "Default platform administrator changed. The selected account is now protected from deletion.",
        "platform-password-reset": "Platform administrator password reset; their active sessions were revoked.",
        "platform-admin-deleted": "Platform administrator account deleted and its active sessions revoked.",
        "user-status-updated": "User account status updated.",
    }
    return templates.TemplateResponse(
        request=request,
        name="platform_users.html",
        context={
            "session": session,
            "tenants": store.list_tenants_with_users(),
            "platform_admins": store.list_platform_admins(),
            "error": error,
            "notice": notices.get(notice, ""),
        },
    )


@app.get("/platform/data", response_class=HTMLResponse)
def platform_data(request: Request, error: str = "", notice: str = ""):
    session = _platform_admin_session(request)
    if not session:
        return RedirectResponse("/login", status_code=303)
    query = f"?error={quote(error)}" if error else (f"?notice={quote(notice)}" if notice else "")
    return RedirectResponse(f"/workspace/sections/data{query}", status_code=303)


@app.post("/platform/catalogs/attack/sync")
async def platform_sync_attack_catalog(request: Request):
    session = _platform_admin_session(request)
    if not session:
        return RedirectResponse("/login", status_code=303)
    form = await request.form()
    if not _csrf_ok(request, session, form):
        from fastapi import HTTPException
        raise HTTPException(status_code=403, detail="Request verification failed")
    try:
        kind = str(form.get("kind", CATALOG_KIND))
        if kind not in ATTACK_CATALOGS:
            raise ValueError("Choose an available ATT&CK domain.")
        await run_in_threadpool(sync_catalog, kind, str(form.get("version", "")))
    except Exception as exc:
        message = f"ATT&CK catalog sync failed: {type(exc).__name__}: {exc}"[:500]
        return _admin_redirect(message, error=True, destination="/workspace/sections/data")
    return _admin_redirect("catalog-synced", destination="/workspace/sections/data")


@app.post("/platform/catalogs/atlas/sync")
async def platform_sync_atlas_catalog(request: Request):
    session = _platform_admin_session(request)
    if not session:
        return RedirectResponse("/login", status_code=303)
    form = await request.form()
    if not _csrf_ok(request, session, form):
        from fastapi import HTTPException
        raise HTTPException(status_code=403, detail="Request verification failed")
    try:
        await run_in_threadpool(sync_atlas_catalog, str(form.get("version", "")))
    except Exception as exc:
        message = f"ATLAS catalog sync failed: {type(exc).__name__}: {exc}"[:500]
        return _admin_redirect(message, error=True, destination="/workspace/sections/data")
    return _admin_redirect("atlas-synced", destination="/workspace/sections/data")


@app.post("/platform/catalogs/ctid/sync")
async def platform_sync_ctid_mappings(request: Request):
    session = _platform_admin_session(request)
    if not session:
        return RedirectResponse("/login", status_code=303)
    form = await request.form()
    if not _csrf_ok(request, session, form):
        from fastapi import HTTPException
        raise HTTPException(status_code=403, detail="Request verification failed")
    try:
        await run_in_threadpool(sync_ctid_mappings)
    except Exception as exc:
        message = f"CTID mapping sync failed: {type(exc).__name__}: {exc}"[:500]
        return _admin_redirect(message, error=True, destination="/workspace/sections/data")
    return _admin_redirect("ctid-synced", destination="/workspace/sections/data")


@app.post("/platform/catalogs/kev/sync")
async def platform_sync_kev_catalog(request: Request):
    session = _platform_admin_session(request)
    if not session:
        return RedirectResponse("/login", status_code=303)
    form = await request.form()
    if not _csrf_ok(request, session, form):
        from fastapi import HTTPException
        raise HTTPException(status_code=403, detail="Request verification failed")
    try:
        await run_in_threadpool(sync_kev_catalog)
    except Exception as exc:
        message = f"CISA KEV sync failed: {type(exc).__name__}: {exc}"[:500]
        return _admin_redirect(message, error=True, destination="/workspace/sections/data")
    return _admin_redirect("kev-synced", destination="/workspace/sections/data")


@app.post("/platform/catalogs/nist/sync")
async def platform_sync_nist_catalog(request: Request):
    session = _platform_admin_session(request)
    if not session:
        return RedirectResponse("/login", status_code=303)
    form = await request.form()
    if not _csrf_ok(request, session, form):
        from fastapi import HTTPException
        raise HTTPException(status_code=403, detail="Request verification failed")
    try:
        await run_in_threadpool(sync_nist_catalog)
    except Exception as exc:
        message = f"NIST catalog sync failed: {type(exc).__name__}: {exc}"[:500]
        return _admin_redirect(message, error=True, destination="/workspace/sections/data")
    return _admin_redirect("nist-synced", destination="/workspace/sections/data")


@app.post("/platform/catalogs/sigma/sync")
async def platform_sync_sigma_catalog(request: Request):
    session = _platform_admin_session(request)
    if not session:
        return RedirectResponse("/login", status_code=303)
    form = await request.form()
    if not _csrf_ok(request, session, form):
        from fastapi import HTTPException
        raise HTTPException(status_code=403, detail="Request verification failed")
    try:
        await run_in_threadpool(sync_sigma_catalog)
    except Exception as exc:
        message = f"Sigma rule sync failed: {type(exc).__name__}: {exc}"[:500]
        return _admin_redirect(message, error=True, destination="/workspace/sections/data")
    return _admin_redirect("sigma-synced", destination="/workspace/sections/data")


@app.post("/platform/customers")
async def platform_create_customer(request: Request):
    session = _platform_admin_session(request)
    if not session:
        return RedirectResponse("/login", status_code=303)
    form = await request.form()
    if not _csrf_ok(request, session, form):
        from fastapi import HTTPException
        raise HTTPException(status_code=403, detail="Request verification failed")
    try:
        slug = str(form.get("slug", "")).strip().lower()
        name = str(form.get("name", "")).strip()
        username = _admin_username(form.get("username"))
        password = _admin_password(form)
        if not re.fullmatch(r"[a-z0-9][a-z0-9-]{1,62}", slug):
            raise ValueError("Customer ID must be 2–63 lowercase letters, numbers, or hyphens.")
        if not name or len(name) > 120:
            raise ValueError("Customer name must be 1–120 characters.")
        store.create_tenant(slug, name, username, hash_password(password))
    except sqlite3.IntegrityError:
        return _admin_redirect("That customer ID or username is already in use.", error=True)
    except ValueError as exc:
        return _admin_redirect(str(exc), error=True)
    return _admin_redirect("customer-created")


@app.post("/platform/customers/{tenant_id}/users")
async def platform_create_user(request: Request, tenant_id: str):
    session = _platform_admin_session(request)
    if not session:
        return RedirectResponse("/login", status_code=303)
    form = await request.form()
    if not _csrf_ok(request, session, form):
        from fastapi import HTTPException
        raise HTTPException(status_code=403, detail="Request verification failed")
    tenant = store.get_tenant_by_id(tenant_id)
    if not tenant:
        return _admin_redirect("Customer workspace not found.", error=True, destination="/platform/users")
    try:
        username = _admin_username(form.get("username"))
        password = _admin_password(form)
        role = str(form.get("role", "analyst"))
        if role not in {"admin", "analyst"}:
            raise ValueError("Choose the customer admin or analyst role.")
        store.create_user(tenant_id, username, hash_password(password), role)
    except sqlite3.IntegrityError:
        return _admin_redirect("That username is already in use.", error=True, destination="/platform/users")
    except ValueError as exc:
        return _admin_redirect(str(exc), error=True, destination="/platform/users")
    return _admin_redirect("user-created", destination="/platform/users")


@app.post("/platform/users/{user_id}/role")
async def platform_update_user_role(request: Request, user_id: str):
    session = _platform_admin_session(request)
    if not session:
        return RedirectResponse("/login", status_code=303)
    form = await request.form()
    if not _csrf_ok(request, session, form):
        from fastapi import HTTPException
        raise HTTPException(status_code=403, detail="Request verification failed")
    try:
        if not store.update_user_role(user_id, str(form.get("role", ""))):
            return _admin_redirect("Customer user not found.", error=True, destination="/platform/users")
    except ValueError as exc:
        return _admin_redirect(str(exc), error=True, destination="/platform/users")
    return _admin_redirect("role-updated", destination="/platform/users")


@app.post("/platform/users/{user_id}/password")
async def platform_reset_user_password(request: Request, user_id: str):
    session = _platform_admin_session(request)
    if not session:
        return RedirectResponse("/login", status_code=303)
    form = await request.form()
    if not _csrf_ok(request, session, form):
        from fastapi import HTTPException
        raise HTTPException(status_code=403, detail="Request verification failed")
    try:
        password = _admin_password(form)
        if not store.update_managed_user_password(user_id, hash_password(password)):
            return _admin_redirect("Customer user not found.", error=True, destination="/platform/users")
    except ValueError as exc:
        return _admin_redirect(str(exc), error=True, destination="/platform/users")
    return _admin_redirect("password-reset", destination="/platform/users")


@app.post("/platform/users/{user_id}/delete")
async def platform_delete_user(request: Request, user_id: str):
    session = _platform_admin_session(request)
    if not session:
        return RedirectResponse("/login", status_code=303)
    form = await request.form()
    if not _csrf_ok(request, session, form):
        from fastapi import HTTPException
        raise HTTPException(status_code=403, detail="Request verification failed")

    current_password = str(form.get("current_password", ""))
    reauth_error = _platform_admin_reauth(request, session, current_password, "platform-account-delete")
    if reauth_error:
        return _admin_redirect(reauth_error, error=True, destination="/platform/users")

    if not store.delete_managed_user(user_id):
        is_default = any(
            user["id"] == user_id and user["is_default"]
            for tenant in store.list_tenants_with_users()
            for user in tenant["users"]
        )
        message = (
            "The protected default account cannot be deleted. Its password can still be changed."
            if is_default
            else "Customer account not found."
        )
        return _admin_redirect(message, error=True, destination="/platform/users")
    return _admin_redirect("user-deleted", destination="/platform/users")


@app.post("/platform/admins")
async def platform_create_admin(request: Request):
    session = _platform_admin_session(request)
    if not session:
        return RedirectResponse("/login", status_code=303)
    form = await request.form()
    if not _csrf_ok(request, session, form):
        from fastapi import HTTPException
        raise HTTPException(status_code=403, detail="Request verification failed")
    try:
        username = _admin_username(form.get("username"))
        password = _admin_password(form)
    except ValueError as exc:
        return _admin_redirect(str(exc), error=True, destination="/platform/users")
    reauth_error = _platform_admin_reauth(
        request, session, str(form.get("current_password", "")), "platform-admin-create"
    )
    if reauth_error:
        return _admin_redirect(reauth_error, error=True, destination="/platform/users")
    try:
        store.create_platform_admin(session["tenant_id"], username, hash_password(password))
    except sqlite3.IntegrityError:
        return _admin_redirect("That username is already in use.", error=True, destination="/platform/users")
    return _admin_redirect("platform-admin-created", destination="/platform/users")


@app.post("/platform/admins/{user_id}/password")
async def platform_reset_admin_password(request: Request, user_id: str):
    session = _platform_admin_session(request)
    if not session:
        return RedirectResponse("/login", status_code=303)
    form = await request.form()
    if not _csrf_ok(request, session, form):
        from fastapi import HTTPException
        raise HTTPException(status_code=403, detail="Request verification failed")
    if user_id == session["user_id"]:
        return _admin_redirect(
            "Use Change password in the header to update your own account.",
            error=True,
            destination="/platform/users",
        )

    current_password = str(form.get("current_password", ""))
    reauth_error = _platform_admin_reauth(request, session, current_password, "platform-admin-reset")
    if reauth_error:
        return _admin_redirect(reauth_error, error=True, destination="/platform/users")

    try:
        password = _admin_password(form)
        target = next((admin for admin in store.list_platform_admins() if admin["id"] == user_id), None)
        if target and target["id"] == session["user_id"]:
            raise ValueError("Use Change password in the header to update your own account.")
        target_user = store.get_user(target["username"]) if target else None
        if not target_user:
            return _admin_redirect("Platform administrator account not found.", error=True, destination="/platform/users")
        if verify_password(password, target_user["password_hash"]):
            raise ValueError("Choose a new password different from the account’s current password.")
        if not store.update_platform_admin_password(user_id, hash_password(password)):
            return _admin_redirect("Platform administrator account not found.", error=True, destination="/platform/users")
    except ValueError as exc:
        return _admin_redirect(str(exc), error=True, destination="/platform/users")
    return _admin_redirect("platform-password-reset", destination="/platform/users")


@app.post("/platform/admins/{user_id}/default")
async def platform_set_default_admin(request: Request, user_id: str):
    session = _platform_admin_session(request)
    if not session:
        return RedirectResponse("/login", status_code=303)
    form = await request.form()
    if not _csrf_ok(request, session, form):
        from fastapi import HTTPException
        raise HTTPException(status_code=403, detail="Request verification failed")
    reauth_error = _platform_admin_reauth(
        request, session, str(form.get("current_password", "")), "platform-admin-default"
    )
    if reauth_error:
        return _admin_redirect(reauth_error, error=True, destination="/platform/users")
    if not store.set_default_platform_admin(user_id):
        return _admin_redirect(
            "Choose an active platform administrator as the default account.",
            error=True,
            destination="/platform/users",
        )
    return _admin_redirect("platform-default-changed", destination="/platform/users")


@app.post("/platform/admins/{user_id}/delete")
async def platform_delete_admin(request: Request, user_id: str):
    session = _platform_admin_session(request)
    if not session:
        return RedirectResponse("/login", status_code=303)
    form = await request.form()
    if not _csrf_ok(request, session, form):
        from fastapi import HTTPException
        raise HTTPException(status_code=403, detail="Request verification failed")
    if user_id == session["user_id"]:
        return _admin_redirect("You cannot delete your own signed-in account.", error=True, destination="/platform/users")

    current_password = str(form.get("current_password", ""))
    reauth_error = _platform_admin_reauth(request, session, current_password, "platform-admin-delete")
    if reauth_error:
        return _admin_redirect(reauth_error, error=True, destination="/platform/users")

    if not store.delete_platform_admin(user_id):
        is_default = any(admin["id"] == user_id and admin["is_default"] for admin in store.list_platform_admins())
        message = "The protected default platform administrator cannot be deleted." if is_default else "Platform administrator account not found or is the last remaining platform administrator."
        return _admin_redirect(message, error=True, destination="/platform/users")
    return _admin_redirect("platform-admin-deleted", destination="/platform/users")


@app.post("/platform/users/{user_id}/status")
async def platform_update_user_status(request: Request, user_id: str):
    session = _platform_admin_session(request)
    if not session:
        return RedirectResponse("/login", status_code=303)
    form = await request.form()
    if not _csrf_ok(request, session, form):
        from fastapi import HTTPException
        raise HTTPException(status_code=403, detail="Request verification failed")
    active_value = str(form.get("active", ""))
    if active_value not in {"0", "1"}:
        return _admin_redirect("Invalid account status.", error=True, destination="/platform/users")
    if not store.update_user_status(user_id, active_value == "1"):
        return _admin_redirect("Customer user not found.", error=True, destination="/platform/users")
    return _admin_redirect("user-status-updated", destination="/platform/users")


@app.get("/workspace/team", response_class=HTMLResponse)
def workspace_team(request: Request, error: str = "", notice: str = ""):
    session = _workspace_admin_session(request)
    if not session:
        return RedirectResponse("/login", status_code=303)
    notices = {
        "analyst-created": "Analyst account created. Share the initial password securely.",
        "analyst-password-reset": "Analyst password reset; their active sessions were revoked.",
        "analyst-status-updated": "Analyst account status updated.",
    }
    return templates.TemplateResponse(
        request=request,
        name="workspace_team.html",
        context={
            "session": session,
            "users": store.list_workspace_analysts(session["tenant_id"]),
            "error": error,
            "notice": notices.get(notice, ""),
        },
    )


@app.post("/workspace/team/users")
async def workspace_create_analyst(request: Request):
    session = _workspace_admin_session(request)
    if not session:
        return RedirectResponse("/login", status_code=303)
    form = await request.form()
    if not _csrf_ok(request, session, form):
        from fastapi import HTTPException
        raise HTTPException(status_code=403, detail="Request verification failed")
    try:
        username = _admin_username(form.get("username"))
        password = _admin_password(form)
        store.create_user(session["tenant_id"], username, hash_password(password), "analyst")
    except sqlite3.IntegrityError:
        return _workspace_team_redirect("That username is already in use.", error=True)
    except ValueError as exc:
        return _workspace_team_redirect(str(exc), error=True)
    return _workspace_team_redirect("analyst-created")


@app.post("/workspace/team/users/{user_id}/password")
async def workspace_reset_analyst_password(request: Request, user_id: str):
    session = _workspace_admin_session(request)
    if not session:
        return RedirectResponse("/login", status_code=303)
    form = await request.form()
    if not _csrf_ok(request, session, form):
        from fastapi import HTTPException
        raise HTTPException(status_code=403, detail="Request verification failed")
    try:
        password = _admin_password(form)
        if not store.reset_workspace_analyst_password(session["tenant_id"], user_id, hash_password(password)):
            return _workspace_team_redirect("Analyst account not found in this workspace.", error=True)
    except ValueError as exc:
        return _workspace_team_redirect(str(exc), error=True)
    return _workspace_team_redirect("analyst-password-reset")


@app.post("/workspace/team/users/{user_id}/status")
async def workspace_update_analyst_status(request: Request, user_id: str):
    session = _workspace_admin_session(request)
    if not session:
        return RedirectResponse("/login", status_code=303)
    form = await request.form()
    if not _csrf_ok(request, session, form):
        from fastapi import HTTPException
        raise HTTPException(status_code=403, detail="Request verification failed")
    active_value = str(form.get("active", ""))
    if active_value not in {"0", "1"}:
        return _workspace_team_redirect("Invalid account status.", error=True)
    if not store.update_workspace_analyst_status(session["tenant_id"], user_id, active_value == "1"):
        return _workspace_team_redirect("Analyst account not found in this workspace.", error=True)
    return _workspace_team_redirect("analyst-status-updated")


@app.post("/projects")
async def create_project(request: Request):
    session = _session(request)
    if not session:
        return RedirectResponse("/login", status_code=303)
    form = await request.form()
    if not _csrf_ok(request, session, form):
        from fastapi import HTTPException
        raise HTTPException(status_code=403, detail="Request verification failed")
    name = str(form.get("name", "")).strip()
    if not name or len(name) > 120:
        return _customer_dashboard(request, session, "Assessment name must be 1–120 characters.", status_code=400)
    project_id = store.create_project(session["tenant_id"], name)
    return RedirectResponse(f"/projects/{project_id}", status_code=303)


@app.get("/projects/{project_id}/sections/{tab}", response_class=HTMLResponse)
@app.get("/projects/{project_id}", response_class=HTMLResponse)
def project_page(
    request: Request,
    project_id: str,
    error: str = "",
    upload: str = "",
    notice: str = "",
    removed: int = 0,
    tab: str = "threat-modelling",
    catalog_domain: str = CATALOG_KIND,
    q: str = "",
):
    session = _session(request)
    if not session:
        return RedirectResponse("/login", status_code=303)
    project = _project_or_404(project_id, session)
    active_tab = tab if tab in ASSESSMENT_TABS else "threat-modelling"
    crown_jewel_count = sum(bool(item.get("crown_jewel")) for item in project["architecture"]["components"])
    threat_model = project.get("threat_model")
    if isinstance(threat_model, dict) and active_tab == "threat-modelling":
        threat_model.setdefault("maestro_events", [])
        threat_model.setdefault("maestro_omitted_events", 0)
        threat_model.setdefault("illustrative_simulations", [])
        threat_model.setdefault("illustrative_simulations_omitted", 0)
        threat_model.setdefault("cloud_threat_model_source_url", "https://cloudsecurityalliance.org/blog/2025/11/20/it-s-time-to-make-cloud-threat-modeling-continuous")
        components_by_id = {item.get("id"): item for item in project.get("architecture", {}).get("components", []) if item.get("id")}
        for event in threat_model.get("events", []):
            component = components_by_id.get(event.get("component_id"), {})
            if not component and isinstance(event.get("element_ids"), list):
                component = next((components_by_id[item_id] for item_id in event["element_ids"] if item_id in components_by_id), {})
            event.setdefault("csa_cards", {
                "threat": event.get("scenario", ""),
                "vulnerability": "Unconfirmed condition to validate: " + str(event.get("architecture_basis", "")),
                "asset": {"name": event.get("related_crown_jewel") or event.get("element_name", ""), "component": component.get("name", ""), "crown_jewel": bool(event.get("related_crown_jewel") or component.get("crown_jewel")), "data_sensitivity": component.get("data_sensitivity") or (event.get("flow_context") or {}).get("data_sensitivity", "Unknown"), "trust_zone": component.get("trust_zone", "Unknown"), "cloud_provider": component.get("cloud_provider", "Not specified"), "cloud_service_model": component.get("cloud_service_model", "Not specified")},
                "impact": "Potential technical impact: " + str(event.get("security_property", "")) + ". Business impact not provided; review with the system owner.",
                "existing_controls": component.get("existing_controls", ""),
                "control_references": "",
                "suggested_controls": event.get("suggested_controls", []),
            })
    profile = project.get("threat_profile") or {}
    saved_domains = profile.get("domain_profiles", {})
    domain_catalogs = {
        kind: load_catalog(
            (profile.get("catalog_digest") if kind == CATALOG_KIND else saved_domains.get(kind, {}).get("catalog_digest")) or None,
            kind=kind,
        )
        for kind in ATTACK_CATALOGS
    }
    active_catalogs = {kind: load_catalog(kind=kind) for kind in ATTACK_CATALOGS}
    atlas_catalog = load_atlas_catalog((profile.get("atlas_profile") or {}).get("catalog_digest") or None)
    active_atlas_catalog = load_atlas_catalog()
    ctid_catalog = load_ctid_catalog()
    kev_catalog = load_kev_catalog()
    sigma_catalog = load_sigma_catalog()
    control_assessment = project.get("control_assessment") or {}
    active_nist_catalog = load_nist_catalog()
    nist_digest = str(control_assessment.get("catalog_digest", "")).strip()
    if nist_digest and not store.get_catalog_snapshot(NIST_KIND, nist_digest):
        nist_digest = ""
    nist_catalog = load_nist_catalog(nist_digest or None)
    control_reviews = control_assessment.get("controls", {}) if isinstance(control_assessment.get("controls", {}), dict) else {}
    control_assessment_summary = {key: 0 for key in CONTROL_REVIEW_STATUSES}
    for review in control_reviews.values():
        status_value = review.get("status", "") if isinstance(review, dict) else ""
        if status_value in control_assessment_summary:
            control_assessment_summary[status_value] += 1
    catalog = domain_catalogs[CATALOG_KIND]
    active_catalog = active_catalogs[CATALOG_KIND]
    catalog_platforms = sorted({
        platform
        for technique in catalog.get("techniques", {}).values()
        for platform in technique.get("platforms", [])
    })
    atlas_platforms = sorted({
        platform for technique in atlas_catalog.get("techniques", {}).values()
        for platform in technique.get("platforms", [])
    })
    additional_catalogs = []
    for kind, source in ATTACK_CATALOGS.items():
        if kind == CATALOG_KIND:
            continue
        data = domain_catalogs[kind]
        platforms = sorted({
            platform for technique in data.get("techniques", {}).values()
            for platform in technique.get("platforms", [])
        })
        additional_catalogs.append({
            "kind": kind,
            "title": source["title"],
            "catalog": data,
            "active": active_catalogs[kind],
            "profile": saved_domains.get(kind, {}),
            "platforms": platforms,
        })
    telemetry_rows = (
        telemetry_checklist(project["findings"], project["telemetry_reviews"])
        if active_tab == "war-room" else []
    )
    mapped_controls = (
        mapped_control_review(project.get("findings"), control_assessment, nist_catalog)
        if active_tab == "war-room" else []
    )
    hunt_matrix = (
        build_technique_matrix(project.get("findings"))
        if active_tab == "war-room" else {"groups": [], "technique_count": 0, "tactic_count": 0}
    )
    hunt_workspace = (
        build_war_room_workspace(
            profile,
            domain_catalogs,
            atlas_catalog,
            project.get("findings"),
            ctid_catalog,
            kev_catalog,
            sigma_catalog,
            project.get("hunt_posture")
            if (project.get("hunt_posture") or {}).get("revision") == project.get("war_room_revision")
            else {},
        )
        if active_tab == "war-room"
        else {"counts": {}, "techniques": [], "matrix_groups": [], "tactics": [], "mitigations": [],
              "detections": [], "nist_mappings": [], "kev_mappings": [], "telemetry_components": [], "assets": []}
    )
    if active_tab == "war-room":
        hunt_matrix = {
            "groups": hunt_workspace["matrix_groups"],
            "technique_count": hunt_workspace["counts"]["techniques"],
            "tactic_count": hunt_workspace["counts"]["tactics"],
        }
    reference_context = {}
    if active_tab == "data":
        report_snapshots = (project["findings"] or {}).get("catalog_versions") or {}
        source_rows = [
            (kind, f"ATT&CK {source['title']}", active_catalogs[kind],
             profile.get("catalog_digest") if kind == CATALOG_KIND else saved_domains.get(kind, {}).get("catalog_digest"))
            for kind, source in ATTACK_CATALOGS.items()
        ]
        source_rows.extend([
            (ATLAS_KIND, "MITRE ATLAS", active_atlas_catalog, (profile.get("atlas_profile") or {}).get("catalog_digest")),
            ("ctid_mappings", "CTID mappings", ctid_catalog, ""),
            ("cisa_kev", "CISA KEV", kev_catalog, ""),
            (NIST_KIND, "NIST SP 800-53", active_nist_catalog, nist_digest),
            ("sigma", "SigmaHQ rules", sigma_catalog, ""),
        ])
        browser_catalogs = {**domain_catalogs, ATLAS_KIND: atlas_catalog}
        if catalog_domain not in browser_catalogs:
            catalog_domain = CATALOG_KIND
        cleaned_query = q.strip()[:80]
        tokens = cleaned_query.casefold().split()
        techniques = browser_catalogs[catalog_domain].get("techniques", {})
        matched_techniques = [
            (technique_id, technique)
            for technique_id, technique in sorted(techniques.items())
            if all(
                token in f"{technique_id} {technique.get('name', '')}".casefold()
                for token in tokens
            )
        ]
        reference_context = {
            "source_rows": source_rows,
            "report_snapshots": report_snapshots,
            "catalog_browser_options": {
                **{kind: f"ATT&CK {source['title']}" for kind, source in ATTACK_CATALOGS.items()},
                ATLAS_KIND: "MITRE ATLAS",
            },
            "catalog_domain": catalog_domain,
            "catalog_query": cleaned_query,
            "catalog_browser_digest": browser_catalogs[catalog_domain].get("sha256", ""),
            "catalog_matches": matched_techniques[:25],
            "catalog_match_count": len(matched_techniques),
        }
    return templates.TemplateResponse(
        request=request,
        name="project.html",
        context={
            "session": session,
            "project": project,
            "current_project_id": project_id,
            **reference_context,
            "active_tab": active_tab,
            "assessment_tabs": ASSESSMENT_TABS,
            "workspace_projects": store.list_projects(session["tenant_id"]),
            "crown_jewel_count": crown_jewel_count,
            "architecture_map": _architecture_map_data(project) if active_tab == "architecture-map" else {},
            "asset_components": project["architecture"].get("components", []),
            "telemetry_rows": telemetry_rows,
            "telemetry_counts": telemetry_counts(telemetry_rows),
            "telemetry_statuses": TELEMETRY_STATUSES,
            "architecture_json": json.dumps(project["architecture"], ensure_ascii=False) if active_tab == "threat-modelling" else "",
            "findings": project["findings"],
            "threat_model": threat_model,
            "review_statuses": ["Needs review", "Open", "Mitigated", "Accepted", "Out of scope"],
            "catalog": catalog,
            "active_catalog": active_catalog,
            "additional_catalogs": additional_catalogs,
            "atlas_catalog": atlas_catalog,
            "active_atlas_catalog": active_atlas_catalog,
            "ctid_catalog": ctid_catalog,
            "kev_catalog": kev_catalog,
            "sigma_catalog": sigma_catalog,
            "nist_catalog": nist_catalog,
            "active_nist_catalog": active_nist_catalog,
            "control_assessment": control_assessment,
            "mapped_controls": mapped_controls,
            "hunt_matrix": hunt_matrix,
            "hunt_workspace": hunt_workspace,
            "hunt_posture_statuses": POSTURE_STATUSES,
            "control_assessment_summary": control_assessment_summary,
            "atlas_profile": profile.get("atlas_profile") or {},
            "atlas_platforms": atlas_platforms,
            "profile_catalog_available": any(item["catalog"].get("sha256") for item in additional_catalogs)
                or bool(catalog.get("sha256")) or bool(atlas_catalog.get("sha256")),
            "threat_profile": profile,
            "workspace_default_applied": bool(profile.get("workspace_default_applied")),
            "catalog_platforms": catalog_platforms,
            "error": error,
            "notice": notice if notice in {"profile-saved", "workspace-profile-saved", "profile-refreshed", "threat-model-generated", "threat-model-saved", "simulation-saved", "telemetry-saved", "controls-saved", "controls-refreshed", "posture-saved"} else "",
            "control_review_statuses": CONTROL_REVIEW_STATUSES,
            "removed_profile_entries": max(0, min(removed, 500)),
            "upload_status": upload if upload in {"success", "failed"} else "",
        },
    )


def _war_room_workspace_for_project(project: dict) -> dict:
    profile = project.get("threat_profile") or {}
    saved_domains = profile.get("domain_profiles") or {}
    catalogs = {
        kind: load_catalog(
            (profile.get("catalog_digest") if kind == CATALOG_KIND else saved_domains.get(kind, {}).get("catalog_digest")) or None,
            kind=kind,
        )
        for kind in ATTACK_CATALOGS
    }
    atlas_profile = profile.get("atlas_profile") or {}
    posture = project.get("hunt_posture") or {}
    if posture.get("revision") != project.get("war_room_revision"):
        posture = {}
    return build_war_room_workspace(
        profile, catalogs, load_atlas_catalog(atlas_profile.get("catalog_digest") or None),
        project.get("findings"), load_ctid_catalog(), load_kev_catalog(), load_sigma_catalog(), posture,
    )


@app.post("/projects/{project_id}/hunt-posture")
async def save_hunt_posture(request: Request, project_id: str):
    session = _session(request)
    if not session:
        return RedirectResponse("/login", status_code=303)
    project = _project_or_404(project_id, session)
    form = await request.form(max_fields=5005, max_part_size=8192)
    if not _csrf_ok(request, session, form):
        from fastapi import HTTPException
        raise HTTPException(status_code=403, detail="Request verification failed")
    kind = str(form.get("kind", ""))
    if kind not in {"mitigations", "detections"}:
        from fastapi import HTTPException
        raise HTTPException(status_code=400, detail="Unknown War Room review type")
    prefix = f"{kind}["
    values = {}
    for name, value in form.multi_items():
        if name.startswith(prefix) and name.endswith("]"):
            key = name[len(prefix):-1]
            status = str(value)
            if status not in POSTURE_STATUSES:
                return RedirectResponse(
                    f"/projects/{project_id}/sections/war-room?error={quote('Choose a valid analyst review state.') }#wr-panel-{kind}",
                    status_code=303,
                )
            values[key] = status
    workspace = _war_room_workspace_for_project(project)
    allowed = {item["key"] for item in workspace[kind]}
    if len(values) > 5000 or any(key not in allowed for key in values):
        return RedirectResponse(
            f"/projects/{project_id}/sections/war-room?error={quote('The threat scope changed. Reload the page before saving this review.') }#wr-panel-{kind}",
            status_code=303,
        )
    if not store.save_hunt_posture(
        project_id, session["tenant_id"], kind, values, str(form.get("hunt_revision", "")),
    ):
        return RedirectResponse(
            f"/projects/{project_id}/sections/war-room?error={quote('The threat scope changed. Reload the page before saving this review.') }#wr-panel-{kind}",
            status_code=303,
        )
    return RedirectResponse(
        f"/projects/{project_id}/sections/war-room?notice=posture-saved#wr-panel-{kind}",
        status_code=303,
    )


@app.get("/projects/{project_id}/hunt.csv")
def export_hunt_csv(request: Request, project_id: str):
    session = _session(request)
    if not session:
        return RedirectResponse("/login", status_code=303)
    project = _project_or_404(project_id, session)
    workspace = _war_room_workspace_for_project(project)
    filename = _report_filename(project["name"], "hunt-profile.csv")
    return Response(
        content=_hunt_profile_csv(workspace),
        media_type="text/csv; charset=utf-8",
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )


def _hunt_profile_csv(workspace: dict) -> str:
    mitigation_by_technique: dict[tuple[str, str], list[str]] = {}
    detection_by_technique: dict[tuple[str, str], list[str]] = {}
    nist_by_technique: dict[tuple[str, str], list[str]] = {}
    kev_by_technique: dict[tuple[str, str], list[str]] = {}
    for row in workspace["mitigations"]:
        for technique_id in row["technique_ids"]:
            mitigation_by_technique.setdefault((row["domain"], technique_id), []).append(f'{row["id"]} · {row["status"]}')
    for row in workspace["detections"]:
        for technique_id in row["technique_ids"]:
            detection_by_technique.setdefault((row["domain"], technique_id), []).append(f'{row["name"]} · {row["status"]}')
    for row in workspace["nist_mappings"]:
        for technique_id in row["technique_ids"]:
            nist_by_technique.setdefault((row["domain"], technique_id), []).append(row["id"])
    for row in workspace["kev_mappings"]:
        for technique_id in row["technique_ids"]:
            kev_by_technique.setdefault((row["domain"], technique_id), []).append(row["id"])
    stream = io.StringIO(newline="")
    writer = csv.writer(stream)
    writer.writerow(["Framework", "Domain", "Technique ID", "Technique", "Tactics", "Selected through",
                     "Mitigation references and customer status", "Detection references and customer status",
                     "Mapped NIST controls", "Mapped CVEs", "Profile status"])
    for item in workspace["techniques"]:
        writer.writerow([
            item["framework"], item["domain"], item["id"], item["name"],
            "; ".join(item["tactics"]), "; ".join(item["selected_by"]),
            "; ".join(mitigation_by_technique.get((item["domain"], item["id"]), [])),
            "; ".join(detection_by_technique.get((item["domain"], item["id"]), [])),
            "; ".join(nist_by_technique.get((item["domain"], item["id"]), [])),
            "; ".join(kev_by_technique.get((item["domain"], item["id"]), [])),
            f'Customer-reported score {item.get("coverage_score", 0)}/4; not telemetry evidence',
        ])
    return "\ufeff" + stream.getvalue()


def _technique_coverage_csv(workspace: dict) -> str:
    mitigation_by_technique: dict[tuple[str, str], list[dict]] = {}
    detection_by_technique: dict[tuple[str, str], list[dict]] = {}
    for row in workspace.get("mitigations", []):
        for technique_id in row.get("technique_ids", []):
            mitigation_by_technique.setdefault((row["domain"], technique_id), []).append(row)
    for row in workspace.get("detections", []):
        for technique_id in row.get("technique_ids", []):
            detection_by_technique.setdefault((row["domain"], technique_id), []).append(row)

    stream = io.StringIO(newline="")
    writer = csv.writer(stream)
    writer.writerow([
        "Domain", "Technique ID", "Technique", "Tactics", "Used by", "Mitigations",
        "Detection strategies", "Mitigation in place", "Detection deployed", "Coverage",
    ])
    for item in workspace.get("techniques", []):
        identity = (item.get("domain", ""), item.get("id", ""))
        mitigation_rows = mitigation_by_technique.get(identity, [])
        detection_rows = detection_by_technique.get(identity, [])
        mitigation_done = sum(row.get("status") in {"largely_implemented", "implemented"} for row in mitigation_rows)
        mitigation_partial = sum(row.get("status") == "partially_implemented" for row in mitigation_rows)
        detection_done = sum(row.get("status") in {"largely_implemented", "implemented"} for row in detection_rows)
        detection_partial = sum(row.get("status") == "partially_implemented" for row in detection_rows)
        writer.writerow([
            item.get("domain", ""), item.get("id", ""), item.get("name", ""),
            "; ".join(item.get("tactics", [])), "; ".join(item.get("selected_by", [])),
            "; ".join(f'{row["id"]} · {row["name"]}' for row in mitigation_rows),
            "; ".join(f'{row["id"]} · {row["name"]}' for row in detection_rows),
            f"{mitigation_done} largely/fully implemented; {mitigation_partial} partial; {len(mitigation_rows)} references",
            f"{detection_done} largely/fully deployed; {detection_partial} partial; {len(detection_rows)} references",
            f'{item.get("coverage_score", 0)}/4 customer-reported; not telemetry evidence',
        ])
    return "\ufeff" + stream.getvalue()


@app.get("/projects/{project_id}/navigator.json")
def export_navigator_layer(request: Request, project_id: str, domain: str = CATALOG_KIND):
    session = _session(request)
    if not session:
        return RedirectResponse("/login", status_code=303)
    project = _project_or_404(project_id, session)
    accepted = {**ATTACK_CATALOGS, "atlas": {"domain": "atlas-atlas", "title": "ATLAS"}}
    if domain not in accepted:
        from fastapi import HTTPException
        raise HTTPException(status_code=400, detail="Choose Enterprise, ICS, Mobile, or ATLAS.")
    workspace = _war_room_workspace_for_project(project)
    content, filename = _navigator_layer_export(project, workspace, domain)
    return Response(
        content=content,
        media_type="application/json",
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )


def _navigator_layer_export(project: dict, workspace: dict, domain: str) -> tuple[str, str]:
    accepted = {**ATTACK_CATALOGS, "atlas": {"domain": "atlas-atlas", "title": "ATLAS"}}
    catalog = load_atlas_catalog(
        (project.get("threat_profile", {}).get("atlas_profile") or {}).get("catalog_digest") or None
    ) if domain == "atlas" else load_catalog(
        ((project.get("threat_profile") or {}).get("catalog_digest") if domain == CATALOG_KIND
         else ((project.get("threat_profile") or {}).get("domain_profiles") or {}).get(domain, {}).get("catalog_digest")) or None,
        kind=domain,
    )
    items = [
        {
            "techniqueID": row["id"],
            "enabled": True,
            "showSubtechniques": True,
            "score": max(0, min(100, int(row.get("coverage_score", 0) * 25))),
            "comment": "Profile reference only. Customer-reported posture; not evidence of activity.",
        }
        for row in workspace["techniques"] if row["catalog_kind"] == domain
    ]
    nav_domain = accepted[domain].get("domain") or catalog.get("domain") or accepted[domain]["title"].lower()
    profile = project.get("threat_profile") or {}
    selected_platforms = (
        (profile.get("atlas_profile") or {}).get("platforms", []) if domain == "atlas"
        else profile.get("platforms", []) if domain == CATALOG_KIND
        else ((profile.get("domain_profiles") or {}).get(domain) or {}).get("platforms", [])
    )
    release = str(catalog.get("release_version") or catalog.get("content_version") or "18")
    navigator_versions = (
        {"navigator": "5.3.2", "layer": "4.5"}
        if domain == "atlas"
        else {"attack": release.split(".", 1)[0], "navigator": "5.1.0", "layer": "4.5"}
    )
    layer = {
        "name": f'HuntVision · {project["name"]} · {accepted[domain]["title"]}',
        "versions": navigator_versions,
        "domain": nav_domain,
        "description": "Selected public threat profile with customer-reported mitigation or detection posture. No customer telemetry was queried.",
        "filters": {"platforms": selected_platforms},
        "sorting": 0,
        "layout": {"layout": "side", "aggregateFunction": "average", "showID": False, "showName": True},
        "hideDisabled": False,
        "techniques": items,
        "gradient": {
            "colors": ["#d9e5f2", "#f0c766", "#159b8a"],
            "minValue": 0, "maxValue": 100,
        },
        "metadata": [
            {"name": "HuntVision scope", "value": "Assessment-scoped public profile references"},
            {"name": "Interpretation", "value": "Posture scores are customer-reported; no activity is asserted."},
        ],
    }
    filename = _report_filename(project["name"], f"navigator-{domain}.json")
    return json.dumps(layer, ensure_ascii=False, separators=(",", ":")), filename


@app.post("/projects/{project_id}/telemetry-review")
async def save_telemetry_review(request: Request, project_id: str):
    session = _session(request)
    if not session:
        return RedirectResponse("/login", status_code=303)
    project = _project_or_404(project_id, session)
    form = await request.form(max_fields=10, max_part_size=8192)
    if not _csrf_ok(request, session, form):
        from fastapi import HTTPException
        raise HTTPException(status_code=403, detail="Request verification failed")

    source_id = str(form.get("source_id", ""))
    state = str(form.get("status", ""))
    owner = str(form.get("owner", "")).strip()
    notes = str(form.get("notes", "")).strip()
    destination = f"/projects/{project_id}/sections/war-room"
    if source_id not in telemetry_sources(project["findings"]):
        message = "This source is no longer in the current hunt plan."
    elif state not in TELEMETRY_STATUSES or len(owner) > 100 or len(notes) > 1000:
        message = "Choose a valid availability state and check the owner and note lengths."
    else:
        review = {
            "status": state,
            "owner": owner,
            "notes": notes,
            "reviewed_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        }
        saved = store.save_telemetry_review(
            project_id, session["tenant_id"], source_id, review,
            str(form.get("hunt_revision", "")), str(form.get("source_revision", "")),
        )
        if saved:
            return RedirectResponse(f"{destination}&notice=telemetry-saved#telemetry-{source_id}", status_code=303)
        message = "This source or hunt plan changed while you were editing. Review the latest values and try again."
    return RedirectResponse(f"{destination}&error={quote(message)}", status_code=303)


@app.post("/projects/{project_id}/control-assessment")
async def save_control_assessment(request: Request, project_id: str):
    session = _session(request)
    if not session:
        return RedirectResponse("/login", status_code=303)
    project = _project_or_404(project_id, session)
    form = await request.form(max_fields=300)
    if not _csrf_ok(request, session, form):
        from fastapi import HTTPException
        raise HTTPException(status_code=403, detail="Request verification failed")
    try:
        digest = str(form.get("catalog_digest_nist", "")).strip()
        if not re.fullmatch(r"[a-f0-9]{64}", digest) or not store.get_catalog_snapshot(NIST_KIND, digest):
            raise ValueError("The NIST control catalog snapshot is unavailable. Reload the assessment.")
        catalog = load_nist_catalog(digest)
        family_id = str(form.get("family_id", "")).strip().upper()
        family = next((item for item in catalog.get("families", []) if item.get("id") == family_id), None)
        if not family:
            raise ValueError("Choose a valid NIST control family.")
        assessment = project.get("control_assessment") or {}
        existing = assessment.get("controls", {}) if assessment.get("catalog_digest") == digest else {}
        controls = dict(existing) if isinstance(existing, dict) else {}
        for control in family.get("controls", []):
            control_id = control["id"]
            if control.get("status") != "active":
                controls.pop(control_id, None)
                continue
            value = str(form.get(f"status_{control_id}", "not_assessed"))
            if value not in CONTROL_REVIEW_STATUSES:
                raise ValueError("A control review status is not supported.")
            notes = str(form.get(f"notes_{control_id}", "")).strip()[:2000]
            if value == "not_assessed" and not notes:
                controls.pop(control_id, None)
            else:
                controls[control_id] = {"status": value, "notes": notes}
        scope_notes = str(form.get("scope_notes", assessment.get("scope_notes", ""))).strip()[:2000]
        updated = {
            "framework": catalog.get("framework", "NIST SP 800-53 Rev. 5"),
            "catalog_digest": digest,
            "catalog_version": catalog.get("content_version", ""),
            "source_url": catalog.get("source_url", ""),
            "reviewed_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "scope_notes": scope_notes,
            "controls": controls,
        }
        store.save_control_assessment(project_id, session["tenant_id"], updated)
    except ValueError as exc:
        return RedirectResponse(f"/projects/{project_id}/sections/war-room?error={quote(str(exc))}", status_code=303)
    return RedirectResponse(f"/projects/{project_id}/sections/war-room?notice=controls-saved", status_code=303)


@app.post("/projects/{project_id}/control-assessment/refresh")
async def refresh_control_assessment(request: Request, project_id: str):
    session = _session(request)
    if not session:
        return RedirectResponse("/login", status_code=303)
    project = _project_or_404(project_id, session)
    form = await request.form()
    if not _csrf_ok(request, session, form):
        from fastapi import HTTPException
        raise HTTPException(status_code=403, detail="Request verification failed")
    active = load_nist_catalog()
    if not active.get("sha256"):
        return RedirectResponse(f"/projects/{project_id}/sections/war-room?error={quote('No active NIST catalog is available.')}", status_code=303)
    prior = project.get("control_assessment") or {}
    retained = {}
    removed = 0
    for control_id, review in (prior.get("controls") or {}).items():
        control = active.get("controls", {}).get(control_id)
        if control and control.get("status") == "active":
            retained[control_id] = review
        else:
            removed += 1
    updated = {
        "framework": active.get("framework", "NIST SP 800-53 Rev. 5"),
        "catalog_digest": active["sha256"],
        "catalog_version": active.get("content_version", ""),
        "source_url": active.get("source_url", ""),
        "reviewed_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "scope_notes": str(prior.get("scope_notes", ""))[:2000],
        "controls": retained,
    }
    store.save_control_assessment(project_id, session["tenant_id"], updated)
    return RedirectResponse(f"/projects/{project_id}/sections/war-room?notice=controls-refreshed&removed={removed}", status_code=303)


@app.post("/projects/{project_id}/diagram")
async def upload_diagram(request: Request, project_id: str, diagram: UploadFile = File(...)):
    session = _session(request)
    if not session:
        return RedirectResponse("/login", status_code=303)
    project = _project_or_404(project_id, session)
    if not _action_allowed(session, "diagram-upload", project_id, 15, 900):
        return RedirectResponse(f"/projects/{project_id}?error={quote('Upload limit reached. Try again in 15 minutes.')}&upload=failed", status_code=303)
    form = await request.form()
    if not _csrf_ok(request, session, form):
        from fastapi import HTTPException
        raise HTTPException(status_code=403, detail="Request verification failed")
    try:
        filename = (diagram.filename or "").replace("\\", "/").split("/")[-1][:255]
        suffix = Path(filename).suffix.lower()
        if suffix not in {".drawio", ".xml", ".pdf", ".png", ".jpg", ".jpeg", ".webp"}:
            return RedirectResponse(
                f"/projects/{project_id}?error=Upload%20draw.io%20XML,%20PDF,%20PNG,%20JPG,%20or%20WebP&upload=failed",
                status_code=303,
            )
        chunks = []
        total = 0
        while True:
            chunk = await diagram.read(min(1024 * 1024, MAX_UPLOAD + 1 - total))
            if not chunk:
                break
            total += len(chunk)
            if total > MAX_UPLOAD:
                return RedirectResponse(
                    f"/projects/{project_id}?error=Diagram%20exceeds%20the%20upload%20limit&upload=failed",
                    status_code=303,
                )
            chunks.append(chunk)
        content = b"".join(chunks)
        if suffix in {".drawio", ".xml"}:
            architecture = await run_in_threadpool(parse_drawio, content)
        else:
            architecture = await run_in_threadpool(parse_visual_diagram, content, suffix[1:])
    except ValueError as exc:
        return RedirectResponse(
            f"/projects/{project_id}?error={quote(str(exc))}&upload=failed",
            status_code=303,
        )
    finally:
        await diagram.close()
    store.save_architecture(project_id, session["tenant_id"], architecture, source_name=filename)
    return RedirectResponse(f"/projects/{project_id}?upload=success", status_code=303)


async def _architecture_form(request: Request, session: dict) -> tuple[dict, str]:
    form = await request.form()
    if not _csrf_ok(request, session, form):
        from fastapi import HTTPException
        raise HTTPException(status_code=403, detail="Request verification failed")
    raw = str(form.get("architecture", ""))
    if len(raw) > 1_000_000:
        raise ValueError("Reviewed architecture is larger than the 1 MB limit.")
    try:
        architecture = validate_architecture(json.loads(raw))
    except (json.JSONDecodeError, ValueError) as exc:
        raise ValueError(f"Could not save the reviewed architecture: {exc}") from exc
    context = str(form.get("business_context", "")).strip()[:4000]
    return architecture, context


def _profile_from_form(form, current_catalogs: dict[str, dict]) -> dict:
    current_catalog = current_catalogs[CATALOG_KIND]
    available = current_catalog.get("profiles", {})
    selected: dict[str, list[str]] = {}
    for field in ("groups", "software", "campaigns"):
        allowed = available.get(field, {})
        values = sorted({str(value).strip() for value in form.getlist(field) if str(value).strip()})
        if len(values) > 100:
            raise ValueError(f"Choose no more than 100 {field} entries.")
        unknown = [value for value in values if value not in allowed]
        if unknown:
            raise ValueError("The threat profile contains an entry that is not in this catalog snapshot. Reload the assessment and try again.")
        selected[field] = values

    available_platforms = {
        platform
        for technique in current_catalog.get("techniques", {}).values()
        for platform in technique.get("platforms", [])
    }
    platforms = sorted({str(value).strip() for value in form.getlist("platforms") if str(value).strip()})
    if len(platforms) > 30 or any(value not in available_platforms for value in platforms):
        raise ValueError("The threat profile contains an unsupported ATT&CK platform.")
    domain_profiles = {}
    for catalog_kind in ATTACK_CATALOGS:
        if catalog_kind == CATALOG_KIND:
            continue
        domain_catalog = current_catalogs[catalog_kind]
        if not domain_catalog.get("sha256"):
            continue
        domain_selected: dict[str, list[str]] = {}
        domain_available = domain_catalog.get("profiles", {})
        for field in ("groups", "software", "campaigns"):
            values = sorted({
                str(value).strip()
                for value in form.getlist(f"{catalog_kind}_{field}")
                if str(value).strip()
            })
            if len(values) > 100:
                raise ValueError(f"Choose no more than 100 {catalog_kind} {field} entries.")
            if any(value not in domain_available.get(field, {}) for value in values):
                raise ValueError(f"The {catalog_kind} profile contains an entry outside its selected catalog snapshot.")
            domain_selected[field] = values
        domain_platforms_available = {
            platform for technique in domain_catalog.get("techniques", {}).values()
            for platform in technique.get("platforms", [])
        }
        domain_platforms = sorted({
            str(value).strip()
            for value in form.getlist(f"{catalog_kind}_platforms")
            if str(value).strip()
        })
        if len(domain_platforms) > 30 or any(value not in domain_platforms_available for value in domain_platforms):
            raise ValueError(f"The {catalog_kind} profile contains an unsupported ATT&CK platform.")
        if not any(domain_selected.values()) and not domain_platforms:
            continue
        domain_profiles[catalog_kind] = {
            **domain_selected,
            "platforms": domain_platforms,
            "catalog_digest": str(domain_catalog["sha256"]),
            "catalog_id": str(domain_catalog.get("catalog_id", "")),
        }

    atlas_catalog = current_catalogs.get(ATLAS_KIND, {})
    atlas_techniques = sorted({
        str(value).strip() for value in form.getlist("atlas_techniques") if str(value).strip()
    })
    if len(atlas_techniques) > 100 or any(value not in atlas_catalog.get("techniques", {}) for value in atlas_techniques):
        raise ValueError("The ATLAS profile contains a technique outside the selected snapshot or exceeds 100 entries.")
    atlas_selected_objects = {}
    atlas_profile_catalog = atlas_catalog.get("profiles", {})
    for field in ("case_studies", "entities", "software"):
        values = sorted({
            str(value).strip() for value in form.getlist(f"atlas_{field}") if str(value).strip()
        })
        if len(values) > 100 or any(value not in atlas_profile_catalog.get(field, {}) for value in values):
            raise ValueError(f"The ATLAS {field.replace('_', ' ')} selection is outside the selected snapshot or exceeds 100 entries.")
        atlas_selected_objects[field] = values
    atlas_platforms_available = {
        platform for technique in atlas_catalog.get("techniques", {}).values()
        for platform in technique.get("platforms", [])
    }
    atlas_platforms = sorted({
        str(value).strip() for value in form.getlist("atlas_platforms") if str(value).strip()
    })
    if len(atlas_platforms) > 20 or any(value not in atlas_platforms_available for value in atlas_platforms):
        raise ValueError("The ATLAS profile contains an unsupported platform.")
    atlas_profile = {
        **atlas_selected_objects,
        "techniques": atlas_techniques,
        "platforms": atlas_platforms,
        "catalog_digest": str(atlas_catalog.get("sha256", "")),
        "catalog_id": str(atlas_catalog.get("catalog_id", "")),
    }

    return {
        **selected,
        "platforms": platforms,
        "options": {
            "include_linked_software": str(form.get("include_linked_software", "")).lower() in {"on", "true", "1"},
            "include_attributed_campaigns": str(form.get("include_attributed_campaigns", "")).lower() in {"on", "true", "1"},
        },
        "notes": str(form.get("profile_notes", "")).strip()[:2000],
        "catalog_digest": str(current_catalog.get("sha256", "")),
        "catalog_id": str(current_catalog.get("catalog_id", "")),
        "domain_profiles": domain_profiles,
        "atlas_profile": atlas_profile,
    }


async def _submitted_profile(request: Request, session: dict) -> tuple[dict, dict[str, dict]]:
    form = await request.form()
    if not _csrf_ok(request, session, form):
        from fastapi import HTTPException
        raise HTTPException(status_code=403, detail="Request verification failed")
    catalogs: dict[str, dict] = {}
    for kind in ATTACK_CATALOGS:
        field = "catalog_digest" if kind == CATALOG_KIND else f"catalog_digest_{kind}"
        requested_digest = str(form.get(field, "")).strip()
        if requested_digest and not store.get_catalog_snapshot(kind, requested_digest):
            raise ValueError(f"The selected {kind} catalog snapshot is unavailable. Reload the assessment.")
        catalogs[kind] = load_catalog(requested_digest or None, kind=kind)
    atlas_digest = str(form.get("catalog_digest_atlas", "")).strip()
    if atlas_digest and not store.get_catalog_snapshot(ATLAS_KIND, atlas_digest):
        raise ValueError("The selected ATLAS catalog snapshot is unavailable. Reload the assessment.")
    catalogs[ATLAS_KIND] = load_atlas_catalog(atlas_digest or None)
    return _profile_from_form(form, catalogs), catalogs


def _profile_preview_summary(profile: dict, catalogs: dict[str, dict], workspace: dict) -> dict:
    selected_entries = []
    category_labels = {"groups": "Group", "software": "Software", "campaigns": "Campaign"}
    for kind, source in ATTACK_CATALOGS.items():
        selected = profile if kind == CATALOG_KIND else (profile.get("domain_profiles") or {}).get(kind, {})
        catalog = catalogs.get(kind) or {}
        for category, ids in selected.items():
            if category not in category_labels:
                continue
            records = (catalog.get("profiles") or {}).get(category) or {}
            for record_id in ids:
                record = records.get(record_id) or {}
                selected_entries.append({
                    "id": record_id,
                    "name": str(record.get("name") or record_id),
                    "kind": category_labels[category],
                    "domain": source["title"],
                })

    atlas_catalog = catalogs.get(ATLAS_KIND) or {}
    atlas_profiles = atlas_catalog.get("profiles") or {}
    for category, label in (("case_studies", "Case study"), ("entities", "Entity"), ("software", "AI software")):
        for record_id in (profile.get("atlas_profile") or {}).get(category, []):
            record = (atlas_profiles.get(category) or {}).get(record_id) or {}
            selected_entries.append({
                "id": record_id,
                "name": str(record.get("name") or record_id),
                "kind": label,
                "domain": "ATLAS",
            })
    for record_id in (profile.get("atlas_profile") or {}).get("techniques", []):
        record = (atlas_catalog.get("techniques") or {}).get(record_id) or {}
        selected_entries.append({
            "id": record_id,
            "name": str(record.get("name") or record_id),
            "kind": "Technique",
            "domain": "ATLAS",
        })

    tactics = sorted(
        workspace.get("tactics", []),
        key=lambda row: (-row.get("technique_count", 0), row.get("domain", ""), row.get("tactic", "").casefold()),
    )
    techniques = workspace.get("techniques", [])
    domain_counts: dict[str, int] = {}
    for technique in techniques:
        domain = technique.get("domain", "")
        domain_counts[domain] = domain_counts.get(domain, 0) + 1
    counts = workspace.get("counts", {})
    return {
        "has_scope": bool(techniques or selected_entries),
        "selected_count": len(selected_entries),
        "selected_entries": selected_entries[:40],
        "omitted_selected_entries": max(0, len(selected_entries) - 40),
        "counts": {
            "techniques": counts.get("techniques", 0),
            "tactics": counts.get("tactics", 0),
            "mitigations": counts.get("mitigations", 0),
            "detections": counts.get("detections", 0),
            "data_components": counts.get("data_components", 0),
            "nist_controls": counts.get("nist_controls", 0),
            "kev_cves": counts.get("kev_cves", 0),
        },
        "domain_counts": domain_counts,
        "tactics_preview": [
            {"domain": row.get("domain", ""), "name": row.get("tactic", ""), "techniques": row.get("technique_count", 0)}
            for row in tactics[:12]
        ],
        "techniques_preview": [
            {
                "id": row.get("id", ""),
                "name": row.get("name", ""),
                "domain": row.get("domain", ""),
                "tactics": row.get("tactics", [])[:3],
            }
            for row in techniques[:24]
        ],
    }


@app.post("/projects/{project_id}/profile/preview")
async def preview_project_profile(request: Request, project_id: str):
    session = _session(request)
    if not session:
        return Response(content='{"detail":"Sign in to preview this profile."}', status_code=401, media_type="application/json")
    _project_or_404(project_id, session)
    submitted_form = await request.form()
    if not _csrf_ok(request, session, submitted_form):
        return Response(content='{"detail":"Request verification failed."}', status_code=403, media_type="application/json")
    if not _action_allowed(session, "profile-preview", project_id, 180, 900):
        return Response(content='{"detail":"Profile preview is temporarily rate limited."}', status_code=429, media_type="application/json")
    try:
        profile, catalogs = await _submitted_profile(request, session)
    except ValueError as exc:
        return Response(
            content=json.dumps({"detail": str(exc)}, ensure_ascii=False),
            status_code=400,
            media_type="application/json",
        )
    workspace = build_war_room_workspace(
        profile, catalogs, catalogs[ATLAS_KIND], None,
        load_ctid_catalog(), load_kev_catalog(), load_sigma_catalog(), {},
    )
    return Response(
        content=json.dumps(_profile_preview_summary(profile, catalogs, workspace), ensure_ascii=False, separators=(",", ":")),
        media_type="application/json",
    )


@app.post("/projects/{project_id}/profile")
async def save_project_profile(request: Request, project_id: str):
    session = _session(request)
    if not session:
        return RedirectResponse("/login", status_code=303)
    _project_or_404(project_id, session)
    try:
        profile, _ = await _submitted_profile(request, session)
        store.save_threat_profile(project_id, session["tenant_id"], profile)
    except ValueError as exc:
        return RedirectResponse(f"/projects/{project_id}/sections/war-room?error={quote(str(exc))}", status_code=303)
    return RedirectResponse(f"/projects/{project_id}/sections/war-room?notice=profile-saved", status_code=303)


@app.post("/projects/{project_id}/profile/default")
async def save_workspace_default_profile(request: Request, project_id: str):
    session = _workspace_admin_session(request)
    if not session:
        return RedirectResponse("/login", status_code=303)
    _project_or_404(project_id, session)
    try:
        profile, _ = await _submitted_profile(request, session)
        store.save_threat_profile(project_id, session["tenant_id"], profile)
        store.save_default_threat_profile(session["tenant_id"], profile)
    except ValueError as exc:
        return RedirectResponse(f"/projects/{project_id}/sections/war-room?error={quote(str(exc))}", status_code=303)
    return RedirectResponse(f"/projects/{project_id}/sections/war-room?notice=workspace-profile-saved", status_code=303)


@app.post("/projects/{project_id}/profile/refresh")
async def refresh_project_profile(request: Request, project_id: str):
    session = _session(request)
    if not session:
        return RedirectResponse("/login", status_code=303)
    project = _project_or_404(project_id, session)
    form = await request.form()
    if not _csrf_ok(request, session, form):
        from fastapi import HTTPException
        raise HTTPException(status_code=403, detail="Request verification failed")
    active_catalogs = {kind: load_catalog(kind=kind) for kind in ATTACK_CATALOGS}
    active_catalogs[ATLAS_KIND] = load_atlas_catalog()
    if not any(item.get("sha256") for item in active_catalogs.values()):
        return RedirectResponse(
            f"/projects/{project_id}/sections/war-room?error={quote('The operator has not synced an active reference catalog.')}",
            status_code=303,
        )
    prior = project.get("threat_profile") or {}
    refreshed = {key: prior.get(key, []) for key in ("groups", "software", "campaigns", "platforms")}
    removed = 0
    active_enterprise = active_catalogs[CATALOG_KIND]
    if active_enterprise.get("sha256"):
        available = active_enterprise.get("profiles", {})
        for field in ("groups", "software", "campaigns"):
            retained = sorted(item for item in prior.get(field, []) if item in available.get(field, {}))
            removed += len(prior.get(field, [])) - len(retained)
            refreshed[field] = retained
        platform_set = {
            platform for technique in active_enterprise.get("techniques", {}).values()
            for platform in technique.get("platforms", [])
        }
        refreshed["platforms"] = sorted(item for item in prior.get("platforms", []) if item in platform_set)
        removed += len(prior.get("platforms", [])) - len(refreshed["platforms"])
        refreshed["catalog_digest"] = active_enterprise["sha256"]
        refreshed["catalog_id"] = active_enterprise.get("catalog_id", "")
    elif prior.get("catalog_digest"):
        refreshed["catalog_digest"] = prior["catalog_digest"]
        refreshed["catalog_id"] = prior.get("catalog_id", "")

    prior_domains = prior.get("domain_profiles", {})
    domain_profiles = {}
    for catalog_kind in ATTACK_CATALOGS:
        if catalog_kind == CATALOG_KIND:
            continue
        previous_domain = prior_domains.get(catalog_kind, {})
        active_domain = active_catalogs[catalog_kind]
        if not active_domain.get("sha256"):
            if previous_domain:
                domain_profiles[catalog_kind] = previous_domain
            continue
        if not any(previous_domain.get(field) for field in ("groups", "software", "campaigns", "platforms")):
            continue
        available = active_domain.get("profiles", {})
        domain_value = {}
        for field in ("groups", "software", "campaigns"):
            retained = sorted(item for item in previous_domain.get(field, []) if item in available.get(field, {}))
            removed += len(previous_domain.get(field, [])) - len(retained)
            domain_value[field] = retained
        platform_set = {
            platform for technique in active_domain.get("techniques", {}).values()
            for platform in technique.get("platforms", [])
        }
        domain_value["platforms"] = sorted(item for item in previous_domain.get("platforms", []) if item in platform_set)
        removed += len(previous_domain.get("platforms", [])) - len(domain_value["platforms"])
        domain_value.update({"catalog_digest": active_domain["sha256"], "catalog_id": active_domain.get("catalog_id", "")})
        domain_profiles[catalog_kind] = domain_value
    prior_atlas = prior.get("atlas_profile", {})
    active_atlas = active_catalogs[ATLAS_KIND]
    atlas_profile = prior_atlas
    if active_atlas.get("sha256") and any(prior_atlas.get(field) for field in ("techniques", "platforms", "case_studies", "entities", "software")):
        available_techniques = active_atlas.get("techniques", {})
        retained_techniques = sorted(item for item in prior_atlas.get("techniques", []) if item in available_techniques)
        removed += len(prior_atlas.get("techniques", [])) - len(retained_techniques)
        available_profiles = active_atlas.get("profiles", {})
        retained_objects = {}
        for field in ("case_studies", "entities", "software"):
            retained_objects[field] = sorted(item for item in prior_atlas.get(field, []) if item in available_profiles.get(field, {}))
            removed += len(prior_atlas.get(field, [])) - len(retained_objects[field])
        available_platforms = {platform for item in available_techniques.values() for platform in item.get("platforms", [])}
        retained_platforms = sorted(item for item in prior_atlas.get("platforms", []) if item in available_platforms)
        removed += len(prior_atlas.get("platforms", [])) - len(retained_platforms)
        atlas_profile = {
            **retained_objects,
            "techniques": retained_techniques,
            "platforms": retained_platforms,
            "catalog_digest": active_atlas["sha256"],
            "catalog_id": active_atlas.get("catalog_id", ""),
        }
    refreshed.update({
        "notes": str(prior.get("notes", ""))[:2000],
        "options": {
            "include_linked_software": (prior.get("options") or {}).get("include_linked_software", True),
            "include_attributed_campaigns": (prior.get("options") or {}).get("include_attributed_campaigns", True),
        },
        "domain_profiles": domain_profiles,
        "atlas_profile": atlas_profile,
    })
    store.save_threat_profile(project_id, session["tenant_id"], refreshed)
    return RedirectResponse(
        f"/projects/{project_id}/sections/war-room?notice=profile-refreshed&removed={removed}", status_code=303
    )


@app.post("/projects/{project_id}/architecture")
async def save_project_architecture(request: Request, project_id: str):
    session = _session(request)
    if not session:
        return RedirectResponse("/login", status_code=303)
    _project_or_404(project_id, session)
    try:
        architecture, context = await _architecture_form(request, session)
    except ValueError as exc:
        return RedirectResponse(f"/projects/{project_id}?error={quote(str(exc))}", status_code=303)
    store.save_architecture(project_id, session["tenant_id"], architecture, business_context=context)
    return RedirectResponse(f"/projects/{project_id}", status_code=303)


@app.post("/projects/{project_id}/threat-model")
async def generate_project_threat_model(request: Request, project_id: str):
    session = _session(request)
    if not session:
        return RedirectResponse("/login", status_code=303)
    project = _project_or_404(project_id, session)
    if not _action_allowed(session, "threat-model", project_id, 20, 900):
        return RedirectResponse(f"/projects/{project_id}?error={quote('Threat-model generation limit reached. Try again in 15 minutes.') }", status_code=303)
    try:
        architecture, context = await _architecture_form(request, session)
        if not architecture["components"]:
            raise ValueError("Upload and review an architecture before generating the threat register.")
        unchanged = architecture == project["architecture"] and context == project["business_context"]
        store.save_architecture(project_id, session["tenant_id"], architecture, business_context=context)
        profile = project.get("threat_profile") or {}
        catalog = load_catalog(profile.get("catalog_digest") or None)
        previous = project.get("threat_model")
        if not unchanged or (previous and previous.get("catalog_sha256", "") != catalog.get("sha256", "")):
            previous = None
        threat_model = build_threat_model(architecture, context, catalog, previous)
        store.save_threat_model(project_id, session["tenant_id"], threat_model)
    except ValueError as exc:
        return RedirectResponse(f"/projects/{project_id}?error={quote(str(exc))}", status_code=303)
    return RedirectResponse(f"/projects/{project_id}?notice=threat-model-generated", status_code=303)


@app.post("/projects/{project_id}/threat-model/review")
async def save_threat_model_review(request: Request, project_id: str):
    session = _session(request)
    if not session:
        return RedirectResponse("/login", status_code=303)
    project = _project_or_404(project_id, session)
    form = await request.form(max_fields=2500)
    if not _csrf_ok(request, session, form):
        from fastapi import HTTPException
        raise HTTPException(status_code=403, detail="Request verification failed")
    review_area = form.get("review_area")
    review_tab = "cyber-simulation" if review_area == "simulation" else "threat-modelling"
    target = f"/projects/{project_id}/sections/{review_tab}"
    threat_model = project.get("threat_model")
    if not threat_model:
        return RedirectResponse(f"{target}&error={quote('Generate the threat register before saving review decisions.')}", status_code=303)
    previous = threat_model
    threat_model = deepcopy(previous)
    events = [] if review_area == "simulation" else [
        *threat_model.get("events", []), *threat_model.get("maestro_events", [])
    ]
    for event in events:
        event_id = event.get("id", "")
        status = str(form.get(f"status_{event_id}", event.get("status", "Needs review")))
        if status not in REVIEW_STATUSES:
            return RedirectResponse(f"{target}&error={quote('Choose a valid threat review status.')}", status_code=303)
        event["status"] = status
        event["analyst_notes"] = str(form.get(f"notes_{event_id}", event.get("analyst_notes", ""))).strip()[:2000]
        cards = event.get("csa_cards")
        if isinstance(cards, dict):
            cards["vulnerability"] = str(form.get(f"card_vulnerability_{event_id}", cards.get("vulnerability", ""))).strip()[:2000]
            cards["impact"] = str(form.get(f"card_impact_{event_id}", cards.get("impact", ""))).strip()[:1200]
            cards["existing_controls"] = str(form.get(f"card_existing_controls_{event_id}", cards.get("existing_controls", ""))).strip()[:1200]
            cards["control_references"] = str(form.get(f"card_control_references_{event_id}", cards.get("control_references", ""))).strip()[:600]
    simulations = [] if review_area == "register" else threat_model.get("illustrative_simulations", [])
    for simulation in simulations:
        simulation_id = simulation.get("id", "")
        status = str(form.get(f"simulation_status_{simulation_id}", simulation.get("status", "Needs review")))
        if status not in REVIEW_STATUSES:
            return RedirectResponse(f"{target}&error={quote('Choose a valid path review status.')}", status_code=303)
        simulation["status"] = status
        simulation["analyst_notes"] = str(form.get(f"simulation_notes_{simulation_id}", simulation.get("analyst_notes", ""))).strip()[:2000]
    reviewed_at = datetime.now(timezone.utc).isoformat(timespec="seconds")
    if review_area != "simulation":
        threat_model["reviewed_at"] = reviewed_at
    if review_area != "register":
        threat_model["simulation_reviewed_at"] = reviewed_at
    if not store.save_threat_model(project_id, session["tenant_id"], threat_model, previous=previous):
        message = quote("The threat model changed during this review. Check the current model before saving again.")
        return RedirectResponse(f"{target}&error={message}", status_code=303)
    notice = "simulation-saved" if review_area == "simulation" else "threat-model-saved"
    return RedirectResponse(f"{target}&notice={notice}", status_code=303)


@app.post("/projects/{project_id}/hunt")
async def run_hunt_plan(request: Request, project_id: str):
    session = _session(request)
    if not session:
        return RedirectResponse("/login", status_code=303)
    project = _project_or_404(project_id, session)
    if not _action_allowed(session, "hunt-plan", project_id, 20, 900):
        return RedirectResponse(f"/projects/{project_id}/sections/war-room?error={quote('Hunt-plan generation limit reached. Try again in 15 minutes.') }", status_code=303)
    try:
        profile, catalogs = await _submitted_profile(request, session)
        form = await request.form()
        if "architecture" in form:
            architecture, context = await _architecture_form(request, session)
        else:
            architecture, context = project["architecture"], project["business_context"]
        if not architecture["components"]:
            raise ValueError("Upload and review a diagram before building the hunt plan.")
        if not any(component.get("crown_jewel") for component in architecture["components"]):
            raise ValueError("Mark and save at least one crown jewel in Threat Modeling before building the hunt plan.")
        if "architecture" in form:
            store.save_architecture(project_id, session["tenant_id"], architecture, business_context=context)
        store.save_threat_profile(project_id, session["tenant_id"], profile)
        catalog = catalogs[CATALOG_KIND]
        plan = build_hunt_plan(
            project["name"], context, architecture, catalog, profile, catalogs,
            atlas_catalog=catalogs[ATLAS_KIND],
            ctid_catalog=load_ctid_catalog(), kev_catalog=load_kev_catalog(),
            sigma_catalog=load_sigma_catalog(),
        )
        store.save_findings(project_id, session["tenant_id"], plan, catalog.get("sha256", ""))
    except ValueError as exc:
        return RedirectResponse(f"/projects/{project_id}/sections/war-room?error={quote(str(exc))}", status_code=303)
    return RedirectResponse(f"/projects/{project_id}/sections/war-room#hunt-hypotheses", status_code=303)


@app.post("/projects/{project_id}/delete")
async def delete_project(request: Request, project_id: str):
    session = _session(request)
    if not session:
        return RedirectResponse("/login", status_code=303)
    if session.get("role") not in {"admin", "platform_admin"}:
        from fastapi import HTTPException
        raise HTTPException(status_code=403, detail="Workspace admin access is required")
    _project_or_404(project_id, session)
    form = await request.form()
    if not _csrf_ok(request, session, form):
        from fastapi import HTTPException
        raise HTTPException(status_code=403, detail="Request verification failed")
    store.remove_project(project_id, session["tenant_id"])
    return RedirectResponse("/", status_code=303)


@app.get("/projects/{project_id}/report.xlsx")
def download_workbook(request: Request, project_id: str):
    session = _session(request)
    if not session:
        return RedirectResponse("/login", status_code=303)
    project = _project_or_404(project_id, session)
    if not _action_allowed(session, "workbook-export", project_id, 40, 900):
        return RedirectResponse(f"/projects/{project_id}/sections/reports?error={quote('Report download limit reached. Try again in 15 minutes.')}", status_code=303)
    if not project["findings"]:
        return RedirectResponse(f"/projects/{project_id}/sections/reports", status_code=303)
    control_assessment = project.get("control_assessment") or {}
    project["nist_catalog"] = load_nist_catalog(control_assessment.get("catalog_digest") or None)
    project["hunt_workspace"] = _war_room_workspace_for_project(project)
    body = build_workbook(project, project["findings"], project["architecture"])
    return Response(
        content=body,
        media_type="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
        headers={"Content-Disposition": f'attachment; filename="{_report_filename(project["name"], "xlsx")}"'},
    )


@app.get("/projects/{project_id}/architecture.drawio")
def download_reviewed_diagram(request: Request, project_id: str):
    session = _session(request)
    if not session:
        return RedirectResponse("/login", status_code=303)
    project = _project_or_404(project_id, session)
    architecture = project.get("architecture") or {"components": [], "flows": []}
    if not architecture.get("components"):
        return RedirectResponse(f"/projects/{project_id}", status_code=303)
    body = build_dfd_export(architecture, project.get("threat_model"))
    return Response(
        content=body,
        media_type="application/vnd.jgraph.mxfile",
        headers={"Content-Disposition": f'attachment; filename="{_report_filename(project["name"], "drawio")}"'},
    )


@app.get("/projects/{project_id}/report/security-review.xlsx")
def download_security_architecture_review(request: Request, project_id: str):
    session = _session(request)
    if not session:
        return RedirectResponse("/login", status_code=303)
    project = _project_or_404(project_id, session)
    if not _action_allowed(session, "workbook-export", project_id, 40, 900):
        return RedirectResponse(f"/projects/{project_id}/sections/reports?error={quote('Report download limit reached. Try again in 15 minutes.')}", status_code=303)
    if not project.get("findings"):
        return RedirectResponse(f"/projects/{project_id}/sections/reports", status_code=303)
    control_assessment = project.get("control_assessment") or {}
    project["nist_catalog"] = load_nist_catalog(control_assessment.get("catalog_digest") or None)
    project["hunt_workspace"] = _war_room_workspace_for_project(project)
    body = build_security_architecture_review(project, project["findings"], project["architecture"])
    return Response(
        content=body,
        media_type="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
        headers={"Content-Disposition": f'attachment; filename="{_report_filename(project["name"], "security-architecture-review.xlsx")}"'},
    )


@app.get("/projects/{project_id}/report/nist-maturity.xlsx")
def download_nist_maturity_assessment(request: Request, project_id: str):
    session = _session(request)
    if not session:
        return RedirectResponse("/login", status_code=303)
    project = _project_or_404(project_id, session)
    if not _action_allowed(session, "workbook-export", project_id, 40, 900):
        return RedirectResponse(f"/projects/{project_id}/sections/reports?error={quote('Report download limit reached. Try again in 15 minutes.')}", status_code=303)
    if not project.get("findings"):
        return RedirectResponse(f"/projects/{project_id}/sections/reports", status_code=303)
    control_assessment = project.get("control_assessment") or {}
    project["nist_catalog"] = load_nist_catalog(control_assessment.get("catalog_digest") or None)
    project["hunt_workspace"] = _war_room_workspace_for_project(project)
    body = build_nist_maturity_assessment(project, project["findings"], project["architecture"])
    return Response(
        content=body,
        media_type="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
        headers={"Content-Disposition": f'attachment; filename="{_report_filename(project["name"], "nist-maturity-assessment.xlsx")}"'},
    )


@app.get("/projects/{project_id}/report.pptx")
def download_presentation(request: Request, project_id: str):
    session = _session(request)
    if not session:
        return RedirectResponse("/login", status_code=303)
    project = _project_or_404(project_id, session)
    if not _action_allowed(session, "presentation-export", project_id, 40, 900):
        return RedirectResponse(f"/projects/{project_id}/sections/reports?error={quote('Report download limit reached. Try again in 15 minutes.')}", status_code=303)
    if not project["findings"]:
        return RedirectResponse(f"/projects/{project_id}/sections/reports", status_code=303)
    control_assessment = project.get("control_assessment") or {}
    project["nist_catalog"] = load_nist_catalog(control_assessment.get("catalog_digest") or None)
    project["hunt_workspace"] = _war_room_workspace_for_project(project)
    body = build_presentation(project, project["findings"], project["architecture"])
    return Response(
        content=body,
        media_type="application/vnd.openxmlformats-officedocument.presentationml.presentation",
        headers={"Content-Disposition": f'attachment; filename="{_report_filename(project["name"], "pptx")}"'},
    )


@app.get("/projects/{project_id}/report-package.zip")
def download_report_package(request: Request, project_id: str):
    session = _session(request)
    if not session:
        return RedirectResponse("/login", status_code=303)
    project = _project_or_404(project_id, session)
    if not _action_allowed(session, "report-package-export", project_id, 20, 900):
        return RedirectResponse(
            f"/projects/{project_id}/sections/reports?error={quote('Report package download limit reached. Try again in 15 minutes.')}",
            status_code=303,
        )
    if not project.get("findings"):
        return RedirectResponse(f"/projects/{project_id}/sections/reports", status_code=303)

    control_assessment = project.get("control_assessment") or {}
    project["nist_catalog"] = load_nist_catalog(control_assessment.get("catalog_digest") or None)
    workspace = _war_room_workspace_for_project(project)
    project["hunt_workspace"] = workspace
    findings = project["findings"]
    architecture = project.get("architecture") or {"components": [], "flows": []}
    generated_at = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    counts = workspace.get("counts") or {}
    readme = "\n".join((
        "HuntVision assessment package",
        "=" * 30,
        f"Assessment: {project['name']}",
        f"Generated: {generated_at}",
        f"Architecture hypotheses: {len(findings.get('findings') or [])}",
        f"Crown jewels: {len(findings.get('crown_jewels') or [])}",
        f"Candidate techniques in the selected public profile: {counts.get('techniques', 0)}",
        "",
        "Included files",
        "- Excel analyst workpaper: findings, framework references, and review detail.",
        "- Security Architecture Review workbook.",
        "- NIST SP 800-53 maturity assessment workbook.",
        "- Hunt plan PowerPoint briefing.",
        "- Technique coverage CSV, threat profile CSV, and relevant MITRE Navigator JSON layer(s).",
        "- Reviewed architecture diagram when one is available.",
        "",
        "Interpretation",
        "Framework relationships and catalog mappings are research leads. They do not show that an actor or technique was observed, that a control is implemented, or that a product is vulnerable. HuntVision did not query customer telemetry or execute detections. Confirm each item with the customer and source catalog.",
        "",
        "All files in this package were generated for this assessment and signed-in customer workspace.",
        "",
    ))

    archive_buffer = io.BytesIO()
    with zipfile.ZipFile(archive_buffer, mode="w", compression=zipfile.ZIP_DEFLATED, compresslevel=6) as package:
        package.writestr("README.txt", readme)
        package.writestr("01-huntvision-workpaper.xlsx", build_workbook(project, findings, architecture))
        package.writestr("02-security-architecture-review.xlsx", build_security_architecture_review(project, findings, architecture))
        package.writestr("03-nist-maturity-assessment.xlsx", build_nist_maturity_assessment(project, findings, architecture))
        package.writestr("04-hunt-plan-briefing.pptx", build_presentation(project, findings, architecture))
        package.writestr("05-technique-coverage.csv", _technique_coverage_csv(workspace))
        package.writestr("06-threat-profile.csv", _hunt_profile_csv(workspace))
        if architecture.get("components"):
            package.writestr("07-reviewed-architecture.drawio", build_dfd_export(architecture, project.get("threat_model")))

        navigator_domains = [kind for kind in (*ATTACK_CATALOGS.keys(), "atlas") if any(
            row.get("catalog_kind") == kind for row in workspace.get("techniques", [])
        )]
        for domain in navigator_domains:
            content, _ = _navigator_layer_export(project, workspace, domain)
            package.writestr(f"navigator/{domain}.json", content)

    return Response(
        content=archive_buffer.getvalue(),
        media_type="application/zip",
        headers={
            "Content-Disposition": f'attachment; filename="{_report_filename(project["name"], "report-package.zip")}"',
            "Content-Length": str(archive_buffer.tell()),
        },
    )
