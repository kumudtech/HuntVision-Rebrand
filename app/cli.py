from __future__ import annotations

import argparse
import getpass
import re

from app import store
from app.atlas_catalog import sync_atlas_catalog
from app.catalog import ATTACK_CATALOGS, CATALOG_KIND, sync_catalog
from app.ctid_catalog import sync_ctid_mappings
from app.kev_catalog import sync_kev_catalog
from app.nist_catalog import sync_nist_catalog
from app.sigma_catalog import sync_sigma_catalog
from app.security import hash_password, new_encryption_key


def _read_password() -> str:
    first = getpass.getpass("Password: ")
    second = getpass.getpass("Repeat password: ")
    if first != second:
        raise SystemExit("Passwords do not match.")
    if len(first) < 14 or len(first) > 256:
        raise SystemExit("Use a password between 14 and 256 characters.")
    return first


def main() -> None:
    parser = argparse.ArgumentParser(prog="huntvision")
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("generate-key", help="print a new application data-encryption key")
    create = commands.add_parser("create-tenant", help="create a customer workspace and its first admin")
    create.add_argument("--slug", required=True)
    create.add_argument("--name", required=True)
    create.add_argument("--username", required=True)
    add_user = commands.add_parser("create-user", help="add an account to an existing customer workspace")
    add_user.add_argument("--tenant", required=True, help="tenant slug")
    add_user.add_argument("--username", required=True)
    add_user.add_argument("--role", choices=("admin", "analyst"), default="analyst")
    reset = commands.add_parser("set-password", help="reset an existing account and revoke its sessions")
    reset.add_argument("--username", required=True)
    grant = commands.add_parser("grant-platform-admin", help="grant cross-tenant workspace administration to an account")
    grant.add_argument("--username", required=True)
    sync_command = commands.add_parser("sync-attack-catalog", help="fetch and snapshot an official MITRE ATT&CK domain")
    sync_command.add_argument("--kind", choices=tuple(ATTACK_CATALOGS), default=CATALOG_KIND)
    commands.add_parser("sync-atlas-catalog", help="fetch and snapshot official MITRE ATLAS data")
    commands.add_parser("sync-ctid-mappings", help="fetch and snapshot current CTID NIST and KEV mappings")
    commands.add_parser("sync-kev-catalog", help="fetch and snapshot the official CISA KEV catalog")
    commands.add_parser("sync-nist-catalog", help="fetch and snapshot the NIST SP 800-53 Rev. 5 OSCAL catalog")
    commands.add_parser("sync-sigma-catalog", help="fetch and snapshot ATT&CK-tagged SigmaHQ rules")
    args = parser.parse_args()

    if args.command == "generate-key":
        print(new_encryption_key())
        return
    if args.command == "sync-attack-catalog":
        store.initialize()
        data = sync_catalog(args.kind)
        profile_counts = data.get("profiles", {})
        counts = ", ".join(f"{kind}={len(profile_counts.get(kind, {}))}" for kind in ("groups", "software", "campaigns"))
        print(
            f"Saved snapshot {data.get('catalog_id')}; domain={data.get('domain')}; techniques={data['technique_count']}; {counts}; "
            f"retrieved={data['retrieved_at']}; sha256={data['sha256']}"
        )
        return
    if args.command == "sync-atlas-catalog":
        store.initialize()
        data = sync_atlas_catalog()
        print(
            f"Saved {data['framework']} snapshot {data['catalog_id']}; content={data['content_version']}; "
            f"format={data['format_version']}; techniques={data['technique_count']}; "
            f"retrieved={data['retrieved_at']}; sha256={data['sha256']}"
        )
        return
    if args.command == "sync-ctid-mappings":
        store.initialize()
        data = sync_ctid_mappings()
        print(
            f"Saved CTID snapshot {data['catalog_id']}; ATT&CK={data['attack_version']}; "
            f"NIST controls={data['nist_control_count']}; KEV CVEs={data['kev_cve_count']}; "
            f"retrieved={data['retrieved_at']}; sha256={data['sha256']}"
        )
        return
    if args.command == "sync-kev-catalog":
        store.initialize()
        data = sync_kev_catalog()
        print(
            f"Saved CISA KEV {data['catalog_version']}; entries={data['count']}; "
            f"retrieved={data['retrieved_at']}; sha256={data['sha256']}"
        )
        return
    if args.command == "sync-nist-catalog":
        store.initialize()
        data = sync_nist_catalog()
        print(
            f"Saved NIST SP 800-53 Rev. 5 snapshot {data['catalog_id']}; content={data['content_version']}; "
            f"OSCAL={data['oscal_version']}; active controls={data['active_control_count']}; "
            f"retrieved={data['retrieved_at']}; sha256={data['sha256']}"
        )
        return
    if args.command == "sync-sigma-catalog":
        store.initialize()
        data = sync_sigma_catalog()
        print(
            f"Saved SigmaHQ snapshot {data['catalog_id']}; rules={data['rule_count']}; "
            f"techniques={data['technique_count']}; retrieved={data['retrieved_at']}; sha256={data['sha256']}"
        )
        return

    store.initialize()
    username = args.username.strip().lower()
    if not re.fullmatch(r"[a-z0-9][a-z0-9._@+-]{1,63}", username):
        raise SystemExit("Username must be 2–64 letters, numbers, or . _ @ + - characters.")
    if args.command == "grant-platform-admin":
        if not store.grant_platform_admin(username):
            raise SystemExit("Username not found.")
        print(f"Granted platform administrator role to '{username}'. Existing sessions were revoked.")
        return

    password = _read_password()
    if args.command == "create-tenant":
        slug = args.slug.strip().lower()
        name = args.name.strip()
        if not re.fullmatch(r"[a-z0-9][a-z0-9-]{1,62}", slug):
            raise SystemExit("Tenant slug must be 2–63 lowercase letters, numbers, or hyphens.")
        if not name or len(name) > 120:
            raise SystemExit("Tenant name must be 1–120 characters.")
        try:
            store.create_tenant(slug, name, username, hash_password(password))
        except Exception as exc:
            raise SystemExit(f"Could not create tenant/account: {exc}") from exc
        print(f"Created tenant '{slug}' and admin '{username}'.")
        return

    if args.command == "set-password":
        if not store.update_password(username, hash_password(password)):
            raise SystemExit("Username not found.")
        print(f"Password updated and existing sessions revoked for '{username}'.")
        return

    tenant = store.get_tenant(args.tenant)
    if not tenant:
        raise SystemExit("Tenant slug not found.")
    try:
        store.create_user(tenant["id"], username, hash_password(password), args.role)
    except Exception as exc:
        raise SystemExit(f"Could not create account: {exc}") from exc
    print(f"Created {args.role} account '{username}' in tenant '{args.tenant}'.")


if __name__ == "__main__":
    main()
