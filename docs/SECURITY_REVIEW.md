# HuntVision security review

**Review date:** 2026-12-08  
**Scope:** tenant-backed FastAPI service, session and role checks, assessment storage, diagram uploads, and report exports.  
**Review type:** source review; not a penetration test, certification, or guarantee that the application is secure.

## Controls observed in the reviewed code

- Project reads, edits, and deletes use the signed-in tenant ID in their database queries. A project ID from another tenant is returned as not found by the shared project lookup.
- Session-changing form routes require a same-origin request and the session CSRF token. The profile and hunt-plan routes validate through `_submitted_profile`; architecture save and threat-model generation validate through `_architecture_form`.
- Passwords use PBKDF2-HMAC-SHA-256 with 600,000 rounds and per-password random salts. Session tokens are stored as hashes. Session cookies are HttpOnly and SameSite=Lax; production configuration uses Secure cookies.
- Failed-login and selected expensive-action limits are persisted in SQLite, so limits are shared between workers using that database.
- Assessment names, business context, architecture, threat profiles, threat models, control reviews, telemetry reviews, and findings are Fernet-encrypted in SQLite. Public catalog snapshots are stored separately and are not customer assessment content.
- Diagram uploads are size-limited, parsed on the server, and discarded after extraction. draw.io XML uses a hardened XML parser and decompression limits. PDF/image OCR runs locally, with page and pixel limits; visual extraction does not infer connections or crown jewels.
- Excel report strings pass through a formula-prefix guard before they are written to cells.
- The deployment runs as a non-root container user, binds the app port to loopback, and uses a read-only container filesystem with a writable data volume.

## Remaining risks and launch work

- All tenants share one SQLite database and one application encryption key. The key must be strongly protected and backed up separately from the database; anyone who obtains both can decrypt all assessment payloads. Encryption does not replace host, backup, or administrator access controls.
- Tenant isolation is logical within one service/database. There are no separate per-tenant databases or encryption keys.
- The deployment is a single-host, low-volume MVP. It has no job queue or centralized rate-limit service for horizontally scaled instances.
- The repository does not configure automated backups, retention, or a customer-requested deletion workflow. The operator must define and monitor these before storing real customer diagrams.
- Multi-factor authentication, SSO, and a tamper-resistant administrative audit trail are not implemented. Add an appropriate identity and audit plan before broad customer rollout.
- The standalone browser prototype remains separate from the tenant service; its profiles and IndexedDB caches are not shared workspace records. Use the server-rendered app for customer assessments and reports.
- The Docker Compose file parses and Python source compiles, but the image build was not verified because the development machine's Docker Desktop Linux engine was unavailable. The VPS hostname, TLS, backups, and live login have not been verified from this checkout.
- No automated test suite or independent security assessment was run for this review.

## Recommended gate before a customer pilot

Build and exercise the container on a staging host, verify HTTPS and account lifecycle behavior, test cross-tenant access with two separate workspaces, confirm encrypted backups can be restored with the protected key, define retention and deletion procedures, and arrange an independent security review. Keep real customer data off the service until those checks are complete.
