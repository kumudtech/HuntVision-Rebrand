# HuntVision deployment

Run the Docker Compose commands from the repository root. The deployment assumes Linux, Docker Compose, and an existing host-level Nginx. It runs one app process on loopback port 8017 and makes no outbound AI calls.

1. Point `hunt.aiagents007.tech` to the VPS address with a DNS A record, and add an AAAA record only if the VPS has working IPv6.
2. Install Docker Engine and the Compose plugin using the VPS distribution’s official instructions.
3. From the repository root, copy `.env.example` to `.env` and set the real allowed host. Build the service image before using its CLI:

   ```sh
   cp .env.example .env
   docker compose build
   docker compose run --rm --no-deps huntvision python -m app.cli generate-key
   ```

   Put the generated key in `.env` as `THV_DATA_ENCRYPTION_KEY` and restrict `.env` to the service operator (for example, `chmod 600 .env`). Keep a protected copy of the key outside this checkout.
4. Sync the catalog, create the first tenant/admin, grant the operator the platform-admin role, and start the app:

   ```sh
   docker compose run --rm huntvision python -m app.cli sync-attack-catalog
   docker compose run --rm huntvision python -m app.cli sync-atlas-catalog
   docker compose run --rm huntvision python -m app.cli sync-ctid-mappings
   docker compose run --rm huntvision python -m app.cli sync-kev-catalog
   docker compose run --rm huntvision python -m app.cli sync-nist-catalog
   docker compose run --rm huntvision python -m app.cli sync-sigma-catalog
   docker compose run --rm huntvision python -m app.cli create-tenant --slug platform-operations --name "HuntVision Platform Operations" --username platform-owner
   docker compose run --rm --no-deps huntvision python -m app.cli grant-platform-admin --username platform-owner
   docker compose up -d
   ```

   The catalog sync commands fetch the official ATT&CK, ATLAS, CTID, CISA KEV, NIST OSCAL, and SigmaHQ public reference datasets to the VPS and record retrieval times, source versions, and SHA-256 digests. Account creation prompts for the password. The platform-admin grant promotes the bootstrap account and revokes its existing sessions; sign in again to open the platform dashboard. The `platform-operations` tenant is for the service operator. Use the dashboard to create each customer workspace and manage its customer admins and analysts. Passwords are write-only and resettable; share initial credentials securely.

For a local HTTP evaluation at `http://127.0.0.1:8017`, set `THV_SECURE_COOKIE=false` in `.env`; restore it to `true` behind HTTPS before deployment. Keep `THV_ALLOWED_HOSTS` limited to the exact hostnames used.

5. Once `hunt.aiagents007.tech` resolves to the VPS, install the temporary HTTP challenge server block from [`nginx-huntvision-http.conf`](nginx-huntvision-http.conf), then run `nginx -t` and reload Nginx. Issue the certificate with `certbot certonly --webroot -w /var/www/html -d hunt.aiagents007.tech --cert-name hunt.aiagents007.tech`, using the existing Certbot account.
6. Replace the temporary server block with [`nginx-huntvision.conf`](nginx-huntvision.conf), then run `nginx -t` and reload Nginx. Verify the HTTPS login page and health endpoint through the hostname.
7. Keep the SQLite database, encryption key, and backups restricted to the service operator. The named volume contains application-key-encrypted assessment fields and account/session metadata. Back up the database and encryption key separately; losing the key makes saved assessments unreadable. The public ATT&CK catalog is not customer data.

The Compose limits are starting values, not a capacity guarantee. This version parses diagrams synchronously and is intended for a low-volume MVP. Failed-login throttling is stored in the shared SQLite database, keyed by a hash of the source address and username, and blocks after five failures in a 15-minute window across app workers using that database. Diagram upload, threat-model generation, hunt-plan generation, and report downloads also have per-user, per-assessment fixed-window caps stored as hashed keys in SQLite. If the app is scaled across separate databases, add a centralized edge rate limiter. Schedule and monitor protected backups, set an approved retention/deletion process, and complete an independent security review before a public launch. Do not publish port 8017 directly; the Compose mapping binds it to `127.0.0.1`.

## Roll back an application release

Use a Git revert so the production branch retains an auditable history. From a trusted checkout, identify the release commit with `git log --oneline`, then run:

```sh
git revert <release-commit>
git push origin main
```

On the VPS, from `/opt/huntvision`, update and rebuild the running service:

```sh
git pull --ff-only origin main
docker compose up -d --build
docker compose ps
curl --fail https://hunt.aiagents007.tech/healthz
```

Confirm the health endpoint and sign-in page before considering the rollback complete. Do not remove the Compose volume or replace the encryption key during an application rollback; those contain the workspace database and the key needed to read encrypted assessment data. If a release changes database structure, verify that release's data migration and backup plan before reverting it.
