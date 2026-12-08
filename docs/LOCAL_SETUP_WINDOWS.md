# Run the tenant workspace locally on Windows

This starts the server-backed, multi-workspace app on port **8017**. It is separate from the browser prototype in `server.py`, which uses port 8000 and does not share assessments between workspace members.

## First-time setup

Open PowerShell in the repository folder:

```powershell
cd "D:\Users\Kumud\OneDrive\Documents\ChatGPT\AI Related Projects and Platforms\HuntVision-Rebrand-Publish"
py -3.12 -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
python -m pip install -e .
```

Create a local-only encryption key file once, then set the app's environment for this PowerShell session:

```powershell
if (Test-Path -LiteralPath ".huntvision-dev-key") { throw "Key file already exists; do not replace it." }
py -3.12 -m app.cli generate-key | Set-Content -NoNewline -LiteralPath ".huntvision-dev-key"
$env:THV_DATA_DIR = "$PWD\data"
$env:THV_DATA_ENCRYPTION_KEY = (Get-Content -Raw -LiteralPath ".huntvision-dev-key").Trim()
$env:THV_ALLOWED_HOSTS = "127.0.0.1,localhost"
$env:THV_SECURE_COOKIE = "false"
```

Keep `.huntvision-dev-key` private and backed up. It is ignored by Git. The same key is required every time this database is opened; losing it makes saved assessment content unreadable. Do not generate a replacement for an existing database.

Create the operator workspace and platform-admin account. The commands prompt for a password of at least 14 characters:

```powershell
py -3.12 -m app.cli create-tenant --slug platform-operations --name "HuntVision Platform Operations" --username platform-owner
py -3.12 -m app.cli grant-platform-admin --username platform-owner
```

Start the app:

```powershell
python -m uvicorn app.main:app --reload --host 127.0.0.1 --port 8017
```

Open [http://127.0.0.1:8017](http://127.0.0.1:8017) and sign in as `platform-owner`. Pull the shared public catalogs from the platform's Threat Library/Data management page before creating a customer assessment and generating a hunt plan.

## Later sessions

From the repository folder, activate the environment and restore the same settings and key before starting Uvicorn:

```powershell
.\.venv\Scripts\Activate.ps1
$env:THV_DATA_DIR = "$PWD\data"
$env:THV_DATA_ENCRYPTION_KEY = (Get-Content -Raw -LiteralPath ".huntvision-dev-key").Trim()
$env:THV_ALLOWED_HOSTS = "127.0.0.1,localhost"
$env:THV_SECURE_COOKIE = "false"
python -m uvicorn app.main:app --reload --host 127.0.0.1 --port 8017
```

For image and PDF diagram OCR, install Tesseract OCR and make `tesseract.exe` available on `PATH`. draw.io XML uploads do not require OCR. Use HTTPS and set `THV_SECURE_COOKIE=true` for a hosted deployment; follow the [deployment guide](../deploy/README.md).
