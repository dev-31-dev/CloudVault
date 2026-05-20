# CloudVault

CloudVault is an encrypted file vault built with FastAPI. It supports two intentionally separated modes:

- **Local/offline mode** (`LOCAL_MODE=true`): metadata lives in SQLite and encrypted chunks/previews live on local disk under `DATA_DIR`.
- **Online/cloud mode** (`LOCAL_MODE=false`): metadata uses Supabase and encrypted chunks/previews use Backblaze B2.

The `LOCAL_MODE` flag is treated as the boundary between these modes. Offline models, services, storage routes, and dashboard templates live under separate offline paths so local work does not accidentally depend on cloud services.

## Features

- FastAPI backend with Starlette sessions.
- User registration/login with bcrypt password hashes.
- Per-user RSA keypairs for wrapping file keys.
- AES-GCM encrypted chunk storage with encrypted `manifest.e` metadata.
- Browser-side chunk encryption for direct uploads.
- Server range streaming for viewing/downloading encrypted files.
- Client-generated encrypted previews for image/video uploads.
- Local-mode SQLite database and local encrypted chunk storage.
- Online-mode Supabase metadata and Backblaze B2 object storage.
- Public share links in online mode only. Sharing is disabled and hidden in local mode.
- Offline dashboard template override in `templates/offline/`.

## Project Structure

```text
app/
  core/              shared dependencies, security, template selection
  models/            online Supabase models
  services/          online Supabase/B2 services
  routers/           shared HTTP routes with LOCAL_MODE backend selection
  offline/
    database.py      SQLite database setup
    models/          offline SQLite models
    services/        offline local-disk services
    routers/         offline-only local storage endpoints
templates/
  dashboard.html     online/default dashboard
  offline/           local-mode template overrides
static/              static frontend assets
config.py            environment settings
run.py               ASGI entrypoint
```

## Environment

Copy `.env.example` to `.env` and change secrets before hosting.

Important variables:

- `LOCAL_MODE`: `true` for offline/local disk mode, `false` for Supabase/B2 mode.
- `SECRET_KEY`: Starlette session signing secret. Use a long random value.
- `ADMIN_USER`, `ADMIN_PASSWORD`: admin login.
- `DATA_DIR`: local encrypted data/cache directory. Docker defaults to `/app/Local_Server`.
- `USER_STORAGE_LIMIT_BYTES`, `TOTAL_STORAGE_LIMIT_BYTES`: quota controls.
- `UPLOAD_CHUNK_SIZE_BYTES`: plaintext chunk size. Default `4194304`.
- `PRESIGNED_URL_EXPIRES_SECONDS`: signed local/B2 URL lifetime.
- `BROWSER_UPLOAD_CONCURRENCY`, `BROWSER_PLAYBACK_CONCURRENCY`: browser worker limits.

Online-only variables:

- `SUPABASE_URL`
- `SUPABASE_KEY`
- `B2_ENDPOINT`
- `B2_KEY_ID`
- `B2_APPLICATION_KEY`
- `B2_BUCKET_NAME`
- `B2_REGION`

## Local Mode

Local mode needs no Supabase or Backblaze credentials:

```env
LOCAL_MODE=true
DATA_DIR=/app/Local_Server
```

In local mode:

- SQLite database: `${DATA_DIR}/cloudvault_offline.db`
- encrypted chunks: `${DATA_DIR}/users/{username}/encrypted/...`
- encrypted previews: `${DATA_DIR}/cache/...`
- local upload/playback URLs are served by `app/offline/routers/storage.py`
- share routes are disabled and share UI is removed from the offline dashboard

## Online Mode

Set `LOCAL_MODE=false` and provide Supabase plus Backblaze B2 credentials. Run `supabase_schema.sql` in Supabase before first use.

Browser uploads use this flow:

```text
Browser encrypts chunks -> B2 presigned PUT URLs
Browser uploads encrypted manifest -> B2
Browser finalizes metadata -> FastAPI -> Supabase
```

## Docker

Recommended local/offline run:

```bash
cp .env.example .env
docker compose up -d --build
```

Open `http://localhost:8000`.

Persistent data is stored in `./local_data` on the host via the compose volume.

## Hosting From a Kali/Linux Laptop

For a home laptop, keep Docker in local mode and put Tailscale in front of it. Tailscale is best when only your own devices need access.

Install basics and Docker:

```bash
sudo apt update
sudo apt install -y git curl ca-certificates gnupg openssl docker.io
sudo systemctl enable --now docker
sudo usermod -aG docker $USER
```

If Kali does not provide Docker packages, install Docker from Docker's official Debian repository, then reboot and verify:

```bash
docker --version
docker compose version
```

Install Tailscale:

```bash
curl -fsSL https://tailscale.com/install.sh | sh
sudo tailscale up
tailscale ip -4
```

Create `.env`, set `LOCAL_MODE=true`, a strong `SECRET_KEY`, and a strong `ADMIN_PASSWORD`, then start:

```bash
docker compose up -d --build
```

Access from your own Tailscale devices:

```text
http://<tailscale-ip>:8000
```

Do not port-forward your router for this app. Use Tailscale so only your devices can reach it.

## Development

```bash
python -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
python run.py
```

On Windows PowerShell:

```powershell
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
python run.py
```

## Security Notes

- Never commit `.env`; `.gitignore` excludes it.
- Change `SECRET_KEY` and `ADMIN_PASSWORD` before exposing the app.
- Prefer Tailscale for private-device access instead of raw router port forwarding.
- Keep `LOCAL_MODE=true` for a self-hosted home laptop deployment unless you intentionally want Supabase/B2 cloud mode.
