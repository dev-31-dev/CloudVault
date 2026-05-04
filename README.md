# Secure Vault

A small Flask web app for storing files locally in encrypted form. Users can register, upload files, organize them into folders, preview common media formats, and download files after login.

## Features

- User registration and login
- AES-GCM file encryption at rest
- SQLite local database with tables compatible with the planned Supabase structure
- E2EE-style per-file encryption keys wrapped by each user's public/private key pair
- Public share links with manually set expiry, visit limits, download analytics, and manual revoke
- Folder creation, moving, deleting, and batch delete
- Browser-generated image/video previews
- Per-user storage usage limits and admin usage dashboard
- Optional Supabase user sync
- Optional Backblaze B2/S3-compatible storage
- Docker setup for consistent local runs

For a deeper walkthrough of files, functions, data flow, and security tradeoffs, see [ARCHITECTURE.md](ARCHITECTURE.md).

## Tech Stack

- Python 3.10
- Flask
- PyCryptodome
- Docker and Docker Compose

## Run With Docker

1. Build and run:

   ```bash
   docker compose up --build
   ```

2. Open `http://localhost:5000`.

The app works without a `.env` file by using local JSON user storage and local encrypted file storage.

Create a `.env` file only when you want custom local secrets, a custom data folder, or optional cloud integrations:

   ```bash
   cp .env.example .env
   ```

If you create `.env`, update it with a strong `SECRET_KEY` and admin password. Supabase and Backblaze B2 values are optional and are only needed for cloud user sync or cloud object storage.

Uploaded and encrypted files are stored in `./local_data`, which is intentionally ignored by git.
Local app metadata is stored in `./local_data/vault.db`. Fresh installs use SQLite only for users, file metadata, keys, and sharing records.

Share links are access-by-possession public links. The database stores the file key wrapped with a random link secret, and the generated URL contains the secret as a query parameter. Opening the single public link counts as one visit and immediately renders supported previews; clicking its download button counts as a download for analytics. Anyone with the full URL can access the file until the link expires, reaches its visit limit, or is revoked.

When Backblaze B2/S3-compatible storage is connected, the dashboard and admin panel show bucket egress observed by this app for the current UTC day. Egress is recorded when an encrypted file has to be fetched from the bucket for a view or download.

## Run Locally

```bash
python -m venv .venv
.venv\Scripts\activate
pip install -r requirements.txt
python app.py
```

The app will run on `http://localhost:5000`.

## Environment Variables

Recommended for safe deployments:

- `SECRET_KEY`: Flask session signing key
- `ADMIN_USER`: admin username
- `ADMIN_PASSWORD`: admin password
- `DATA_DIR`: folder used for encrypted files and app data
- `USER_STORAGE_LIMIT_BYTES`: maximum encrypted storage per user, defaults to 1 GB
- `TOTAL_STORAGE_LIMIT_BYTES`: total storage limit shown to admins, defaults to 10 GB

Optional cloud integrations:

- `SUPABASE_URL`
- `SUPABASE_KEY`
- `B2_ENDPOINT`
- `B2_KEY_ID`
- `B2_APPLICATION_KEY`
- `B2_BUCKET_NAME`

## Security Notes

- Do not commit `.env` or `local_data`.
- Rotate any key that was ever committed or shared publicly.
- Use strong passwords and a long random `SECRET_KEY`.
- This project is suitable as a portfolio/resume project, not as a production-grade file vault without a full security review.
