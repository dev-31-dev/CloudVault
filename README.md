# Secure Vault

A small Flask web app for storing files locally in encrypted form. Users can register, upload files, organize them into folders, preview common media formats, and download files after login.

## Features

- User registration and login
- AES-GCM file encryption at rest
- Folder creation, moving, deleting, and batch delete
- Browser-generated image/video previews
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
