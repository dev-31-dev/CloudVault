# Project Structure

The CloudVault project is structured as a standard modern FastAPI application, dividing responsibilities into distinct modules.

## Directory Layout

```text
c:\Users\HP\Desktop\Server\
├── app/
│   ├── core/           # Core configuration, dependencies, and security
│   ├── models/         # Database interaction layers (Supabase)
│   ├── routers/        # FastAPI route definitions (Controllers)
│   └── services/       # Business logic, encryption, storage, processing
├── local_data/         # Local encrypted storage and cache (managed by config)
├── static/             # Static assets (CSS, JS, Fonts)
├── templates/          # Jinja2 HTML templates
├── .env                # Environment variables
├── config.py           # Global configuration and client initializations
├── run.py              # Application entrypoint (Uvicorn)
└── supabase_schema.sql # Database schema definition
```

## Major Service Files and Responsibilities

### `app/services/chunked_storage.py`
The heart of the V3 chunked upload and streaming pipeline. Handles:
- Creating chunked upload sessions.
- Encrypting and uploading chunks to B2 with retries.
- Finalizing uploads and writing manifests.
- Resolving byte ranges to chunks and decrypting on-the-fly for streaming.

### `app/services/crypto.py`
Handles all cryptographic operations:
- Generating RSA keypairs.
- Scrypt key derivation from passwords.
- AES-GCM byte encryption/decryption.
- Wrapping and unwrapping file keys using RSA or Share secrets.

### `app/services/storage.py`
Manages broader storage concerns:
- Egress calculation.
- Quota and usage metrics per user and across the bucket.
- General B2 interaction outside of the chunked pipeline.

### `app/services/file_ops.py`
High-level file operations:
- Deleting files (both from DB and storage).
- Moving files between folders.
- MIME type resolution.

### `app/services/previews.py`
Media processing logic:
- Using `ffmpeg` to generate image previews, video strips, and thumbnails from encrypted video files.
- Managing the cache layer for these derived assets.

### `app/services/misc.py`
Utility functions and glue logic, often tying together DB state and decryption requirements (e.g., retrieving a file key with extensive access logging).

## Models (`app/models/`)
These files (`users.py`, `files.py`, `shares.py`) abstract away direct Supabase REST API or SDK calls. They provide clean Python interfaces to query and mutate application state.

## Routers (`app/routers/`)
- `auth.py`: Login, registration, and admin controls.
- `files.py`: Viewing, streaming, downloading, moving, and deleting files.
- `shares.py`: Creating, listing, and accessing public share links.
- `dashboard.py`: Serving the main UI and handling new file uploads.

## Dead/Legacy Components
- **V2 Background Sync**: Any code referencing daemon threads or background background loops for uploading to B2 is obsolete. The system now uses synchronous request-bound uploads directly to B2 (V3).
- **Old Blob Storage**: Logic dealing with single-file `.e` blobs instead of the chunked directory structure is legacy and maintained only for backwards compatibility or should be purged.
