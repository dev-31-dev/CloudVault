# Architecture Notes

Secure Vault is split into a small MVC-style Flask app. `run.py` is the entrypoint, `config.py` owns configuration and external clients, and the `app/` package contains the application code.

## Layout

- `app/controllers/`: Flask route handlers. These modules register routes for auth/admin, dashboard/cloud actions, file operations, and public shares.
- `app/models/`: SQLite data-access layer for users, files, wrapped file keys, share links, share events, and transfer events.
- `app/services/`: Business logic and integrations: encryption, file operations, storage/B2 helpers, preview handling, startup sync, quotas, and cleanup.
- `templates/`: Jinja pages for login, registration, dashboard, admin, and shared file views.
- `run.py`: Initializes SQLite, syncs optional Supabase metadata, starts optional B2 background sync, and exposes the Flask `app` for Gunicorn.

## Request Flow

Registration and login are handled in `app/controllers/auth.py`. User rows and encrypted private keys are stored through `app/models/users.py`, while E2EE key generation and unlocking live in `app/services/crypto.py`.

Dashboard uploads are handled in `app/controllers/dashboard.py`. Each upload is encrypted with a random per-file AES key, uploaded to B2 when configured, then recorded through `save_e2ee_file_record()` in `app/services/misc.py`. Browser-generated previews are handled by `app/services/previews.py`.

File view/download/delete/move routes live in `app/controllers/files.py`. Shared behavior such as filename hashing, MIME detection, folder moves, deletes, and dashboard file listing lives in `app/services/file_ops.py`. Encrypted object loading and B2 helpers live in `app/services/storage.py`.

Public share routes live in `app/controllers/shares.py`. Share metadata is stored in `app/models/shares.py`, and shared file keys are wrapped with link secrets through `app/services/crypto.py`.

## Storage Model

Local encrypted files are stored under `DATA_DIR/users/<username>/encrypted`. SQLite metadata is stored at `DATA_DIR/vault.db`. Optional B2 storage receives encrypted `.e` objects only. Optional Supabase sync mirrors users, file metadata, wrapped file keys, and share links; run `supabase_schema.sql` before enabling it.

## Supabase Metadata Sync

Supabase is an optional remote metadata mirror. It is useful on Render because the local filesystem can be ephemeral across deploys and instances. The Flask server still keeps SQLite as its local working database, then syncs metadata from Supabase at startup and writes changes back during normal actions.

Required Supabase tables:

- `public.users`: username, password hash, role, public key, encrypted private key, and timestamps. The key columns are required so the same account can decrypt files from another device or Render instance.
- `public.files`: owner, stored filename, original filename, folder, encrypted size, MIME/extension metadata, local encrypted path, B2 object key, encryption version, and timestamps.
- `public.file_keys_sync`: per-file wrapped AES keys keyed by owner, folder, stored filename, and username.
- `public.share_links_sync`: public share-link metadata, link secret wrapping, expiry, counters, and revoke state.

Run `supabase_schema.sql` in the Supabase SQL editor to create or migrate those tables. The README includes the same SQL inline for easy copy-paste. The application expects `SUPABASE_URL` and `SUPABASE_KEY` to be server-side environment variables only; do not expose that key in frontend code.

Startup behavior:

1. `run.py` calls `init_db()` to ensure local SQLite tables exist.
2. `load_database_from_supabase()` mirrors `public.files`, `public.file_keys_sync`, and optional `public.share_links_sync` into SQLite.
3. `load_users()` mirrors `public.users` into SQLite when auth routes need the user list.
4. Normal user, upload, move, delete, and share actions upsert or update the matching Supabase rows.

If `share_links_sync` is absent, startup logs a warning and continues. Missing `users`, `files`, or `file_keys_sync` will prevent full cross-device metadata sync, so those should be created before enabling Supabase in production.

## Security Notes

Files are encrypted with AES-GCM before being stored locally or in B2. Per-file AES keys are wrapped with each user's RSA public key, and private keys are encrypted with the user password. Decryption still happens on the Flask server during an authenticated session, so this is not strict browser-side zero-knowledge E2EE.
