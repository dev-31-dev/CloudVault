# Architecture Notes

This document explains the repository layout, function responsibilities, data flow, and security model for Secure Vault.

## File Overview

### `app.py`

Flask route layer. It handles HTTP requests, sessions, rendering templates, uploads, downloads, file viewing, admin actions, logout cleanup, and preview serving.

Functions:

- `is_admin()`: Checks whether the current session belongs to the configured admin user.
- `admin_panel()`: Shows the admin user-management page.
- `admin_shutdown()`: Attempts a graceful shutdown when running with Werkzeug.
- `admin_force_shutdown()`: Immediately exits the server process for admin users.
- `admin_remove_user()`: Removes a user from local storage and Supabase when configured.
- `register_user()`: Creates a user, stores a password hash, and prepares that user's folders.
- `login_user()`: Authenticates admin or normal users, unlocks user E2EE key material, and runs temporary-file cleanup.
- `save_client_preview(index, hashed_name)`: Accepts a browser-generated preview, encrypts it, stores it locally, and uploads it to object storage when configured.
- `dashboard()`: Lists folders/files, handles uploads, encrypts uploaded files and browser-generated previews, optionally uploads encrypted objects to storage, and renders the dashboard.
- `move_file()`: Moves one encrypted file between folders.
- `delete_folder()`: Deletes a folder and removes matching SQLite file metadata.
- `download_file()`: Loads encrypted bytes locally or from object storage, decrypts them, and returns a download response.
- `view_file()`: Loads encrypted bytes locally or from object storage, decrypts them, and serves media inline with range-response support.
- `delete_file()`: Deletes one selected file.
- `delete_multiple()`: Deletes selected files in one request.
- `move_files_batch()`: Moves multiple selected files between folders.
- `logout()`: Clears decrypted temporary files and removes the session.
- `serve_cached_preview()`: Serves encrypted preview thumbnails/video strips after decrypting preview cache bytes.

### `config.py`

Application configuration and external-service setup.

Responsibilities:

- Loads `.env` locally through `python-dotenv`.
- Reads `SECRET_KEY`, `ADMIN_USER`, `ADMIN_PASSWORD`, and `DATA_DIR`.
- Creates the Flask app instance.
- Creates local data/cache directories.
- Creates a Supabase client only when Supabase env vars exist.
- Creates an S3-compatible Backblaze B2 client only when B2 env vars exist.

### `db.py`

SQLite data-access layer for local metadata. It owns tables for users, files, wrapped file keys, share links, and share events. These tables are shaped to map cleanly to Supabase later.

Tables:

- `users`: usernames, password hashes, roles, public keys, and encrypted private keys.
- `files`: owner, stored filename, original filename, folder, size, storage paths, and encryption version.
- `file_keys`: per-user wrapped file keys for owner and shared access.
- `share_links`: future public-link metadata, including expiry and view/download limits.
- `share_events`: future audit rows for share activity.

### `utils.py`

Shared helpers for storage, encryption, file metadata, previews, and cloud object operations.

Functions:

- `b2_download_bytes(b2_key)`: Downloads encrypted object bytes from B2/S3-compatible storage.
- `b2_delete_object(b2_key)`: Deletes an encrypted object from B2/S3-compatible storage.
- `load_users()`: Loads users from SQLite and mirrors Supabase users into SQLite when configured.
- `save_users(users)`: Upserts user password hashes into SQLite.
- `derive_key(username, password)`: Derives a 32-byte AES key from the username and password using scrypt.
- `encrypt_file(input_path, key, output_path, chunk_size)`: Encrypts a file with AES-GCM and writes `nonce + ciphertext + tag`.
- `decrypt_file(input_path, key, output_path, chunk_size)`: Decrypts a file encrypted by `encrypt_file`.
- `ensure_user_e2ee_keys(username, password)`: Creates RSA key material for a user when missing.
- `get_file_key_for_current_user(username, password, stored_name, folder)`: Unwraps the per-file AES key for the logged-in user.
- `save_e2ee_file_record(...)`: Stores file metadata and the owner's wrapped file key in SQLite.
- `cleanup_partial_encryptions(username, users_dir)`: Removes incomplete `.partial` encrypted files.
- `verify_and_cleanup_on_login(username, key, users_dir)`: Deletes leftover decrypted files when matching encrypted files already exist.
- `move_files_helper(username, files_list, current_folder, target_folder)`: Moves encrypted/decrypted file paths and updates SQLite file metadata.
- `delete_files_helper(username, files_list, current_folder)`: Deletes encrypted files locally and remotely, removes SQLite file metadata, and clears preview cache.
- `get_user_path(username, filetype, folder)`: Builds a path inside a user's encrypted or decrypted folder.
- `get_file_hash(username, original_filename)`: Creates a stable short hash used as the stored filename.
- `get_file_extension(filename)`: Extracts a filename extension.
- `decrypt_bytes(enc_data, key)`: Decrypts encrypted bytes in memory.
- `get_file_info_from_encrypted(username, enc_dir)`: Lists encrypted files from local disk and B2, using SQLite for original filenames.
- `sort_files(files_info, sort_by)`: Sorts dashboard file metadata.
- `format_file_size(size_bytes)`: Formats byte counts for display.
- `upload_cache_to_b2(cache_filename)`: Uploads encrypted preview cache files to object storage.
- `download_cache_from_b2(cache_filename)`: Downloads encrypted preview cache files from object storage.
- `get_folder_stats(username, enc_dir)`: Calculates file count and total encrypted size.

### Templates

- `templates/login.html`: Login page.
- `templates/register.html`: Registration page.
- `templates/dashboard.html`: Authenticated file manager UI.
- `templates/admin_panel.html`: Admin user-management UI.

### Docker and Environment Files

- `Dockerfile`: Builds the Flask app image and runs it with Gunicorn.
- `docker-compose.yml`: Runs the app on port `5000` with `./local_data` mounted as persistent storage.
- `.env.example`: Safe template for required and optional environment variables.
- `.gitignore`: Prevents secrets, runtime data, cache files, virtual environments, and generated files from being committed.
- `.dockerignore`: Prevents secrets and local runtime files from being copied into Docker images.
- `requirements.txt`: Python dependency list.

## Data Flow

### Registration

1. User submits username and password.
2. `register_user()` hashes the password with Werkzeug.
3. User metadata and E2EE key material are saved in SQLite.
4. User metadata is also inserted into Supabase when configured.
5. User folders are created under `DATA_DIR/users/<username>/`.

### Login

1. User submits username and password.
2. Password hash is verified.
3. The user's encrypted private key can be unlocked with the submitted password.
4. The password is stored in the Flask session so wrapped file keys can be opened during the session.
5. Cleanup helpers run.
6. The dashboard opens without downloading originals for preview generation.

### Upload

1. Browser creates small previews before upload: image thumbnails for photos and contact sheets for videos.
2. Browser uploads the original files and preview blobs to `dashboard()` in one request.
3. Each original filename is converted to a hashed stored filename.
4. The uploaded original file is briefly saved in the user's decrypted folder.
5. A random 32-byte file key is generated.
6. `encrypt_file()` encrypts the original into the encrypted folder using that per-file key.
7. The plaintext original temporary file is deleted.
8. SQLite stores the file metadata and the owner's wrapped file key.
9. `save_client_preview()` encrypts each browser-generated preview into the cache folder.
10. If B2/S3-compatible storage is configured, encrypted originals and encrypted previews are uploaded.

### View or Download

1. The app checks for the encrypted file locally.
2. If missing locally and object storage is configured, it downloads encrypted bytes from the bucket and caches them locally.
3. The server unwraps that file's AES key using the user's encrypted private key and session password.
4. The server decrypts the file in memory.
5. `download_file()` returns it as an attachment, or `view_file()` serves it inline.

Important performance note: dashboard previews use the small encrypted preview objects. Full videos are still decrypted as whole files in server memory when opened, so large remote videos can still be slow the first time. After the original is fetched once from cloud storage, the encrypted original is cached locally.

### Delete

1. The route receives one file, multiple files, or a folder name.
2. Local encrypted files are removed.
3. Remote encrypted objects are removed when object storage is configured.
4. SQLite file metadata and preview cache entries are cleaned.

## Security Model

### What Is Protected

- Files are encrypted before upload to the bucket.
- Object storage receives encrypted `.e` files, not plaintext originals.
- AES-GCM provides confidentiality and tamper detection for file contents.
- User passwords are stored as hashes, not plaintext, in the user database.
- `.env` and local runtime data are ignored by git.

### E2EE Caveat

The metadata model now uses per-file AES keys wrapped by user public/private key pairs, which is the right shape for E2EE sharing. Encryption and decryption still happen on the Flask server during an active session, so the server can see plaintext while serving a logged-in user. Browser-side WebCrypto would be needed for strict zero-knowledge E2EE.

## Low-Cost Improvements

- Use Cloudflare R2 for object storage when egress cost matters.
- Keep encrypted files local after first download to avoid repeated bucket reads.
- Encrypt preview cache with per-user preview keys instead of one fixed cache key.
- Move encryption/decryption to browser-side WebCrypto for strict zero-knowledge E2EE.
- Replace fixed preview-cache encryption with per-user preview keys.
- Encrypt original filename metadata.
- Add CSRF protection for forms.
- Add file size limits and upload validation.
- Remove or disable admin shutdown routes for any hosted demo.
- Add tests for upload, download, delete, and key failure cases.
- Add a lightweight CI workflow that runs syntax checks and tests on every push.
