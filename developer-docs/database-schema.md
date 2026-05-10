# Database Schema

## Purpose
The database (Supabase/PostgreSQL) is the source of truth for all metadata, relationships, and cryptographic wrapping keys. It does not store actual file bytes.

## Core Tables

### `users`
Stores user identities and their RSA keypairs.
- `username` (PK, text): Unique identifier.
- `password` (text): Bcrypt hash of the login password.
- `public_key` (text): Plaintext RSA public key (PEM format).
- `encrypted_private_key` (text): RSA private key encrypted via AES-GCM (scrypt derived key).
- `private_key_salt` (text): Optional salt/passphrase identifier.
- `created_at` (timestamp): Registration date.

### `files`
Tracks every uploaded file and its layout in storage.
- `id` (PK, uuid): Unique file identifier.
- `username` (FK, text): Owner of the file.
- `original_name` (text): The true filename (e.g., `video.mp4`).
- `stored_name` (text): The UUID-based filename used in storage.
- `folder` (text): Virtual folder path (e.g., `work/videos`).
- `encrypted_key` (text): The 32-byte AES File Key, wrapped by the user's RSA Public Key (Base64 encoded).
- `manifest_key` (text): The B2 storage key for the `manifest.e` file (V3 chunked architecture).
- `size` (bigint): Total plaintext size in bytes.
- `created_at` (timestamp): Upload date.

### `shares`
Manages public, secure sharing links.
- `share_token` (PK, text): The public ID of the share link (in URL).
- `username` (FK, text): The user who created the share.
- `filename` (text): Reference to the file being shared.
- `folder` (text): Reference to the file's folder.
- `encrypted_share_key` (text): The 32-byte AES File Key, wrapped using a key derived from `share_token` and the ephemeral `share_secret`.
- `created_at` (timestamp): Date share was generated.

## Architectural Notes
- The V3 architecture relies heavily on `manifest_key`. If `manifest_key` is null, the system might treat it as a legacy V2 blob file (which is deprecated).
- The `folder` column acts as a virtual directory. There is no `folders` table; folders exist simply because files declare they belong in them.
