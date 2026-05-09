# Architecture Notes

SecureVault is a cloud-native file vault designed for high-security storage with End-to-End Encryption (E2EE) properties. It uses **Supabase** as its primary metadata engine and **Backblaze B2** for binary object storage.

## Layout

- `app/controllers/`: Flask route handlers. registers routes for auth/admin, dashboard, file operations, and public shares.
- `app/models/`: Data-access layer for users, files, wrapped file keys, and share links, interacting directly with Supabase.
- `app/services/`: Business logic and integrations: encryption (Scrypt/AES-GCM), storage/B2 helpers, and preview handling.
- `templates/`: Jinja pages for login, dashboard, admin, and shared views.
- `run.py`: The entrypoint that starts the Flask application and background sync.

## Performance: Metadata Caching

To ensure the dashboard loads instantly, SecureVault uses a **Metadata Caching** strategy:
1.  **Source of Truth**: Supabase stores all metadata (filenames, sizes, folders, and encryption keys).
2.  **Dashboard Listing**: The dashboard fetches file lists from Supabase in milliseconds, rather than querying the cloud storage API (Backblaze B2), which can take several hundred milliseconds.
3.  **Preview Mapping**: The `files` table includes a `preview_ext` column. This allows the browser to request the correct thumbnail from the cache/cloud immediately without the server having to "guess" or check B2 for variants.

## Request Flow

1.  **Upload**:
    -   Browser generates a small preview (thumbnail/strip) using Canvas.
    -   File is encrypted with a random AES-GCM key.
    -   Encrypted file and preview are uploaded to B2.
    -   Metadata and the wrapped AES key (wrapped with the user's RSA public key) are saved to Supabase.
2.  **Dashboard**:
    -   Flask queries Supabase for files in the current folder.
    -   UI renders immediately. Previews load asynchronously from the `/cache/` route.
3.  **View/Download**:
    -   Flask fetches the encrypted object from B2.
    -   Flask unwraps the AES key using the user's session-stored private key.
    -   File is decrypted and served to the user.

## Security Model

- **Encryption at Rest**: All files are AES-GCM encrypted before storage.
- **Key Wrapping**: Per-file keys are wrapped using RSA-2048. The user's private key is itself encrypted with their password using **Scrypt**.
- **Privacy**: The server handles decryption during an active session. For public shares, the key is wrapped with a random link secret.

## Storage Model

- **Local Storage**: `DATA_DIR/users/<username>/encrypted` is used for ephemeral local storage.
- **Cloud Storage**: Backblaze B2 stores all `.e` (encrypted) objects.
- **Database**: Supabase handles all persistent state.
