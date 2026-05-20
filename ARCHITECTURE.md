# CloudVault Architecture

CloudVault has two storage backends behind one FastAPI app. The `LOCAL_MODE` environment variable is the mode boundary.

```mermaid
flowchart TD
    Browser[Browser]
    App[FastAPI App]
    Session[Session Cookie]

    subgraph Shared
        Auth[Auth Routers]
        Files[File/View Routers]
        Crypto[AES-GCM + RSA Key Wrapping]
        Templates[Jinja Templates]
    end

    subgraph LocalMode["LOCAL_MODE=true"]
        OfflineModels[app/offline/models SQLite]
        OfflineServices[app/offline/services Local Disk]
        OfflineStorage[app/offline/routers Local Presigned PUT/GET]
        OfflineTemplates[templates/offline Overrides]
        SQLite[(SQLite DB)]
        LocalDisk[(DATA_DIR encrypted chunks/cache)]
    end

    subgraph OnlineMode["LOCAL_MODE=false"]
        OnlineModels[app/models Supabase]
        OnlineServices[app/services B2]
        Supabase[(Supabase)]
        B2[(Backblaze B2)]
        OnlineTemplates[templates Default UI]
    end

    Browser <--> App
    App <--> Session
    App --> Auth
    App --> Files
    App --> Crypto
    Templates --> OfflineTemplates
    Templates --> OnlineTemplates

    App -->|LOCAL_MODE=true| OfflineModels
    App -->|LOCAL_MODE=true| OfflineServices
    Browser -->|local PUT/GET| OfflineStorage
    OfflineModels --> SQLite
    OfflineServices --> LocalDisk
    OfflineStorage --> LocalDisk

    App -->|LOCAL_MODE=false| OnlineModels
    App -->|LOCAL_MODE=false| OnlineServices
    Browser -->|presigned PUT/GET| B2
    OnlineModels --> Supabase
    OnlineServices --> B2
```

## Mode Boundary

`LOCAL_MODE=true` keeps local/offline logic separate:

- SQLite schema and access: `app/offline/database.py`, `app/offline/models/`
- Local disk storage and previews: `app/offline/services/`
- Local presigned-style storage endpoints: `app/offline/routers/storage.py`
- Offline UI overrides: `templates/offline/`
- Sharing is disabled and hidden in local mode.

`LOCAL_MODE=false` uses:

- Supabase models in `app/models/`
- B2 storage services in `app/services/`
- Default templates in `templates/`
- Online share-link features.

## Encryption Lifecycle

1. On registration, each user receives an RSA keypair.
2. The private key is protected by the user password.
3. Each file upload gets a random 32-byte file key.
4. Chunks are encrypted with AES-GCM.
5. A small encrypted `manifest.e` records plaintext size, chunk size, and chunk count.
6. The file key is wrapped for the owner and stored in the active metadata backend.
7. Viewing/downloading unwraps the file key after session validation and streams decrypted ranges.

## Local Upload Flow

```text
Browser -> FastAPI /api/upload/init
Browser -> app/offline/routers/storage.py PUT encrypted chunks
Browser -> app/offline/routers/storage.py PUT manifest.e
Browser -> FastAPI /api/upload/complete
FastAPI -> SQLite metadata + wrapped file key
```

## Online Upload Flow

```text
Browser -> FastAPI /api/upload/init
Browser -> Backblaze B2 presigned PUT encrypted chunks
Browser -> Backblaze B2 presigned PUT manifest.e
Browser -> FastAPI /api/upload/complete
FastAPI -> Supabase metadata + wrapped file key
```

## Storage Layout

Local mode stores data under `DATA_DIR`:

```text
DATA_DIR/
  cloudvault_offline.db
  users/
    {username}/encrypted/{folder}/{stored_name}/
      manifest.e
      chunks/000000.e
  cache/
    {stored_name}_thumb.jpg.e
    {stored_name}_strip.jpg.e
```

Online mode mirrors the encrypted object keys in B2:

```text
{username}/encrypted/{folder}/{stored_name}/manifest.e
{username}/encrypted/{folder}/{stored_name}/chunks/000000.e
cache/{stored_name}_thumb.jpg.e
```

## Runtime Notes

- Blocking crypto, SQLite, Supabase, and B2 calls are run through `run_sync`.
- Preview cache cleanup runs after successful user login and removes orphan preview files.
- Docker compose defaults to local mode and persists `DATA_DIR` through `./local_data`.
