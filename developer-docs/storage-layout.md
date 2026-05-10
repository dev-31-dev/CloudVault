# Storage Layout

## Purpose
Defines the physical layout of files on both the local disk cache and the Backblaze B2 cloud storage bucket.

## Directory Structure (V3 Chunked)

The V3 storage architecture moves away from single-blob files and adopts a folder-per-file approach. 

### Backblaze B2 Structure
In the B2 bucket, files are organized by user, then by their virtual folder, and finally by the file's unique ID (`stored_name`).

```text
{B2_BUCKET_NAME}/
├── {username}/
│   └── encrypted/
│       └── {folder_name}/ (optional)
│           └── {stored_name}/
│               ├── manifest.e
│               └── chunks/
│                   ├── 000000.e
│                   ├── 000001.e
│                   ├── 000002.e
│                   └── ...
```

- **`manifest.e`**: The JSON metadata file containing chunk counts and plaintext sizes, encrypted with the File Key.
- **`chunks/0000XX.e`**: The actual encrypted 4MB payload blocks.

### Local Disk Cache
The server maintains a local cache to reduce egress costs. The structure mirrors B2.

```text
local_data/
├── cache/
│   ├── {stored_name}_preview.mp4.e
│   ├── {stored_name}_strip.jpg.e
│   └── {stored_name}_thumb.jpg.e
└── users/
    └── {username}/
        ├── encrypted/
        │   └── {folder_name}/
        │       └── {stored_name}/
        │           ├── manifest.e
        │           └── chunks/...
        └── decrypted/
            └── (Temporary working directories for FFmpeg, wiped on logout)
```

## Immutable Storage Identity
Once a chunk is uploaded and the manifest is written, that `stored_name` prefix is treated as immutable. 
- If a file is modified or overwritten in the UI, a *new* `stored_name` is generated, a new upload session is created, and the database record is updated.
- The old objects are then deleted. This prevents race conditions where a user downloads a file while it is being partially overwritten.

## File Deletion Lifecycle
When a user deletes a file:

```mermaid
sequenceDiagram
    participant User
    participant App
    participant DB
    participant B2
    
    User->>App: POST /delete (filename)
    App->>DB: Delete record from files table
    App->>B2: List objects with prefix {username}/encrypted/{folder}/{stored_name}/
    App->>B2: Delete all found objects (manifest.e + chunks)
    App->>App: Delete local cache folders
    App-->>User: Success
```
