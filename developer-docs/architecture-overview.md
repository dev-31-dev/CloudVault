# Architecture Overview

## Introduction
CloudVault is a secure, Zero-Knowledge file storage and streaming platform built on an asynchronous ASGI architecture using FastAPI. It is designed to handle large-scale file operations, robust end-to-end encryption (E2EE), and real-time chunked video streaming without compromising user privacy.

## Data Movement Architecture
Data moves through the system in a highly orchestrated pipeline:

1. **Frontend**: Users interact with a responsive UI. Uploads and downloads are initiated via standard HTTP multipart/form-data or chunked streams.
2. **Backend (FastAPI)**: The server acts as a facilitator. It handles authentication, validates sessions, and manages the orchestration of encryption and storage. Because of the heavy CPU-bound nature of encryption, blocking operations are offloaded to a thread pool via `run_sync` to keep the async event loop non-blocking.
3. **Encryption Layer**: Data is chunked (default 4MB) and encrypted using AES-GCM. The symmetric file key is wrapped using the user's RSA public key.
4. **Storage Layer**: 
    - **Metadata**: Stored in a PostgreSQL database (via Supabase) acting as the source of truth for application state.
    - **Blob Storage**: Encrypted chunks and manifests are stored in Backblaze B2, often backed by a local disk cache for fast retrieval and egress cost mitigation.
5. **Retrieval**: When a file is requested, the backend retrieves only the necessary chunks, unwraps the file key using the user's RSA private key, decrypts the chunks in memory, and streams the plaintext to the frontend.

## Core Concepts

### Chunked Encryption Architecture (V3)
Instead of encrypting entire files as single blobs (which requires loading the whole file into memory and prevents seeking during playback), files are split into distinct, manageable blocks (default 4MB `plain_chunk_size`). Each block is encrypted independently using AES-GCM and stored as a distinct file (e.g., `000000.e`, `000001.e`).

### Manifest Structure
Every uploaded file has a `manifest.e` (encrypted). It contains JSON metadata about the chunked file, conforming to schema version 1:
- `v`: Schema version.
- `scheme`: Encryption scheme (e.g., `chunked_aes_gcm_v1`).
- `plaintext_size`: The exact original byte size of the file.
- `plain_chunk_size`: The size of each chunk before encryption.
- `chunk_count`: Total number of chunks.

### Selective Chunk Decryption & HTTP Range Handling
Because of the chunked layout, when a client (like an HTML5 video player) requests a specific byte range (HTTP `Range: bytes=start-end`), the backend calculates exactly which chunks contain those bytes. It only fetches and decrypts those specific chunks, enabling instant seeking in large media files without downloading the entire file.

### Immutable Storage Identity
Once uploaded, chunks in B2 are treated as immutable. If a file is modified, a new upload session is created. This prevents race conditions and corruption.

## Dependency Graph & Module Interactions

```mermaid
graph TD
    Routers[Routers: auth.py, files.py, dashboard.py, shares.py]
    Services[Services: chunked_storage.py, crypto.py, file_ops.py, misc.py, storage.py, previews.py]
    Models[Models: users.py, files.py, shares.py]
    Core[Core: security.py, dependencies.py]
    
    Routers --> Core
    Routers --> Services
    Routers --> Models
    Services --> Models
    Services --> Core
```

## Tightly Coupled Areas & Architectural Risks
- **`chunked_storage.py` and B2 Client**: The upload session management is tightly coupled to the AWS S3/B2 client (`config.s3_client`). Retries and error handling assume specific B2 behaviors.
- **Crypto and File Ops**: Encryption lifecycle involves multiple steps (key generation, RSA wrapping, AES chunks). Any failure mid-upload requires careful cleanup (abort sessions) to avoid orphaned chunks.
- **Legacy Components Note**: Older versions used a background worker for syncing files to B2. In the V3 architecture, uploads are synchronous and request-bound. Any remaining daemon threads or background sync tasks from V2 are obsolete and should be purged.
