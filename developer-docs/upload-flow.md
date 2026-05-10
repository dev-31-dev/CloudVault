# Upload Flow (Chunked V3)

## Purpose
The upload pipeline processes large files directly from the user's browser, chunks them, encrypts them symmetrically, and stores them securely in Backblaze B2, generating a cryptographic manifest.

## Involved Files
- `app/routers/dashboard.py` (Upload endpoint)
- `app/services/chunked_storage.py`
- `app/services/crypto.py`
- `app/models/files.py`

## Step-by-Step Execution Flow

1. **Initialization**: Client submits a file. The server extracts the session `username` and `password`.
2. **Key Generation**: A random 32-byte `file_key` is generated.
3. **Session Creation**: `chunked_storage.py -> chunked_upload_session_create` is called to initialize tracking state.
4. **Chunking**: The server reads the incoming file stream in chunks (default 4MB).
5. **Encryption & Upload**:
   - For each chunk, `chunked_upload_session_add_plain_chunk` is called.
   - The chunk is encrypted via AES-GCM using the `file_key`.
   - The encrypted chunk is uploaded to B2 (`upload_bytes_to_b2_with_retries`).
6. **Finalization**: 
   - `chunked_upload_session_finalize` creates the JSON manifest, encrypts it, and uploads it.
7. **Key Wrapping**: The `file_key` is wrapped (encrypted) using the user's RSA public key (`encrypt_file_key_for_user`).
8. **Metadata Storage**: The file's metadata, wrapped key, and `manifest_key` are saved to the Supabase database.

## Diagram

```mermaid
sequenceDiagram
    participant Client
    participant Router
    participant Storage as Chunked Storage
    participant Crypto
    participant B2 as Backblaze B2
    participant DB as Supabase
    
    Client->>Router: POST /upload (File Stream)
    Router->>Crypto: Generate random file_key
    Router->>Storage: chunked_upload_session_create()
    
    loop Every 4MB
        Router->>Storage: chunked_upload_session_add_plain_chunk(data)
        Storage->>Crypto: AES-GCM Encrypt Chunk
        Storage->>B2: Upload chunk (00000X.e)
    end
    
    Router->>Storage: chunked_upload_session_finalize()
    Storage->>B2: Upload manifest.e
    Storage-->>Router: manifest_key, total_size
    
    Router->>Crypto: encrypt_file_key_for_user(file_key, user_pub_key)
    Crypto-->>Router: wrapped_key
    
    Router->>DB: Save file record (wrapped_key, manifest_key, etc.)
    Router->>Client: 200 OK Redirect
```

## Potential Pitfalls
- **Network Interruptions**: If the upload is interrupted midway, orphan chunks will remain in B2. The server must explicitly call `chunked_upload_session_abort` upon catching an exception to clean up the B2 prefix.
- **Memory Consumption**: Reading massive files into memory at once is fatal. The router must iterate over the SpooledTemporaryFile or incoming request stream chunk by chunk.
