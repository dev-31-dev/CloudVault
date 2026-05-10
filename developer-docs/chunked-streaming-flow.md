# Chunked Streaming Flow

## Purpose
Enables seeking and playback of large encrypted media files directly in the browser without requiring the server or client to download and decrypt the entire file upfront.

## Involved Files
- `app/routers/files.py` (`view_file` endpoint)
- `app/services/chunked_storage.py` (`iter_plaintext_chunks_streaming`, `prepare_chunked_byte_stream`)
- `app/services/misc.py` (File Key decryption)

## Step-by-Step Execution Flow

1. **Request Reception**: Client (e.g., HTML5 `<video>`) requests a file, often sending an HTTP `Range: bytes=start-end` header.
2. **Authentication & Keys**: The router validates the session, retrieves the file's metadata from the DB, and unwraps the file key using the user's RSA private key.
3. **Manifest Loading**: The encrypted `manifest.e` is fetched from B2/Disk and decrypted. It provides the `plaintext_size` and `plain_chunk_size` (usually 4MB).
4. **Range Math**: `prepare_chunked_byte_stream` calculates:
   - Which specific chunks hold the requested bytes. 
   - `start_chunk = requested_byte_start // plain_chunk_size`
   - `end_chunk = requested_byte_end // plain_chunk_size`
5. **Streaming Yield**:
   - The generator `iter_plaintext_chunks_streaming` loops from `start_chunk` to `end_chunk`.
   - For each chunk index, it fetches `000XXX.e` from B2.
   - It decrypts the chunk using AES-GCM and the file key.
   - It slices out only the exact byte subset requested by the client from that chunk.
   - It yields the bytes to the FastAPI StreamingResponse.

## Diagram

```mermaid
sequenceDiagram
    participant Client
    participant Router
    participant Storage as Chunked Storage
    participant B2
    
    Client->>Router: GET /view/... (Range: bytes=5000000-8000000)
    Router->>Storage: load_manifest()
    Storage->>B2: GET manifest.e
    B2-->>Storage: Encrypted Manifest
    Storage-->>Router: Decrypted JSON (chunk_size=4MB)
    
    Router->>Storage: prepare_chunked_byte_stream(5000000-8000000)
    Storage->>Storage: Calc: chunk 1 and chunk 2 needed
    
    Storage->>B2: GET /chunks/000001.e
    B2-->>Storage: Encrypted Chunk
    Storage->>Storage: Decrypt AES-GCM
    Storage-->>Client: Yield bytes (slice of Chunk 1)
    
    Storage->>B2: GET /chunks/000002.e
    B2-->>Storage: Encrypted Chunk
    Storage->>Storage: Decrypt AES-GCM
    Storage-->>Client: Yield bytes (slice of Chunk 2)
```

## Potential Pitfalls
- **High Concurrency Egress**: Multiple users seeking through videos rapidly can cause heavy egress from B2. A local caching layer (Disk) is highly recommended to mitigate B2 API and download costs.
- **Client Cache**: The streaming response must include `Accept-Ranges: bytes`, `Content-Length`, and correct HTTP status codes (`206 Partial Content`) or browsers will reject the stream.
