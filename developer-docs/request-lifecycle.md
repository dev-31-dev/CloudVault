# Request Lifecycle

## Purpose
Details how an incoming HTTP request is routed, processed asynchronously, and how computationally heavy tasks (like encryption) are managed without blocking the FastAPI event loop.

## The FastAPI Asynchronous Model
FastAPI uses an asynchronous event loop (`asyncio`). If a request handler executes a blocking operation (like large file I/O, network requests to B2 via `boto3`, or heavy AES encryption), it halts the entire server, preventing other users from connecting.

CloudVault solves this by strictly separating async web routing from synchronous, CPU-bound processing.

## Step-by-Step Execution Flow

1. **Request Reception**: Uvicorn (the ASGI server) receives the HTTP request and passes it to FastAPI.
2. **Middleware/Session Handling**: The Session middleware intercepts the request. It decrypts the secure cookie using the server's `SECRET_KEY` to populate `request.session`.
3. **Dependency Injection**: The router endpoint (e.g., `/view/...`) is hit. Dependencies like `require_login` check if `username` and `password` exist in the session.
4. **Thread Pool Offloading (`run_sync`)**:
   - The router needs to fetch a file key, which involves Scrypt and RSA decryption.
   - It calls `await run_sync(_get_file_key_log, username, password, ...)`
   - `run_sync` (defined in `app/core/dependencies.py`) uses `asyncio.get_running_loop().run_in_executor()` to push the blocking Python function into a background thread pool.
   - The main event loop is freed up to handle other incoming requests.
5. **Storage Retrieval**: The background thread queries Supabase, makes synchronous `boto3` calls to Backblaze B2, and performs AES decryption.
6. **Response Formulation**: Once the thread completes, it returns the result back to the async router.
7. **Streaming / Output**: The router constructs a `StreamingResponse` (using a generator that yields decrypted bytes) or an `HTMLResponse` and sends it back to the client.

## Diagram

```mermaid
sequenceDiagram
    participant Client
    participant Uvicorn
    participant FastAPI Router
    participant ThreadPool (run_sync)
    participant Database
    participant B2 / Disk
    
    Client->>Uvicorn: GET /download/file.mp4
    Uvicorn->>FastAPI Router: Route Request
    FastAPI Router->>FastAPI Router: Validate Session Cookie
    
    Note over FastAPI Router,ThreadPool (run_sync): Offload blocking work
    FastAPI Router->>ThreadPool (run_sync): await run_sync(get_file_key)
    
    ThreadPool (run_sync)->>Database: Sync HTTP fetch metadata
    Database-->>ThreadPool (run_sync): Encrypted keys
    ThreadPool (run_sync)->>ThreadPool (run_sync): RSA/AES Decryption (CPU Bound)
    
    ThreadPool (run_sync)-->>FastAPI Router: Decrypted File Key
    
    FastAPI Router->>Client: Return StreamingResponse
    
    Note over Client,FastAPI Router: Generator iteration
    loop While streaming
        FastAPI Router->>ThreadPool (run_sync): fetch_and_decrypt_chunk()
        ThreadPool (run_sync)->>B2 / Disk: Download chunk.e
        ThreadPool (run_sync)->>ThreadPool (run_sync): AES-GCM Decrypt
        ThreadPool (run_sync)-->>FastAPI Router: Plaintext Bytes
        FastAPI Router->>Client: Yield Bytes
    end
```

## Potential Pitfalls
- **Accidental Blocking**: If a developer forgets to use `run_sync` for a database call or encryption step, the entire web server will freeze during that operation.
- **Thread Exhaustion**: If B2 latency is extremely high, all threads in the executor pool could become stuck waiting for network I/O, leading to a bottleneck. Configuring optimal pool sizes is critical for production.
