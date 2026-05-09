# CloudVault Architecture

CloudVault is built on a modern asynchronous ASGI architecture using FastAPI, ensuring maximum throughput for a heavy I/O cloud file system.

## High-Level Request Flow

1. **Uvicorn (ASGI Server):** Manages concurrent client connections using an event loop.
2. **FastAPI App (`app/__init__.py`):** Acts as the central router and orchestrates application lifespans (startup/shutdown).
3. **SessionMiddleware:** Manages state securely using encrypted cookies.
4. **Routers (`app/routers/`):** Define the API endpoints for Auth, Dashboard, Files, and Shares.
5. **Services & Models:** Abstractions for business logic, cryptographic operations, and database interactions.

## Key Asynchronous Patterns

### 1. `run_in_executor` for Blocking Operations
FastAPI runs on a single-threaded event loop. Standard database queries (via `supabase-py`), heavy cryptographic processes (`pycryptodome`), and legacy synchronous APIs (`boto3`) would ordinarily block this loop, causing the entire server to freeze for all users during a large file upload.
We resolve this by using `run_sync` (defined in `app/core/dependencies.py`). This utility automatically offloads any blocking function to the application's default thread-pool executor.
```python
# Example from routers/dashboard.py
db_files, share_links_raw = await asyncio.gather(
    run_sync(_list_files, username, current_folder),
    run_sync(_list_share_links, username),
)
```

### 2. `aiofiles` for Disk Operations
Reading chunks of large encrypted files from local storage is strictly handled via `aiofiles` combined with FastAPI's `StreamingResponse`. This ensures memory is never overloaded and the event loop is yielded back to the server while reading from disk.

### 3. FastAPI BackgroundTasks
Cloud storage uploads (to Backblaze B2) can be slow. To ensure a snappy user experience, B2 uploads are dispatched to `BackgroundTasks` so the Dashboard router can return a successful `RedirectResponse` immediately after saving the file to the local encrypted cache.
```python
# Example from routers/dashboard.py
background_tasks.add_task(_async_b2_upload, enc_path, b2_key)
```

### 4. Async Lifespan Context
Instead of relying on global instances that execute synchronously at import-time, CloudVault uses FastAPI's `@asynccontextmanager`.
During startup, it:
1. Initializes singletons for `Supabase` and `aioboto3.Session`.
2. Patches legacy backward-compatibility shims.
3. Kicks off a non-blocking `asyncio.create_task()` to synchronize local files to B2 in the background.

## Directory Structure

- `config.py` — Pure settings and environment variable definitions.
- `run.py` — Uvicorn entry point.
- `app/`
  - `__init__.py` — Application factory and lifespan manager.
  - `core/`
    - `dependencies.py` — Client singletons and the `run_sync` executor wrapper.
    - `security.py` — Authentication guards and flash messaging.
    - `templates.py` — The global `Jinja2Templates` registry.
  - `routers/` — FastAPI endpoint controllers.
  - `services/` — Business logic (Crypto, File operations, Previews, Storage synchronization).
  - `models/` — Supabase database wrapper functions.
