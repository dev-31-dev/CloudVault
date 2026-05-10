# CloudVault Architecture & Data Flow

CloudVault is built on a modern asynchronous ASGI architecture using FastAPI, designed to handle large-scale file operations while maintaining strict End-to-End Encryption (E2EE) standards.

## 📐 System Architecture

CloudVault follows a "Zero-Knowledge" storage model. The server acts as a facilitator for encrypted data but never possesses the raw plaintext keys for user files unless a user is actively authenticated.

```mermaid
graph TD
    User((User))
    LB[FastAPI / Uvicorn]
    Session[(Encrypted Session Cookie)]
    
    subgraph "Encryption Layer"
        RSA[RSA Key Wrapping]
        AES[AES-GCM Chunked Encryption]
    end
    
    subgraph "Storage Layer"
        Supa[(Supabase Metadata)]
        B2[(Backblaze B2 Chunks)]
        Disk[(Local Encrypted Cache)]
    end
    
    User <--> LB
    LB <--> Session
    LB <--> RSA
    LB <--> AES
    RSA <--> Supa
    AES <--> B2
    AES <--> Disk
```

## 🔐 The Encryption Lifecycle

### 1. Identity & Key Management
*   **User Keys:** Upon registration, each user is assigned a 2048-bit RSA keypair.
*   **Protection:** The private key is encrypted using `AES-GCM` with a key derived from the user's password via `Scrypt`. 
*   **Storage:** Public keys are stored in plaintext in the `users` table, while encrypted private keys are stored securely.

### 2. File Encryption (Upload)
1.  A random 32-byte **File Key** is generated for each upload.
2.  The file is split into 4MB chunks.
3.  Each chunk is encrypted with `AES-GCM` using the File Key.
4.  The File Key is then "wrapped" (encrypted) with the user's RSA Public Key.
5.  Only the wrapped key is stored in the database.

### 3. File Decryption (Streaming)
1.  The user provides their password via a session-protected route.
2.  The server uses the password to decrypt the user's RSA Private Key.
3.  The RSA Private Key is used to unwrap the File Key.
4.  The File Key is then used to decrypt chunks on-the-fly as they are streamed from B2 or Disk.

## 📦 Data Storage Strategy

*   **Metadata (Supabase):** Manages file names, sizes, folder structures, and wrapped encryption keys. It is the "source of truth" for the application state.
*   **Object Storage (Backblaze B2):** Stores the actual encrypted chunks. Files are stored as a manifest file (`manifest.e`) and a series of chunk files (`000001.e`, etc.).
*   **Caching (Local Disk):** Encrypted chunks and previews are cached locally to reduce B2 egress costs and improve dashboard responsiveness.

## 🚀 Key Implementation Patterns

### Asynchronous I/O
FastAPI's event loop is never blocked. Blocking operations (like RSA wrapping or heavy AES encryption) are offloaded to a thread pool using the `run_sync` wrapper.

### Chunked Streaming
For large media files, CloudVault implements a custom streaming iterator that fetches only the required encrypted chunks from B2, decrypts them in memory, and yields the plaintext to the browser. This allows for seamless seeking and low memory overhead.

### Background Synchronization
Uploads are saved to the local encrypted cache first. A background worker then synchronizes these files to Backblaze B2, ensuring the UI remains responsive even during large transfers.
