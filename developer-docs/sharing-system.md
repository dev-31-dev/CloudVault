# Sharing System

## Purpose
Allows users to securely share specific encrypted files with external parties who do not have an account, while maintaining Zero-Knowledge guarantees for the core storage architecture.

## Involved Files
- `app/routers/shares.py`
- `app/models/shares.py`
- `app/services/crypto.py`

## Core Concept
Because the server does not know the user's RSA Private Key, it cannot decrypt files on behalf of an unauthenticated public visitor. To solve this, sharing works by encrypting a *copy* of the File Key using a separate symmetric key specifically generated for the share link. 

## Step-by-Step Execution Flow

### Link Creation
1. User clicks "Share" on a file.
2. Server unwraps the File Key using the user's active session and RSA Private Key.
3. Server generates a random `share_token` (stored in DB) and a random `share_secret` (never stored in DB).
4. `crypto.derive_share_secret_key` mixes the token and secret.
5. The File Key is encrypted with this derived key (`encrypt_file_key_for_share`).
6. The encrypted share key is saved to the `shares` table.
7. A URL is presented to the user: `https://.../share/{share_token}#{share_secret}`.

### Link Validation & Access
1. Public visitor accesses the link.
2. Client-side JS extracts the `share_secret` from the URL fragment (`#`) and sends it via POST/Header to the backend (since fragments are not sent in HTTP GETs).
3. Backend retrieves the `shares` record using the `share_token`.
4. Backend re-derives the symmetric key using the token and the provided secret.
5. Backend decrypts the `encrypted_share_key` to obtain the raw File Key.
6. The streaming/download pipeline proceeds identically to a logged-in user, substituting the Share Key derivation for the RSA unwrap.

## Diagram

```mermaid
sequenceDiagram
    participant User
    participant Router as Share Router
    participant DB
    participant Visitor
    
    User->>Router: Create Share (File X)
    Router->>Router: Generate token, secret
    Router->>Router: Encrypt File Key using Scrypt(token, secret)
    Router->>DB: Insert (token, encrypted_share_key)
    Router-->>User: URL: /share/{token}#{secret}
    
    User->>Visitor: Sends URL via chat/email
    
    Visitor->>Router: GET /share/{token}
    Visitor->>Router: JS POSTs {secret} to validate
    Router->>DB: Fetch share record by {token}
    Router->>Router: Decrypt encrypted_share_key using secret
    Router-->>Visitor: Stream File using decrypted File Key
```

## Potential Pitfalls
- **Fragment Extraction**: The `#secret` design ensures the secret is never logged in server access logs or intermediate proxies. The frontend must correctly parse the hash and pass it securely to API endpoints to unlock the file.
- **Revocation**: Deleting the share record from the DB instantly revokes access, as the `encrypted_share_key` is destroyed.
