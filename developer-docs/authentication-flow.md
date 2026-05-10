# Authentication Flow

## Purpose
CloudVault implements a secure authentication flow that not only validates identity but also provides the cryptographic key material necessary to decrypt the user's private RSA key, unlocking their entire storage vault.

## Involved Files
- `app/routers/auth.py`
- `app/services/crypto.py`
- `app/models/users.py`
- `app/core/security.py`

## Step-by-Step Execution Flow

### Registration
1. User submits `username` and `password`.
2. Server hashes the password using `bcrypt` and stores it in the Supabase database.
3. Server generates a 2048-bit RSA keypair (`crypto.py -> generate_user_keypair`).
4. The RSA private key is encrypted with AES-GCM using a key derived from the raw password (via `scrypt`).
5. Both the public key (plaintext) and encrypted private key are saved to the user's database record.

### Login
1. User submits `username` and `password`.
2. Server retrieves the stored `bcrypt` hash and verifies it against the password.
3. If successful, a session is established. Both `username` and the raw `password` are stored in the secure HTTP-only session cookie.
4. The server validates the E2EE keys, ensuring the RSA private key can be successfully decrypted.
5. The user is redirected to the dashboard.

## Diagram

```mermaid
sequenceDiagram
    participant User
    participant Router as Auth Router
    participant DB as Supabase
    participant Crypto as Crypto Service
    
    User->>Router: POST /login (username, password)
    Router->>DB: Fetch user record (hash, keys)
    DB-->>Router: User data
    Router->>Router: Verify bcrypt(password) == hash
    alt Valid Password
        Router->>Crypto: Unlock Private Key (password, encrypted_private_key)
        Crypto->>Crypto: Scrypt(password) -> AES Key
        Crypto->>Crypto: AES_Decrypt(encrypted_private_key) -> RSA Private Key
        Crypto-->>Router: Success
        Router->>User: Set Session Cookie (username, password), Redirect /dashboard
    else Invalid Password
        Router->>User: Return Error Message
    end
```

## Potential Pitfalls
- **Session Cookie Size**: Storing the password in the session cookie is necessary for Zero-Knowledge architecture (since the server cannot persist it), but requires a secure, signed cookie mechanism to prevent tampering.
- **Password Changes**: If a user changes their password, their RSA private key MUST be re-encrypted with the new password. Otherwise, they lose access to all previously uploaded files.
