# Encryption Model

## Purpose
CloudVault utilizes a Zero-Knowledge encryption model. The core philosophy is that the server infrastructure (and its administrators) should never have access to the plaintext contents of user files unless the user is actively logged in and providing their credentials in memory.

## Cryptographic Primitives
- **Symmetric Encryption**: AES-256-GCM (Provides both confidentiality and authenticated integrity via tags).
- **Asymmetric Encryption**: RSA-2048 with PKCS1-OAEP padding.
- **Key Derivation**: Scrypt (Memory-hard derivation to protect against brute-force attacks on passwords).

## The Encryption Lifecycle

### 1. User Key Provisioning
Upon registration, the server generates an RSA-2048 keypair. 
The RSA Public Key is saved in plaintext.
The RSA Private Key is encrypted. We derive a 32-byte key from the user's password using Scrypt (`N=2^14, r=8, p=1`). We use this derived key to encrypt the RSA Private Key using AES-GCM. The encrypted private key is saved to the DB.

### 2. File Upload (Symmetric)
When a file is uploaded, a random 32-byte File Key is generated (via `os.urandom` or `Crypto.Random.get_random_bytes`).
The file is chunked into 4MB pieces. Each piece is encrypted using AES-GCM with the File Key.
A unique nonce is used for every chunk. The nonce (16 bytes) and authentication tag (16 bytes) are prepended/appended to the ciphertext.

### 3. Key Wrapping (Asymmetric)
The File Key must be stored so the user can retrieve it later, but the server cannot store it in plaintext.
The server retrieves the user's RSA Public Key from the DB.
The File Key is encrypted (wrapped) using the RSA Public Key (PKCS1-OAEP).
The base64-encoded wrapped key is saved to the `files` table in the DB.

### 4. File Decryption (Streaming/Download)
When the user requests the file, they are logged in, so their password is in their session cookie.
1. Derive the AES key from the password via Scrypt.
2. Decrypt the RSA Private Key from the DB using the derived AES key.
3. Fetch the wrapped File Key from the `files` table.
4. Unwrap the File Key using the decrypted RSA Private Key.
5. Use the File Key to decrypt the AES-GCM chunks fetched from B2.

## Potential Pitfalls
- **Password Loss**: Because the RSA Private Key is encrypted with the user's password, if the user forgets their password, there is absolutely no mechanism to recover their files. The server cannot bypass this.
- **Session Security**: The raw password is kept in the HTTP-only, secure session cookie. If the ASGI secret key is compromised, session cookies could be forged or read, undermining the zero-knowledge guarantees.
