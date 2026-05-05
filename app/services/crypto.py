import os
import hashlib
import re
import base64
from datetime import datetime, timedelta, timezone
from Crypto.Cipher import AES
from Crypto.Protocol.KDF import scrypt
from Crypto.PublicKey import RSA
from Crypto.Cipher import PKCS1_OAEP
from Crypto.Random import get_random_bytes
from config import users_dir, cache_dir, supabase, s3_client, B2_BUCKET_NAME, USER_STORAGE_LIMIT_BYTES, TOTAL_STORAGE_LIMIT_BYTES
from app.models import *


def derive_key(username,password):
    return scrypt(password.encode(),username.encode(),32,N=2**14,r=8,p=1)

def encrypt_file(input_path, key, output_path, chunk_size=1024*1024*4):  # 4MB chunks
    cipher = AES.new(key, AES.MODE_GCM)
    nonce = cipher.nonce
    with open(input_path, "rb") as fin, open(output_path, "wb") as fout:
        fout.write(nonce) 
        while True:
            chunk = fin.read(chunk_size)
            if not chunk:
                break
            fout.write(cipher.encrypt(chunk))
        tag = cipher.digest()
        fout.write(tag)

def generate_user_keypair(password):
    """Generate an RSA keypair and encrypt the private key with the user's password."""
    private_key = RSA.generate(2048)
    private_pem = private_key.export_key(
        passphrase=password,
        pkcs=8,
        protection="scryptAndAES128-CBC",
    ).decode()
    public_pem = private_key.publickey().export_key().decode()
    return public_pem, private_pem

def ensure_user_e2ee_keys(username, password):
    """Create missing E2EE key material for a user and return their database row."""
    user = get_user(username)
    if user and user["public_key"] and user["encrypted_private_key"]:
        update_user_keys(
            username,
            user["public_key"],
            user["encrypted_private_key"],
            user["private_key_salt"] or "rsa-pem-passphrase",
        )
        return user

    public_key, encrypted_private_key = generate_user_keypair(password)
    update_user_keys(username, public_key, encrypted_private_key, "rsa-pem-passphrase")
    return get_user(username)

def unlock_private_key(username, password):
    user = ensure_user_e2ee_keys(username, password)
    return RSA.import_key(user["encrypted_private_key"], passphrase=password)

def encrypt_file_key_for_user(file_key, username):
    user = get_user(username)
    if not user or not user["public_key"]:
        raise ValueError(f"Missing public key for {username}")
    public_key = RSA.import_key(user["public_key"])
    encrypted = PKCS1_OAEP.new(public_key).encrypt(file_key)
    return base64.b64encode(encrypted).decode()

def decrypt_file_key_for_user(encrypted_file_key, username, password):
    private_key = unlock_private_key(username, password)
    encrypted = base64.b64decode(encrypted_file_key)
    return PKCS1_OAEP.new(private_key).decrypt(encrypted)

def derive_share_secret_key(token, secret):
    return scrypt(secret.encode(), token.encode(), 32, N=2**14, r=8, p=1)

def encrypt_file_key_for_share(file_key, token, secret):
    encrypted = encrypt_bytes_for_storage(file_key, derive_share_secret_key(token, secret))
    return base64.b64encode(encrypted).decode()

def decrypt_file_key_for_share(encrypted_share_key, token, secret):
    encrypted = base64.b64decode(encrypted_share_key)
    return decrypt_bytes(encrypted, derive_share_secret_key(token, secret))

def encrypt_bytes_for_storage(plaintext: bytes, key: bytes) -> bytes:
    cipher = AES.new(key, AES.MODE_GCM)
    ciphertext = cipher.encrypt(plaintext)
    return cipher.nonce + ciphertext + cipher.digest()

def decrypt_bytes(enc_data: bytes, key: bytes) -> bytes:
    """
    Decrypts bytes produced by encrypt_file (nonce + ciphertext + tag).
    Returns plaintext bytes or raises an exception on auth failure.
    """
    # small sanity checks
    if not enc_data or len(enc_data) < 32:
        raise ValueError("Encrypted data too short")

    nonce = enc_data[:16]
    tag = enc_data[-16:]
    ciphertext = enc_data[16:-16]

    cipher = AES.new(key, AES.MODE_GCM, nonce=nonce)
    plaintext = cipher.decrypt(ciphertext)
    cipher.verify(tag)  # will raise ValueError if auth fails
    return plaintext

