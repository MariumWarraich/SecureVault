"""
crypto_engine.py — AES-256-GCM client-side encryption.
Server never sees plaintext or the encryption key.

Blob layout:  [32B salt | 12B IV | N bytes ciphertext+tag]
GCM auth tag detects any tampering (MITM protection).
"""
import os
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.backends import default_backend

def _key(password: str, salt: bytes) -> bytes:
    kdf = PBKDF2HMAC(hashes.SHA256(), 32, salt, 390_000, default_backend())
    return kdf.derive(password.encode("utf-8"))

def encrypt_file(data: bytes, password: str) -> bytes:
    salt = os.urandom(32)
    iv   = os.urandom(12)
    ct   = AESGCM(_key(password, salt)).encrypt(iv, data, None)
    return salt + iv + ct

def decrypt_file(blob: bytes, password: str) -> bytes:
    salt, iv, ct = blob[:32], blob[32:44], blob[44:]
    try:
        return AESGCM(_key(password, salt)).decrypt(iv, ct, None)
    except Exception:
        raise ValueError(
            "Decryption failed!\n\n"
            "Possible causes:\n"
            "  • Wrong encryption password\n"
            "  • File was tampered with (MITM detected)\n"
            "  • File is corrupted"
        )
