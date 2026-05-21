"""
crypto_utils.py — AES-256-GCM Encryption Module
-------------------------------------------------
Uses AES-256 in GCM (Galois/Counter Mode) — authenticated encryption that
simultaneously encrypts and verifies data integrity. A SHA-256 hash of the
original file is embedded in the payload and verified after decryption.

Encrypted file payload layout:
  [ 16 bytes : Salt ]
  [ 12 bytes : GCM Nonce ]
  [ 32 bytes : SHA-256 hash of original file ]
  [ 16 bytes : GCM Authentication Tag ]
  [ N  bytes : AES-256-GCM ciphertext ]
"""

import os
import hashlib
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives import hashes


# OWASP 2023-recommended PBKDF2 iteration count
PBKDF2_ITERATIONS = 600_000
SALT_SIZE = 16    # bytes
NONCE_SIZE = 12   # bytes (96-bit nonce, standard for GCM)
HASH_SIZE = 32    # bytes (SHA-256)
KEY_SIZE = 32     # bytes (256-bit key for AES-256)


def derive_key(password: str, salt: bytes) -> bytes:
    """
    Derives a 256-bit AES key from a password and salt using PBKDF2HMAC-SHA256.
    600,000 iterations make brute-force attacks computationally infeasible.
    """
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=KEY_SIZE,
        salt=salt,
        iterations=PBKDF2_ITERATIONS,
    )
    return kdf.derive(password.encode("utf-8"))


def sha256_file(filepath: str) -> bytes:
    """Returns the SHA-256 hash of a file."""
    h = hashlib.sha256()
    with open(filepath, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.digest()


def encrypt_file(input_filepath: str, output_filepath: str, password: str) -> dict:
    """
    Encrypts a file using AES-256-GCM with PBKDF2HMAC key derivation.

    Returns a dict with metadata:
      - original_size: int
      - encrypted_size: int
      - sha256_hash: str (hex) of original file
    """
    salt = os.urandom(SALT_SIZE)
    nonce = os.urandom(NONCE_SIZE)
    key = derive_key(password, salt)

    original_hash = sha256_file(input_filepath)

    with open(input_filepath, "rb") as f:
        plaintext = f.read()

    aesgcm = AESGCM(key)
    # Encrypt: GCM produces ciphertext + 16-byte authentication tag appended
    # We prepend the original SHA-256 hash so it is also authenticated
    plaintext_with_hash = original_hash + plaintext
    ciphertext_with_tag = aesgcm.encrypt(nonce, plaintext_with_hash, None)

    with open(output_filepath, "wb") as f:
        f.write(salt)                  # 16 bytes
        f.write(nonce)                 # 12 bytes
        f.write(ciphertext_with_tag)   # 16-byte tag + ciphertext

    return {
        "original_size": len(plaintext),
        "encrypted_size": os.path.getsize(output_filepath),
        "sha256_hash": original_hash.hex(),
    }


def decrypt_file(input_filepath: str, output_filepath: str, password: str) -> dict:
    """
    Decrypts a file encrypted by encrypt_file().
    Verifies the GCM authentication tag AND the embedded SHA-256 hash.

    Returns a dict with:
      - success: bool
      - error: str (if failed)
      - sha256_match: bool (hash of decrypted file matches embedded hash)
      - sha256_hash: str (hex)
    """
    try:
        with open(input_filepath, "rb") as f:
            data = f.read()

        if len(data) < SALT_SIZE + NONCE_SIZE + 16 + HASH_SIZE:
            return {"success": False, "error": "File is too small or corrupted."}

        salt = data[:SALT_SIZE]
        nonce = data[SALT_SIZE:SALT_SIZE + NONCE_SIZE]
        ciphertext_with_tag = data[SALT_SIZE + NONCE_SIZE:]

        key = derive_key(password, salt)
        aesgcm = AESGCM(key)

        # Decrypt and verify authentication tag — raises InvalidTag if tampered
        plaintext_with_hash = aesgcm.decrypt(nonce, ciphertext_with_tag, None)

        embedded_hash = plaintext_with_hash[:HASH_SIZE]
        plaintext = plaintext_with_hash[HASH_SIZE:]

        with open(output_filepath, "wb") as f:
            f.write(plaintext)

        # Verify the SHA-256 integrity hash
        actual_hash = hashlib.sha256(plaintext).digest()
        hash_match = actual_hash == embedded_hash

        return {
            "success": True,
            "sha256_match": hash_match,
            "sha256_hash": actual_hash.hex(),
            "error": None,
        }

    except Exception as e:
        # InvalidTag error means wrong password or file was tampered with
        err = str(e) if str(e) else "Invalid password or file has been tampered with."
        return {"success": False, "error": err, "sha256_match": False}
