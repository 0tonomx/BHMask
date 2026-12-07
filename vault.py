"""Authenticated BHMask mapping format, compatible with the original release."""

import hashlib
import json
import os
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt
from masking import need as require

MAGIC = b"BHMask1\x00"


def key(password, salt):
    return Scrypt(salt=salt, length=32, n=2**17, r=8, p=1).derive(password.encode())


def encrypt(data, password):
    salt, nonce = os.urandom(16), os.urandom(12)
    return (
        MAGIC
        + salt
        + nonce
        + AESGCM(key(password, salt)).encrypt(nonce, json.dumps(data).encode(), MAGIC)
    )


def decrypt(path, password):
    blob = path.read_bytes()
    require(blob.startswith(MAGIC) and len(blob) >= 52, "Invalid mapping file")
    return json.loads(
        AESGCM(key(password, blob[8:24])).decrypt(blob[24:36], blob[36:], MAGIC)
    )


def digest_stream(stream):
    h = hashlib.sha256()
    for chunk in iter(lambda: stream.read(2**20), b""):
        h.update(chunk)
    return h.hexdigest()


def digest(path):
    with path.open("rb") as f:
        return digest_stream(f)
