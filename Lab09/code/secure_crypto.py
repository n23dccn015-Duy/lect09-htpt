"""AES-CBC + HMAC-SHA256 (encrypt-then-MAC) for the course simulator.
This is a learning demo, not a deployable security library.
"""
import base64
import hashlib
import hmac
import json
import os

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.padding import PKCS7

# Lab-only shared secrets; never hard-code secrets in a production system.
CLIENT_KDC_KEY = hashlib.sha256(b"lect09-demo-client-kdc-key").digest()
SERVER_KDC_KEY = hashlib.sha256(b"lect09-demo-server-kdc-key").digest()


def _keys(master_key):
    enc_key = hmac.new(master_key, b"encryption", hashlib.sha256).digest()
    mac_key = hmac.new(master_key, b"authentication", hashlib.sha256).digest()
    return enc_key, mac_key


def _b64(raw):
    return base64.b64encode(raw).decode("ascii")


def _unb64(value):
    return base64.b64decode(value, validate=True)


def seal(message, master_key):
    """Encrypt JSON with random IV, then authenticate IV + ciphertext."""
    enc_key, mac_key = _keys(master_key)
    plaintext = json.dumps(message, ensure_ascii=False, sort_keys=True).encode("utf-8")
    padder = PKCS7(128).padder()
    padded = padder.update(plaintext) + padder.finalize()
    iv = os.urandom(16)
    cipher = Cipher(algorithms.AES(enc_key), modes.CBC(iv))
    encryptor = cipher.encryptor()
    ciphertext = encryptor.update(padded) + encryptor.finalize()
    tag = hmac.new(mac_key, b"DS-LAB09|" + iv + ciphertext, hashlib.sha256).digest()
    return {"iv": _b64(iv), "ct": _b64(ciphertext), "hmac": _b64(tag)}


def open_sealed(token, master_key):
    """Verify HMAC before decrypting (reject altered packets)."""
    enc_key, mac_key = _keys(master_key)
    iv = _unb64(token["iv"])
    ciphertext = _unb64(token["ct"])
    received_tag = _unb64(token["hmac"])
    expected_tag = hmac.new(mac_key, b"DS-LAB09|" + iv + ciphertext, hashlib.sha256).digest()
    if not hmac.compare_digest(received_tag, expected_tag):
        raise ValueError("HMAC khong hop le: thong diep da bi thay doi")
    cipher = Cipher(algorithms.AES(enc_key), modes.CBC(iv))
    decryptor = cipher.decryptor()
    padded = decryptor.update(ciphertext) + decryptor.finalize()
    unpadder = PKCS7(128).unpadder()
    plaintext = unpadder.update(padded) + unpadder.finalize()
    return json.loads(plaintext.decode("utf-8"))
