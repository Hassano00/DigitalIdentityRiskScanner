"""TOTP (RFC 6238, SHA-1, 6 digits, 30 s) with secrets encrypted at rest."""
import base64
import hashlib
import hmac
import secrets
import struct
import time
from urllib.parse import quote

from cryptography.fernet import Fernet, InvalidToken

STEP = 30


def new_secret():
    return base64.b32encode(secrets.token_bytes(20)).decode()


def code_at(secret, step):
    digest = hmac.new(base64.b32decode(secret), struct.pack(">Q", step), hashlib.sha1).digest()
    offset = digest[-1] & 15
    number = struct.unpack(">I", digest[offset:offset + 4])[0] & 0x7FFFFFFF
    return f"{number % 10**6:06d}"


def match_step(secret, code, last_step=0):
    """Return the matching time step, or None. Used steps cannot be replayed."""
    now = int(time.time()) // STEP
    for step in (now - 1, now, now + 1):
        if step > (last_step or 0) and hmac.compare_digest(code_at(secret, step).encode(),
                                                           code.encode()):
            return step
    return None


def _box(key):
    return Fernet(base64.urlsafe_b64encode(hashlib.sha256(b"totp:" + key.encode()).digest()))


def seal(secret, key):
    return _box(key).encrypt(secret.encode()).decode()


def unseal(token, key):
    try:
        return _box(key).decrypt((token or "").encode()).decode()
    except InvalidToken:
        return None


def uri(secret, account):
    return (f"otpauth://totp/RiskScanner:{quote(account)}?secret={secret}"
            "&issuer=RiskScanner")
