"""Ed25519 JWT signing keys, derived from a seed. Pure cryptography (no Django) so settings can import it."""

import base64
import hashlib

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey


def derive(seed_source: str):
    """(private PEM, public PEM, key id). 32 bytes of seed fully determine an Ed25519 key."""
    private = Ed25519PrivateKey.from_private_bytes(hashlib.sha256(seed_source.encode()).digest())
    public = private.public_key()
    private_pem = private.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
    ).decode()
    public_pem = public.public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
    ).decode()
    raw = public.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    key_id = base64.urlsafe_b64encode(hashlib.sha256(raw).digest()[:12]).decode().rstrip("=")
    return private_pem, public_pem, key_id
