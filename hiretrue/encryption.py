"""Encrypt a file so only one certified employer can read it."""
import base64
import os

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import x25519
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from .ca import fingerprint
from .errors import HireTrueError
from .keystore import require_matching_key
from .offers import check_offer_id
from .storage import canonical_bytes
from .validation import validate, validate_allowing_lapsed

FIELDS = {"offer_id", "recipient_fingerprint", "ephemeral_public_key", "nonce", "ciphertext"}


def _raw(public_key) -> bytes:
    return public_key.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)


def _derive_key(shared_secret, ephemeral_public, recipient_public) -> bytes:
    """Turn the raw X25519 result into an AES key tied to both public keys."""
    info = b"HireTrue file encryption v1" + _raw(ephemeral_public) + _raw(recipient_public)
    return HKDF(hashes.SHA256(), length=32, salt=None, info=info).derive(shared_secret)


def _associated_data(offer_id, recipient_fingerprint) -> bytes:
    """Not secret, but AES-GCM detects any change to it."""
    return canonical_bytes({"offer_id": offer_id, "recipient_fingerprint": recipient_fingerprint})


def encrypt(data: bytes, offer_id: str, recipient_cert, trust, now=None) -> dict:
    check_offer_id(offer_id)
    validate(recipient_cert, trust, "employer", usage="encryption", now=now)
    recipient = recipient_cert.public_key()
    # A fresh key per file gives every file its own AES key.
    ephemeral = x25519.X25519PrivateKey.generate()
    key = _derive_key(ephemeral.exchange(recipient), ephemeral.public_key(), recipient)
    nonce = os.urandom(12)
    reader = fingerprint(recipient_cert)
    ciphertext = AESGCM(key).encrypt(nonce, data, _associated_data(offer_id, reader))
    return {
        "offer_id": offer_id, "recipient_fingerprint": reader,
        "ephemeral_public_key": _encode(_raw(ephemeral.public_key())),
        "nonce": _encode(nonce), "ciphertext": _encode(ciphertext),
    }


def decrypt(envelope, key, certificate, offer_id, trust, now=None):
    """Return (data, warnings). An expired certificate can still read old files."""
    _check_format(envelope)
    warnings = validate_allowing_lapsed(certificate, trust, "employer", "encryption", now)
    require_matching_key(key, certificate)
    if envelope["recipient_fingerprint"] != fingerprint(certificate):
        raise HireTrueError("WRONG_RECIPIENT", "this file was encrypted for someone else")
    if envelope["offer_id"] != offer_id:
        raise HireTrueError("WRONG_OFFER", "this file belongs to a different offer")
    return unseal(envelope, key), warnings


def unseal(envelope, key) -> bytes:
    """Low-level decryption with no friendly checks: only the maths protects the file."""
    _check_format(envelope)
    try:
        ephemeral = x25519.X25519PublicKey.from_public_bytes(
            _decode(envelope["ephemeral_public_key"]))
        aes_key = _derive_key(key.exchange(ephemeral), ephemeral, key.public_key())
        extra = _associated_data(envelope["offer_id"], envelope["recipient_fingerprint"])
        return AESGCM(aes_key).decrypt(
            _decode(envelope["nonce"]), _decode(envelope["ciphertext"]), extra)
    except (InvalidTag, ValueError):
        raise HireTrueError(
            "DECRYPT_FAILED", "wrong key, or the encrypted file was changed") from None


def _check_format(envelope) -> None:
    if (not isinstance(envelope, dict) or set(envelope) != FIELDS
            or not all(isinstance(value, str) for value in envelope.values())):
        raise HireTrueError("BAD_FORMAT", "not a HireTrue encrypted file")


def _encode(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def _decode(text: str) -> bytes:
    return base64.b64decode(text, validate=True)
