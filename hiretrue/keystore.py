"""Create private keys and store them encrypted with a passphrase."""
from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec, x25519

from .errors import HireTrueError
from .storage import read_file, write_new

MIN_PASSPHRASE_LENGTH = 12


def new_signing_key():
    return ec.generate_private_key(ec.SECP256R1())  # SECP256R1 is P-256


def new_encryption_key():
    return x25519.X25519PrivateKey.generate()


def save_private_key(path, key, passphrase: str) -> None:
    """Encrypt in memory first, so the plain key never touches the disk."""
    if len(passphrase) < MIN_PASSPHRASE_LENGTH:
        raise HireTrueError(
            "WEAK_PASSPHRASE", f"use at least {MIN_PASSPHRASE_LENGTH} characters")
    encrypted = key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.BestAvailableEncryption(passphrase.encode("utf-8")),
    )
    write_new(path, encrypted)


def load_private_key(path, passphrase: str):
    data = read_file(path)
    if b"BEGIN ENCRYPTED PRIVATE KEY" not in data:
        raise HireTrueError("KEY_NOT_ENCRYPTED", f"{path} is not an encrypted private key")
    try:
        return serialization.load_pem_private_key(data, passphrase.encode("utf-8"))
    except (ValueError, TypeError, UnsupportedAlgorithm):
        raise HireTrueError(
            "WRONG_PASSPHRASE", "wrong passphrase, or the key file is damaged") from None


def public_pem(public_key) -> bytes:
    return public_key.public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)


def load_public_key(path):
    try:
        return serialization.load_pem_public_key(read_file(path))
    except (ValueError, UnsupportedAlgorithm):
        raise HireTrueError("BAD_FORMAT", f"{path} is not a public key") from None


def require_matching_key(private_key, certificate) -> None:
    """Stop someone pairing their own key with another person's certificate."""
    if public_pem(private_key.public_key()) != public_pem(certificate.public_key()):
        raise HireTrueError("KEY_MISMATCH", "this private key does not belong to the certificate")
