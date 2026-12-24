"""The labour authority: root CA -> issuing CA -> user certificates."""
from datetime import datetime, timedelta, timezone

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, x25519
from cryptography.x509.oid import NameOID

from .errors import HireTrueError
from .storage import read_file

ROLES = ("employer", "agency", "worker")
ROOT_NAME = "HireTrue Root CA"
ISSUING_NAME = "HireTrue Issuing CA"


def current_time(now=None) -> datetime:
    """Use the given time (tests) or the real clock, always in whole UTC seconds."""
    now = now or datetime.now(timezone.utc)
    if now.tzinfo is None:
        raise ValueError("time must include a timezone")
    return now.astimezone(timezone.utc).replace(microsecond=0)


def _name(common_name: str, role: str | None = None) -> x509.Name:
    parts = [x509.NameAttribute(NameOID.COMMON_NAME, common_name)]
    if role:
        # The role lives in the Organizational Unit field, covered by the CA signature.
        parts.append(x509.NameAttribute(NameOID.ORGANIZATIONAL_UNIT_NAME, role))
    return x509.Name(parts)


def _key_usage(*allowed: str) -> x509.KeyUsage:
    names = ("digital_signature", "content_commitment", "key_encipherment",
             "data_encipherment", "key_agreement", "key_cert_sign", "crl_sign",
             "encipher_only", "decipher_only")
    return x509.KeyUsage(**{name: name in allowed for name in names})


def _build(subject, public_key, issuer, issuer_key, start, end, constraints, usage):
    """Build and sign one certificate. All certificates go through here."""
    issuer_public = issuer_key.public_key()
    return (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(public_key)
        .serial_number(x509.random_serial_number())
        .not_valid_before(start)
        .not_valid_after(end)
        .add_extension(constraints, critical=True)
        .add_extension(usage, critical=True)
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(public_key), critical=False)
        .add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_public_key(issuer_public), critical=False)
        .sign(issuer_key, hashes.SHA256())
    )


def create_root(root_key, now=None, days=3650):
    now = current_time(now)
    name = _name(ROOT_NAME)
    # path_length=1: exactly one more CA level is allowed below the root.
    return _build(name, root_key.public_key(), name, root_key, now, now + timedelta(days=days),
                  x509.BasicConstraints(ca=True, path_length=1),
                  _key_usage("key_cert_sign", "crl_sign"))


def create_issuing_ca(root_cert, root_key, issuing_public_key, now=None, days=1825):
    now = current_time(now)
    end = min(now + timedelta(days=days), root_cert.not_valid_after_utc)
    # path_length=0: the issuing CA may sign users but no further CAs.
    return _build(_name(ISSUING_NAME), issuing_public_key, root_cert.subject, root_key, now, end,
                  x509.BasicConstraints(ca=True, path_length=0),
                  _key_usage("key_cert_sign", "crl_sign"))


def issue_certificate(issuing_cert, issuing_key, public_key, name, role, now=None, days=365):
    """Certify a user. The CA operator chooses the role; the user cannot."""
    if role not in ROLES:
        raise HireTrueError("BAD_ROLE", f"role must be one of {', '.join(ROLES)}")
    if not 1 <= len(name) <= 64:
        raise HireTrueError("BAD_FORMAT", "name must have 1 to 64 characters")
    if days < 1:
        raise HireTrueError("BAD_FORMAT", "days must be at least 1")
    now = current_time(now)
    end = min(now + timedelta(days=days), issuing_cert.not_valid_after_utc)
    return _build(_name(name, role), public_key, issuing_cert.subject, issuing_key, now, end,
                  x509.BasicConstraints(ca=False, path_length=None), _usage_for(public_key, role))


def _usage_for(public_key, role):
    """Give each key one job: signing or encryption, never both."""
    if isinstance(public_key, ec.EllipticCurvePublicKey) and public_key.curve.name == "secp256r1":
        return _key_usage("digital_signature")
    if isinstance(public_key, x25519.X25519PublicKey):
        if role != "employer":
            raise HireTrueError("BAD_ROLE", "only employers receive encryption certificates")
        return _key_usage("key_agreement")
    raise HireTrueError("BAD_KEY", "only P-256 and X25519 keys are supported")


def fingerprint(certificate) -> str:
    return certificate.fingerprint(hashes.SHA256()).hex()


def certificate_pem(certificate) -> bytes:
    return certificate.public_bytes(serialization.Encoding.PEM)


def parse_certificate(data: bytes):
    try:
        return x509.load_pem_x509_certificate(data)
    except ValueError:
        raise HireTrueError("BAD_FORMAT", "not a readable certificate") from None


def load_certificate(path):
    return parse_certificate(read_file(path))
