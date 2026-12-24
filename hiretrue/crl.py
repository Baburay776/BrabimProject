"""Certificate Revocation Lists: signed, dated lists of cancelled certificates."""
from datetime import timedelta

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization

from .ca import current_time
from .errors import HireTrueError

ISSUING_CRL_DAYS = 7
ROOT_CRL_DAYS = 30  # longer, because the root key is meant to stay offline


def _sign(issuer_cert, issuer_key, entries, number, now, days):
    builder = (
        x509.CertificateRevocationListBuilder()
        .issuer_name(issuer_cert.subject)
        .last_update(now)
        .next_update(now + timedelta(days=days))
        .add_extension(x509.CRLNumber(number), critical=False)
        .add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_public_key(issuer_key.public_key()),
            critical=False)
    )
    for entry in entries:
        builder = builder.add_revoked_certificate(entry)
    return builder.sign(issuer_key, hashes.SHA256())


def create_crl(issuer_cert, issuer_key, now=None, days=ISSUING_CRL_DAYS):
    """Create the first, empty CRL."""
    return _sign(issuer_cert, issuer_key, [], 1, current_time(now), days)


def update_crl(issuer_cert, issuer_key, old_crl, revoke=None, now=None, days=ISSUING_CRL_DAYS):
    """Issue a fresh CRL. Keeps all old entries and can add one certificate."""
    now = current_time(now)
    # Without this check, a tampered old list would become an official new one.
    if not old_crl.is_signature_valid(issuer_cert.public_key()):
        raise HireTrueError("CRL_BAD_SIGNATURE", "the old CRL was not signed by this CA")
    entries = list(old_crl)
    if revoke is not None:
        _require_issued_by(revoke, issuer_cert)
        if old_crl.get_revoked_certificate_by_serial_number(revoke.serial_number) is None:
            entries.append(x509.RevokedCertificateBuilder()
                           .serial_number(revoke.serial_number).revocation_date(now).build())
    number = old_crl.extensions.get_extension_for_class(x509.CRLNumber).value.crl_number + 1
    return _sign(issuer_cert, issuer_key, entries, number, now, days)


def _require_issued_by(certificate, issuer_cert) -> None:
    try:
        certificate.verify_directly_issued_by(issuer_cert)
    except Exception:  # any failure means "not ours"
        raise HireTrueError("BAD_CHAIN", "this CA did not issue that certificate") from None


def crl_pem(crl) -> bytes:
    return crl.public_bytes(serialization.Encoding.PEM)


def parse_crl(data: bytes):
    try:
        return x509.load_pem_x509_crl(data)
    except ValueError:
        raise HireTrueError("BAD_FORMAT", "not a readable CRL") from None
