"""The one place that decides whether a certificate can be trusted.

It fails closed: whenever something is missing or unclear, the answer is no.
"""
from dataclasses import dataclass
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, x25519
from cryptography.x509.oid import ExtensionOID, NameOID

from .ca import ROLES, current_time, load_certificate
from .crl import parse_crl
from .errors import HireTrueError
from .storage import read_file


@dataclass
class TrustStore:
    """Public files a verifier needs. Only the root is trusted on its own."""
    root: x509.Certificate
    issuing: x509.Certificate
    root_crl: x509.CertificateRevocationList | None = None
    issuing_crl: x509.CertificateRevocationList | None = None


def load_trust(folder) -> TrustStore:
    folder = Path(folder)
    return TrustStore(load_certificate(folder / "root.crt"), load_certificate(folder / "issuing.crt"),
                      _load_crl(folder / "root.crl"), _load_crl(folder / "issuing.crl"))


def _load_crl(path):
    # None is not "fine": validation turns it into a CRL_MISSING rejection.
    return parse_crl(read_file(path)) if path.exists() else None


def validate(certificate, trust, role, usage="signature", now=None) -> None:
    """Raise HireTrueError unless the certificate is fully valid right now."""
    problems = validate_allowing_lapsed(certificate, trust, role, usage, now)
    if problems:
        raise problems[0]


def validate_allowing_lapsed(certificate, trust, role, usage="signature", now=None) -> list:
    """Same checks, but return user expiry or revocation instead of raising.

    Only for looking back at old contracts and files. A bad chain, bad CRL,
    wrong role or problem with a CA is still an immediate rejection.
    """
    now = current_time(now)
    _check_authorities(trust, now)
    _check_issued_by(certificate, trust.issuing)
    _check_extensions(certificate, is_ca=False)
    _check_key(certificate, usage)
    _check_role(certificate, role)
    if now < certificate.not_valid_before_utc:
        raise HireTrueError("CERT_NOT_YET_VALID", f"{describe(certificate)} is not valid yet")
    problems = []
    if _is_revoked(certificate, trust.issuing_crl):
        problems.append(HireTrueError(
            "CERT_REVOKED", f"certificate of {describe(certificate)} has been revoked"))
    if now > certificate.not_valid_after_utc:
        problems.append(HireTrueError(
            "CERT_EXPIRED", f"certificate of {describe(certificate)} has expired"))
    return problems


def _check_authorities(trust, now) -> None:
    """Check root, issuing CA and both CRLs before looking at any user."""
    _check_issued_by(trust.root, trust.root)
    _check_issued_by(trust.issuing, trust.root)
    for authority in (trust.root, trust.issuing):
        _check_extensions(authority, is_ca=True)
        _check_dates(authority, now)
    _check_crl(trust.root_crl, trust.root, now)
    if _is_revoked(trust.issuing, trust.root_crl):
        raise HireTrueError("CA_REVOKED", "the issuing CA has been revoked")
    _check_crl(trust.issuing_crl, trust.issuing, now)


def _check_issued_by(certificate, issuer) -> None:
    try:
        # Checks both the issuer name and the actual signature.
        certificate.verify_directly_issued_by(issuer)
        genuine = isinstance(certificate.signature_hash_algorithm, hashes.SHA256)
    except Exception:  # fail closed on any problem at all
        genuine = False
    if not genuine:
        raise HireTrueError(
            "BAD_CHAIN", f"{describe(certificate)} was not issued by the trusted authority")


def _check_dates(authority, now) -> None:
    if not authority.not_valid_before_utc <= now <= authority.not_valid_after_utc:
        raise HireTrueError("CA_EXPIRED", f"{describe(authority)} is outside its valid dates")


def _check_extensions(certificate, is_ca: bool) -> None:
    try:
        extensions = certificate.extensions
        constraints = extensions.get_extension_for_class(x509.BasicConstraints).value
        usage = extensions.get_extension_for_class(x509.KeyUsage).value
        extensions.get_extension_for_class(x509.SubjectKeyIdentifier)
        extensions.get_extension_for_class(x509.AuthorityKeyIdentifier)
    except (ValueError, x509.ExtensionNotFound, x509.DuplicateExtension):
        raise HireTrueError("BAD_EXTENSIONS", "required certificate extensions missing") from None
    # X.509 rule: if you do not understand a critical extension, reject.
    known = {ExtensionOID.BASIC_CONSTRAINTS, ExtensionOID.KEY_USAGE}
    if any(item.critical and item.oid not in known for item in extensions):
        raise HireTrueError("BAD_EXTENSIONS", "unknown critical extension")
    can_sign_certificates = usage.key_cert_sign and usage.crl_sign
    if constraints.ca != is_ca or can_sign_certificates != is_ca:
        raise HireTrueError("BAD_EXTENSIONS", "certificate used at the wrong level of the chain")


def _check_key(certificate, usage: str) -> None:
    """A signing key must not be used for encryption, or the other way round."""
    allowed = certificate.extensions.get_extension_for_class(x509.KeyUsage).value
    key = certificate.public_key()
    if usage == "signature":
        correct = (allowed.digital_signature and isinstance(key, ec.EllipticCurvePublicKey)
                   and key.curve.name == "secp256r1")
    elif usage == "encryption":
        correct = allowed.key_agreement and isinstance(key, x25519.X25519PublicKey)
    else:
        raise ValueError(f"unknown usage {usage}")
    if not correct:
        raise HireTrueError("WRONG_KEY_USAGE", f"this certificate is not meant for {usage}")


def _check_role(certificate, expected: str) -> None:
    actual = certificate_role(certificate)
    if actual != expected:
        raise HireTrueError(
            "WRONG_ROLE", f"{describe(certificate)} is certified as {actual}, not {expected}")


def certificate_role(certificate) -> str:
    units = certificate.subject.get_attributes_for_oid(NameOID.ORGANIZATIONAL_UNIT_NAME)
    if len(units) != 1 or units[0].value not in ROLES:
        raise HireTrueError("WRONG_ROLE", "certificate has no single recognised role")
    return units[0].value


def _check_crl(crl, issuer, now) -> None:
    if crl is None:
        raise HireTrueError("CRL_MISSING", f"no revocation list from {describe(issuer)}")
    if (crl.issuer != issuer.subject or not crl.is_signature_valid(issuer.public_key())
            or not isinstance(crl.signature_hash_algorithm, hashes.SHA256)):
        raise HireTrueError(
            "CRL_BAD_SIGNATURE", f"revocation list was not signed by {describe(issuer)}")
    if any(item.critical for item in crl.extensions):
        raise HireTrueError("CRL_BAD_SIGNATURE", "revocation list has an unknown critical extension")
    if crl.next_update_utc is None or not crl.last_update_utc <= now <= crl.next_update_utc:
        raise HireTrueError("CRL_STALE", f"revocation list from {describe(issuer)} is out of date")


def _is_revoked(certificate, crl) -> bool:
    return crl.get_revoked_certificate_by_serial_number(certificate.serial_number) is not None


def describe(certificate) -> str:
    """The certificate's name, escaped so it cannot send control codes to a terminal."""
    names = certificate.subject.get_attributes_for_oid(NameOID.COMMON_NAME)
    return ascii(names[0].value) if names else "an unnamed certificate"
