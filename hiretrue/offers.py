"""Job offers and their three linked signatures: employer, agency, worker."""
import base64
import re
import uuid
from datetime import datetime, timezone
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec

from .ca import certificate_pem, current_time, fingerprint, parse_certificate
from .errors import HireTrueError
from .keystore import require_matching_key
from .storage import canonical_bytes, pretty_json, write_new
from .validation import validate, validate_allowing_lapsed

# The order is fixed. Position in this list decides the required role and purpose.
STAGES = (("employer", "issue-offer"), ("agency", "endorse-offer"), ("worker", "accept-offer"))
TIME_FORMAT = "%Y-%m-%dT%H:%M:%SZ"
FIELD_TYPES = {
    "offer_id": str, "job": str, "salary_minor_units": int, "currency": str,
    "hours_per_week": int, "country": str, "expires_at": str,
    "worker_fingerprint": str, "other_terms": dict,
}


def new_offer(job, salary_minor_units, currency, hours_per_week, country, expires_at,
              worker_cert, other_terms=None) -> dict:
    offer = {
        "offer_id": str(uuid.uuid4()), "job": job, "salary_minor_units": salary_minor_units,
        "currency": currency, "hours_per_week": hours_per_week, "country": country,
        "expires_at": current_time(expires_at).strftime(TIME_FORMAT),
        "worker_fingerprint": fingerprint(worker_cert), "other_terms": other_terms or {},
    }
    check_offer_format(offer)
    return offer


def _bad(message):
    return HireTrueError("BAD_FORMAT", message)


def check_offer_format(offer) -> None:
    if not isinstance(offer, dict) or set(offer) != set(FIELD_TYPES):
        raise _bad(f"an offer needs exactly these fields: {', '.join(FIELD_TYPES)}")
    for field, kind in FIELD_TYPES.items():
        # type() not isinstance(): Python counts True as the integer 1.
        if type(offer[field]) is not kind:
            raise _bad(f"{field} must be of type {kind.__name__}")
    if offer["salary_minor_units"] <= 0 or not 1 <= offer["hours_per_week"] <= 168:
        raise _bad("salary must be positive and hours_per_week between 1 and 168")
    if not re.fullmatch(r"[A-Z]{3}", offer["currency"]):
        raise _bad("currency must be a 3-letter code such as AED")
    if not re.fullmatch(r"[0-9a-f]{64}", offer["worker_fingerprint"]):
        raise _bad("worker_fingerprint must be a SHA-256 fingerprint")
    if not offer["job"].strip() or not offer["country"].strip():
        raise _bad("job and country must not be empty")
    if any(type(value) is not str for value in offer["other_terms"].values()):
        raise _bad("other_terms values must be text")
    check_offer_id(offer["offer_id"])
    _expiry(offer)


def check_offer_id(offer_id) -> None:
    # A strict format also makes the ID safe to use as a file name.
    if not isinstance(offer_id, str) or not re.fullmatch(
            r"[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}", offer_id):
        raise _bad("offer_id must be a lowercase UUID")


def _expiry(offer) -> datetime:
    try:
        return datetime.strptime(offer["expires_at"], TIME_FORMAT).replace(tzinfo=timezone.utc)
    except ValueError:
        raise _bad("expires_at must look like 2030-01-31T12:00:00Z") from None


def _check_not_expired(offer, now) -> None:
    if current_time(now) > _expiry(offer):
        raise HireTrueError("OFFER_EXPIRED", f"this offer expired at {offer['expires_at']}")


def _message(offer, earlier_signatures, stage, certificate) -> bytes:
    """Exactly what gets signed.

    Role and purpose stop a signature being reused for another job. Earlier
    signatures are included, so replacing one breaks every later signature.
    """
    role, purpose = STAGES[stage]
    return canonical_bytes({
        "context": "HireTrue offer signature v1", "role": role, "purpose": purpose,
        "signer_fingerprint": fingerprint(certificate),
        "offer": offer, "earlier_signatures": earlier_signatures,
    })


def add_signature(bundle, key, certificate) -> dict:
    """Low-level: add the next signature WITHOUT checking who the signer is.

    Honest users call sign_offer, endorse_offer or cosign_offer. The attack demo
    uses this directly, because a real attacker would skip our checks too.
    """
    earlier = bundle["signatures"]
    role, purpose = STAGES[len(earlier)]
    message = _message(bundle["offer"], earlier, len(earlier), certificate)
    signature = key.sign(message, ec.ECDSA(hashes.SHA256()))
    entry = {
        "role": role, "purpose": purpose,
        "certificate": certificate_pem(certificate).decode("ascii"),
        "signature": base64.b64encode(signature).decode("ascii"),
    }
    return {"offer": bundle["offer"], "signatures": [*earlier, entry]}


def check_signatures(bundle, trust, expected_count, now=None, allow_lapsed=False) -> list:
    """Verify every certificate and signature. Returns lapsed-certificate warnings."""
    signatures = _check_bundle_format(bundle)
    if len(signatures) != expected_count:
        raise HireTrueError("WRONG_SIGNATURE_COUNT",
                            f"expected {expected_count} signatures, found {len(signatures)}")
    warnings = []
    for stage, entry in enumerate(signatures):
        warnings += _check_entry(bundle["offer"], signatures, stage, entry, trust, now, allow_lapsed)
    return warnings


def _check_bundle_format(bundle) -> list:
    if not isinstance(bundle, dict) or set(bundle) != {"offer", "signatures"}:
        raise _bad("a signed offer needs exactly 'offer' and 'signatures'")
    check_offer_format(bundle["offer"])
    entries = bundle["signatures"]
    fields = {"role", "purpose", "certificate", "signature"}
    if not isinstance(entries, list) or not all(
            isinstance(entry, dict) and set(entry) == fields
            and all(isinstance(value, str) for value in entry.values()) for entry in entries):
        raise _bad("signature entries are malformed")
    return entries


def _check_entry(offer, signatures, stage, entry, trust, now, allow_lapsed) -> list:
    role, purpose = STAGES[stage]
    if (entry["role"], entry["purpose"]) != (role, purpose):
        raise HireTrueError("WRONG_PURPOSE", f"signature {stage + 1} must be {role}/{purpose}")
    certificate = parse_certificate(entry["certificate"].encode("utf-8"))
    warnings = []
    if allow_lapsed:
        warnings = validate_allowing_lapsed(certificate, trust, role, now=now)
    else:
        validate(certificate, trust, role, now=now)
    message = _message(offer, signatures[:stage], stage, certificate)
    _verify_signature(certificate, entry["signature"], message, role)
    if role == "worker":
        _check_intended_worker(offer, certificate)
    return warnings


def _verify_signature(certificate, encoded, message, role) -> None:
    try:
        signature = base64.b64decode(encoded, validate=True)
        certificate.public_key().verify(signature, message, ec.ECDSA(hashes.SHA256()))
    except (InvalidSignature, ValueError):
        raise HireTrueError(
            "BAD_SIGNATURE", f"the {role} signature does not match this offer") from None


def _check_intended_worker(offer, certificate) -> None:
    if fingerprint(certificate) != offer["worker_fingerprint"]:
        raise HireTrueError("WRONG_WORKER", "this offer was made to a different worker")


def verify_offer(bundle, trust, now=None) -> None:
    """Verify an offer at any stage. An unaccepted offer must also be unexpired."""
    count = len(_check_bundle_format(bundle))
    if not 1 <= count <= len(STAGES):
        raise HireTrueError("WRONG_SIGNATURE_COUNT", "an offer needs 1 to 3 signatures")
    check_signatures(bundle, trust, count, now)
    if count < len(STAGES):  # once accepted, the "accept before" date has done its job
        _check_not_expired(bundle["offer"], now)


def _sign_as(role, bundle, key, certificate, trust, now) -> dict:
    validate(certificate, trust, role, now=now)
    require_matching_key(key, certificate)
    _check_not_expired(bundle["offer"], now)
    return add_signature(bundle, key, certificate)


def sign_offer(offer, key, certificate, trust, now=None) -> dict:
    check_offer_format(offer)
    return _sign_as("employer", {"offer": offer, "signatures": []}, key, certificate, trust, now)


def endorse_offer(bundle, key, certificate, trust, now=None) -> dict:
    check_signatures(bundle, trust, 1, now)
    return _sign_as("agency", bundle, key, certificate, trust, now)


def check_can_accept(bundle, certificate, trust, record_folder, now=None) -> None:
    """Everything a worker needs checked before agreeing."""
    check_signatures(bundle, trust, 2, now)
    _check_not_expired(bundle["offer"], now)
    _check_intended_worker(bundle["offer"], certificate)
    if _record_path(record_folder, bundle["offer"]).exists():
        raise _replayed()


def cosign_offer(bundle, key, certificate, trust, record_folder, now=None) -> dict:
    check_can_accept(bundle, certificate, trust, record_folder, now)
    signed = _sign_as("worker", bundle, key, certificate, trust, now)
    _record_acceptance(record_folder, signed)
    return signed


def _record_path(folder, offer) -> Path:
    return Path(folder) / f"{offer['offer_id']}.json"


def _record_acceptance(folder, signed) -> None:
    """Keep one file per accepted offer; it is also the worker's own copy."""
    try:
        # write_new is atomic, so two simultaneous attempts cannot both succeed.
        write_new(_record_path(folder, signed["offer"]), pretty_json(signed))
    except HireTrueError as error:
        raise (_replayed() if error.code == "FILE_EXISTS" else error) from None


def _replayed():
    return HireTrueError("OFFER_REPLAYED", "this offer ID has already been accepted")
