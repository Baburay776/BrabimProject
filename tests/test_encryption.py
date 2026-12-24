import base64
from datetime import timedelta

import pytest
from conftest import NOW

from hiretrue import encryption

OFFER_ID = "11111111-2222-3333-4444-555555555555"
SECRET = b"fake passport scan \x00\xff"


@pytest.fixture
def sealed(world):
    return encryption.encrypt(SECRET, OFFER_ID, world.employer_box.cert, world.trust, NOW)


def open_as(world, envelope, person, offer_id=OFFER_ID, now=NOW):
    return encryption.decrypt(envelope, person.key, person.cert, offer_id, world.trust, now)


def test_round_trip(world, sealed):
    assert open_as(world, sealed, world.employer_box) == (SECRET, [])
    empty = encryption.encrypt(b"", OFFER_ID, world.employer_box.cert, world.trust, NOW)
    assert open_as(world, empty, world.employer_box)[0] == b""


def test_every_file_uses_fresh_key_and_nonce(world, sealed):
    again = encryption.encrypt(SECRET, OFFER_ID, world.employer_box.cert, world.trust, NOW)
    for field in ("ephemeral_public_key", "nonce", "ciphertext"):
        assert again[field] != sealed[field]


def test_wrong_person(world, sealed, rejects):
    other = world.person("Other", "employer", encryption=True)
    rejects("WRONG_RECIPIENT", open_as, world, sealed, other)
    rejects("DECRYPT_FAILED", encryption.unseal, sealed, other.key)


@pytest.mark.parametrize("field", ["ciphertext", "nonce", "ephemeral_public_key"])
def test_tampered_bytes(world, sealed, field, rejects):
    raw = bytearray(base64.b64decode(sealed[field]))
    raw[0] ^= 1
    sealed[field] = base64.b64encode(raw).decode()
    rejects("DECRYPT_FAILED", open_as, world, sealed, world.employer_box)


def test_associated_data_is_bound(world, sealed, rejects):
    other_id = OFFER_ID.replace("1", "9")
    rejects("WRONG_OFFER", open_as, world, sealed, world.employer_box, other_id)
    # Relabelling the file gets past the simple check but not past AES-GCM.
    relabelled = {**sealed, "offer_id": other_id}
    rejects("DECRYPT_FAILED", open_as, world, relabelled, world.employer_box, other_id)
    relabelled = {**sealed, "recipient_fingerprint": "00" * 32}
    rejects("DECRYPT_FAILED", encryption.unseal, relabelled, world.employer_box.key)


def test_malformed(world, sealed, rejects):
    rejects("BAD_FORMAT", open_as, world, {}, world.employer_box)
    rejects("DECRYPT_FAILED", open_as, world, {**sealed, "nonce": "!"}, world.employer_box)
    rejects("DECRYPT_FAILED", open_as, world, {**sealed, "nonce": ""}, world.employer_box)


def test_recipient_must_be_valid(world, rejects):
    seal = encryption.encrypt
    rejects("WRONG_KEY_USAGE", seal, SECRET, OFFER_ID, world.employer.cert, world.trust, NOW)
    rejects("WRONG_KEY_USAGE", seal, SECRET, OFFER_ID, world.worker.cert, world.trust, NOW)
    world.revoke(world.employer_box)
    rejects("CERT_REVOKED", seal, SECRET, OFFER_ID, world.employer_box.cert, world.trust, NOW)


def test_expired_owner_can_read_old_file_with_warning(world, sealed):
    later = NOW + timedelta(days=400)
    world.refresh_crls(later)
    data, warnings = open_as(world, sealed, world.employer_box, now=later)
    assert data == SECRET and [item.code for item in warnings] == ["CERT_EXPIRED"]
