"""Each required attack, checked for the exact reason it fails."""
from datetime import timedelta

from conftest import NOW, World

from hiretrue import encryption, keystore, offers
from hiretrue.compare import compare_contracts


def forge(world, employer, agency=None):
    """Sign without any of the honest checks, as an attacker would."""
    bundle = offers.add_signature(
        {"offer": world.offer(), "signatures": []}, employer.key, employer.cert)
    return offers.add_signature(bundle, agency.key, agency.cert) if agency else bundle


def test_swapped_contract(world, tmp_path):
    original = world.accepted(tmp_path)
    worse = {**original["offer"], "salary_minor_units": 90000}
    found, _ = compare_contracts(original, worse, world.trust, NOW)
    assert [(item.term, item.old, item.new) for item in found] == [
        ("salary_minor_units", 250000, 90000)]


def test_forged_signature(world, rejects):
    mallory = world.person("Mallory", "worker")
    mallory.cert = world.employer.cert  # certificates are public, so anyone can attach one
    rejects("BAD_SIGNATURE", offers.verify_offer, forge(world, mallory), world.trust, NOW)


def test_fake_ca(world, rejects):
    fake = World()  # same names, different keys
    bundle = forge(world, fake.employer, fake.agency)
    rejects("BAD_CHAIN", offers.verify_offer, bundle, world.trust, NOW)


def test_revoked_agency(world, tmp_path, rejects):
    bundle = world.endorsed()
    world.revoke(world.agency)
    rejects("CERT_REVOKED", world.accepted, tmp_path, bundle)
    assert list(tmp_path.iterdir()) == []


def test_expired_certificate(world, rejects):
    employer = world.person("Old Employer", "employer", days=1)
    bundle = forge(world, employer, world.agency)
    rejects("CERT_EXPIRED", offers.verify_offer, bundle, world.trust, NOW + timedelta(days=2))


def test_wrong_role(world, rejects):
    mallory = world.person("Mallory", "worker")
    bundle = forge(world, world.employer, mallory)
    rejects("WRONG_ROLE", offers.verify_offer, bundle, world.trust, NOW)


def test_replayed_offer(world, tmp_path, rejects):
    bundle = world.endorsed()
    world.accepted(tmp_path, bundle)
    rejects("OFFER_REPLAYED", world.accepted, tmp_path, bundle)


def test_wrong_person_decrypting(world, rejects):
    envelope = encryption.encrypt(
        b"secret", world.offer()["offer_id"], world.employer_box.cert, world.trust, NOW)
    rejects("DECRYPT_FAILED", encryption.unseal, envelope, keystore.new_encryption_key())
