from datetime import timedelta

import pytest
from conftest import NOW, World
from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import ec

from hiretrue import ca, crl, keystore
from hiretrue.validation import certificate_role, load_trust, validate


def extension(certificate, kind):
    return certificate.extensions.get_extension_for_class(kind)


def test_extensions(world):
    root, issuing, user = world.trust.root, world.trust.issuing, world.employer.cert
    for certificate, is_ca, length in ((root, True, 1), (issuing, True, 0), (user, False, None)):
        basic = extension(certificate, x509.BasicConstraints)
        usage = extension(certificate, x509.KeyUsage)
        assert basic.critical and usage.critical
        assert (basic.value.ca, basic.value.path_length) == (is_ca, length)
        assert usage.value.key_cert_sign == usage.value.crl_sign == is_ca
        assert usage.value.digital_signature != is_ca
    for child, parent in ((issuing, root), (user, issuing)):
        assert (extension(child, x509.AuthorityKeyIdentifier).value.key_identifier
                == extension(parent, x509.SubjectKeyIdentifier).value.digest)


def test_valid_users(world):
    for person, role in ((world.employer, "employer"), (world.agency, "agency"),
                         (world.worker, "worker")):
        validate(person.cert, world.trust, role, now=NOW)
        assert certificate_role(person.cert) == role
    validate(world.employer_box.cert, world.trust, "employer", "encryption", NOW)


def test_wrong_role_and_wrong_usage(world, rejects):
    rejects("WRONG_ROLE", validate, world.worker.cert, world.trust, "employer", now=NOW)
    rejects("WRONG_KEY_USAGE", validate, world.employer_box.cert, world.trust, "employer", now=NOW)
    rejects("WRONG_KEY_USAGE", validate, world.employer.cert, world.trust, "employer",
            "encryption", NOW)


def test_ca_refuses_bad_requests(world, rejects):
    def issue(key, role="employer", name="X", days=1):
        return ca.issue_certificate(
            world.trust.issuing, world.issuing_key, key.public_key(), name, role, NOW, days)
    rejects("BAD_ROLE", issue, keystore.new_signing_key(), role="king")
    rejects("BAD_ROLE", issue, keystore.new_encryption_key(), role="worker")
    rejects("BAD_KEY", issue, ec.generate_private_key(ec.SECP384R1()))
    rejects("BAD_FORMAT", issue, keystore.new_signing_key(), name="")
    rejects("BAD_FORMAT", issue, keystore.new_signing_key(), days=0)


def test_dates(world, rejects):
    short = world.person("Short", "worker", days=1)
    validate(short.cert, world.trust, "worker", now=NOW + timedelta(days=1))
    rejects("CERT_EXPIRED", validate, short.cert, world.trust, "worker",
            now=NOW + timedelta(days=1, seconds=1))
    future = ca.issue_certificate(world.trust.issuing, world.issuing_key,
                                  short.key.public_key(), "F", "worker", NOW + timedelta(days=2))
    rejects("CERT_NOT_YET_VALID", validate, future, world.trust, "worker", now=NOW)
    with pytest.raises(ValueError):
        validate(short.cert, world.trust, "worker", now=NOW.replace(tzinfo=None))


def test_expired_issuing_ca(world, rejects):
    later = NOW + timedelta(days=1826)
    world.refresh_crls(later)
    rejects("CA_EXPIRED", validate, world.worker.cert, world.trust, "worker", now=later)


def test_fake_ca(world, rejects):
    fake = World()
    rejects("BAD_CHAIN", validate, fake.employer.cert, world.trust, "employer", now=NOW)
    # Swapping in the attacker's issuing CA does not help: the root did not sign it.
    world.trust.issuing, world.trust.issuing_crl = fake.trust.issuing, fake.trust.issuing_crl
    rejects("BAD_CHAIN", validate, fake.employer.cert, world.trust, "employer", now=NOW)


def test_user_cannot_act_as_ca(world, rejects):
    rogue = ca.issue_certificate(world.worker.cert, world.worker.key,
                                 keystore.new_signing_key().public_key(), "Rogue", "employer", NOW)
    rejects("BAD_CHAIN", validate, rogue, world.trust, "employer", now=NOW)
    # Even when the user certificate is installed as the issuing CA.
    world.trust.issuing = world.worker.cert
    rejects("BAD_CHAIN", validate, rogue, world.trust, "employer", now=NOW)


def test_ca_certificate_is_not_a_user(world, rejects):
    extra = ca._build(ca._name("Extra", "employer"), keystore.new_signing_key().public_key(),
                      world.trust.issuing.subject, world.issuing_key, NOW, NOW + timedelta(days=5),
                      x509.BasicConstraints(ca=True, path_length=0),
                      ca._key_usage("digital_signature", "key_cert_sign", "crl_sign"))
    rejects("BAD_EXTENSIONS", validate, extra, world.trust, "employer", now=NOW)


def test_revoked_user(world, rejects):
    world.revoke(world.agency)
    rejects("CERT_REVOKED", validate, world.agency.cert, world.trust, "agency", now=NOW)
    validate(world.employer.cert, world.trust, "employer", now=NOW)


def test_revocation_survives_later_updates(world, rejects):
    world.revoke(world.agency)
    world.revoke(world.employer)
    world.revoke(world.employer)  # repeating is harmless
    assert len(list(world.trust.issuing_crl)) == 2
    number = world.trust.issuing_crl.extensions.get_extension_for_class(x509.CRLNumber).value
    assert number.crl_number == 4
    rejects("CERT_REVOKED", validate, world.agency.cert, world.trust, "agency", now=NOW)


def test_revoked_issuing_ca(world, rejects):
    world.trust.root_crl = crl.update_crl(
        world.trust.root, world.root_key, world.trust.root_crl, world.trust.issuing, NOW)
    rejects("CA_REVOKED", validate, world.worker.cert, world.trust, "worker", now=NOW)


@pytest.mark.parametrize("name", ["root_crl", "issuing_crl"])
def test_crl_problems_fail_closed(world, rejects, name):
    good = getattr(world.trust, name)
    issuer, key = ((world.trust.root, world.root_key) if name == "root_crl"
                   else (world.trust.issuing, world.issuing_key))

    def expect(code, bad):
        setattr(world.trust, name, bad)
        rejects(code, validate, world.worker.cert, world.trust, "worker", now=NOW)

    expect("CRL_MISSING", None)
    expect("CRL_BAD_SIGNATURE", crl.create_crl(issuer, keystore.new_signing_key(), NOW))
    expect("CRL_STALE", crl.create_crl(issuer, key, NOW - timedelta(days=10), days=7))
    expect("CRL_STALE", crl.create_crl(issuer, key, NOW + timedelta(days=1)))
    setattr(world.trust, name, good)
    validate(world.worker.cert, world.trust, "worker", now=NOW)


def test_crls_cannot_be_swapped(world, rejects):
    world.trust.issuing_crl = world.trust.root_crl
    rejects("CRL_BAD_SIGNATURE", validate, world.worker.cert, world.trust, "worker", now=NOW)


def test_ca_refuses_bad_crl_updates(world, rejects):
    trust, key = world.trust, world.issuing_key
    forged = crl.create_crl(trust.issuing, keystore.new_signing_key(), NOW)
    rejects("CRL_BAD_SIGNATURE", crl.update_crl, trust.issuing, key, forged)
    rejects("BAD_CHAIN", crl.update_crl, trust.issuing, key, trust.issuing_crl, World().worker.cert)


def test_load_trust_folder(world, tmp_path, rejects):
    (tmp_path / "root.crt").write_bytes(ca.certificate_pem(world.trust.root))
    (tmp_path / "issuing.crt").write_bytes(ca.certificate_pem(world.trust.issuing))
    (tmp_path / "root.crl").write_bytes(crl.crl_pem(world.trust.root_crl))
    rejects("CRL_MISSING", validate, world.worker.cert, load_trust(tmp_path), "worker", now=NOW)
    (tmp_path / "issuing.crl").write_bytes(b"rubbish")
    rejects("BAD_FORMAT", load_trust, tmp_path)
