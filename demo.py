"""The whole HireTrue story, then 8 attacks. Fake data, temporary folder, real code."""
import sys
import tempfile
from datetime import datetime, timedelta, timezone
from pathlib import Path

from hiretrue import ca, crl, keystore, offers
from hiretrue.compare import compare_contracts
from hiretrue.encryption import decrypt, encrypt, unseal
from hiretrue.errors import HireTrueError
from hiretrue.validation import TrustStore

PASSPHRASE = "throwaway-demo-passphrase"  # fake people only; never do this with real keys
NOW = datetime.now(timezone.utc)


class User:
    """A person whose key is saved encrypted and loaded back, as in real use."""

    def __init__(self, folder, authority, name, role, encryption=False, days=365):
        path = Path(folder) / f"{name}-{'encryption' if encryption else 'signing'}.key"
        new = keystore.new_encryption_key() if encryption else keystore.new_signing_key()
        keystore.save_private_key(path, new, PASSPHRASE)
        self.key = keystore.load_private_key(path, PASSPHRASE)
        self.cert = ca.issue_certificate(authority.trust.issuing, authority.issuing_key,
                                         self.key.public_key(), name, role, NOW, days)


class Authority:
    """Root CA, issuing CA and their first (empty) revocation lists."""

    def __init__(self):
        root_key, self.issuing_key = keystore.new_signing_key(), keystore.new_signing_key()
        root = ca.create_root(root_key, NOW)
        issuing = ca.create_issuing_ca(root, root_key, self.issuing_key.public_key(), NOW)
        self.trust = TrustStore(root, issuing, crl.create_crl(root, root_key, NOW),
                                crl.create_crl(issuing, self.issuing_key, NOW))

    def trust_after_revoking(self, certificate):
        updated = crl.update_crl(self.trust.issuing, self.issuing_key, self.trust.issuing_crl,
                                 certificate, NOW)
        return TrustStore(self.trust.root, self.trust.issuing, self.trust.root_crl, updated)


def make_offer(worker):
    return offers.new_offer("Welder", 250000, "AED", 48, "UAE", NOW + timedelta(days=14),
                            worker.cert, {"salary_period": "month", "housing": "free"})


def forge(offer, *signers):
    """Mallory signs directly, skipping every honest check."""
    bundle = {"offer": offer, "signatures": []}
    for key, certificate in signers:
        bundle = offers.add_signature(bundle, key, certificate)
    return bundle


def attack_blocked(name, expected_code, attack) -> bool:
    """Only the expected rejection counts. Any other outcome is a failure."""
    try:
        attack()
    except HireTrueError as reason:
        if reason.code == expected_code:
            print(f"  BLOCKED      {name}\n               {reason}")
            return True
        print(f"  NOT BLOCKED AS EXPECTED  {name}: wanted {expected_code}, got {reason}")
        return False
    print(f"  NOT BLOCKED  {name}: the attack succeeded!")
    return False


def reject_swapped_contract(original, later, trust):
    """Turn any reported difference into a rejection the demo can print."""
    differences, _ = compare_contracts(original, later, trust, NOW)
    if differences:
        details = "; ".join(str(item) for item in differences)
        raise HireTrueError("CONTRACT_CHANGED", details)


def run_story(folder):
    print("THE HONEST STORY")
    authority = Authority()
    trust = authority.trust
    print("  1. The labour authority creates a root CA and an issuing CA")
    people = {
        "employer": User(folder, authority, "Gulf Fabrication (fake)", "employer"),
        "mailbox": User(folder, authority, "Gulf Fabrication (fake)", "employer", encryption=True),
        "agency": User(folder, authority, "Honest Agency (fake)", "agency"),
        "worker": User(folder, authority, "Asha (fake)", "worker"),
        # Mallory holds one genuine certificate, but only as a worker.
        "mallory": User(folder, authority, "Mallory (fake)", "worker"),
    }
    employer, agency, worker = people["employer"], people["agency"], people["worker"]
    print("  2. It certifies an employer, an agency and a worker")
    signed = offers.sign_offer(make_offer(worker), employer.key, employer.cert, trust, NOW)
    print("  3. The employer signs an offer: 2500.00 AED a month, 48 hours a week")
    endorsed = offers.endorse_offer(signed, agency.key, agency.cert, trust, NOW)
    print("  4. The agency verifies and endorses it")
    accepted = offers.cosign_offer(
        endorsed, worker.key, worker.cert, trust, folder / "record", NOW)
    offers.verify_offer(accepted, trust, NOW)
    print("  5. The worker verifies both signatures and co-signs")
    reject_swapped_contract(accepted, accepted["offer"], trust)
    print("  6. The same contract shown abroad matches")
    offer_id, box = accepted["offer"]["offer_id"], people["mailbox"]
    envelope = encrypt(b"FAKE PASSPORT 000000", offer_id, box.cert, trust, NOW)
    opened, _ = decrypt(envelope, box.key, box.cert, offer_id, trust, NOW)
    if opened != b"FAKE PASSPORT 000000":
        raise RuntimeError("decryption returned the wrong data")
    print("  7. The worker encrypts a passport scan; the employer decrypts it")
    return authority, people, endorsed, accepted, envelope


def run_attacks(folder, authority, people, endorsed, accepted, envelope) -> list:
    print("\nMALLORY'S ATTACKS")
    trust, offer = authority.trust, accepted["offer"]
    employer, agency, worker = people["employer"], people["agency"], people["worker"]
    mallory = people["mallory"]
    worse = {**offer, "salary_minor_units": 120000, "hours_per_week": 72,
             "other_terms": {"salary_period": "month", "deduction": "300 per month"}}
    fake = Authority()  # identical names, but Mallory's own keys
    fake_employer = User(folder / "fake", fake, "Gulf Fabrication (fake)", "employer")
    old_employer = User(folder, authority, "Closed Company (fake)", "employer", days=1)
    in_two_days = NOW + timedelta(days=2)

    def cosign(bundle, trust_now=trust, now=NOW, record="other-record"):
        return offers.cosign_offer(
            bundle, worker.key, worker.cert, trust_now, folder / record, now)

    genuine_agency = (agency.key, agency.cert)
    return [
        attack_blocked("1. Swapped contract", "CONTRACT_CHANGED",
                       lambda: reject_swapped_contract(accepted, worse, trust)),
        attack_blocked("2. Forged employer signature", "BAD_SIGNATURE", lambda: cosign(
            forge(offer, (mallory.key, employer.cert), genuine_agency))),
        attack_blocked("3. Certificate from a fake CA", "BAD_CHAIN", lambda: cosign(
            forge(offer, (fake_employer.key, fake_employer.cert), genuine_agency))),
        attack_blocked("4. Offer endorsed by a revoked agency", "CERT_REVOKED", lambda: cosign(
            endorsed, authority.trust_after_revoking(agency.cert))),
        attack_blocked("5. Employer certificate has expired", "CERT_EXPIRED", lambda: cosign(
            forge(offer, (old_employer.key, old_employer.cert), genuine_agency),
            now=in_two_days)),
        attack_blocked("6. Worker certificate used as an agency", "WRONG_ROLE", lambda: cosign(
            forge(offer, (employer.key, employer.cert), (mallory.key, mallory.cert)))),
        attack_blocked("7. Accepted offer replayed", "OFFER_REPLAYED",
                       lambda: cosign(endorsed, record="record")),
        attack_blocked("8. Wrong person decrypting", "DECRYPT_FAILED",
                       lambda: unseal(envelope, keystore.new_encryption_key())),
    ]


def main() -> int:
    with tempfile.TemporaryDirectory(prefix="hiretrue-demo-") as name:
        folder = Path(name)
        results = run_attacks(folder, *run_story(folder))
    print(f"\n{sum(results)} of {len(results)} attacks blocked")
    if not all(results):
        print("DEMO FAILED: at least one attack was not blocked")
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
