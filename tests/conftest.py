"""Shared test setup: a small fake labour market built with the real code."""
from datetime import datetime, timedelta, timezone

import pytest

from hiretrue import ca, crl, keystore, offers
from hiretrue.errors import HireTrueError
from hiretrue.validation import TrustStore

NOW = datetime(2030, 1, 1, 12, 0, tzinfo=timezone.utc)
PASSPHRASE = "throwaway-test-passphrase"


class Person:
    def __init__(self, world, name, role, encryption=False, days=365):
        self.key = keystore.new_encryption_key() if encryption else keystore.new_signing_key()
        self.cert = ca.issue_certificate(
            world.trust.issuing, world.issuing_key, self.key.public_key(), name, role, NOW, days)


class World:
    def __init__(self):
        self.root_key, self.issuing_key = keystore.new_signing_key(), keystore.new_signing_key()
        root = ca.create_root(self.root_key, NOW)
        issuing = ca.create_issuing_ca(root, self.root_key, self.issuing_key.public_key(), NOW)
        self.trust = TrustStore(root, issuing, crl.create_crl(root, self.root_key, NOW, 30),
                                crl.create_crl(issuing, self.issuing_key, NOW))
        self.employer = Person(self, "Employer", "employer")
        self.employer_box = Person(self, "Employer", "employer", encryption=True)
        self.agency = Person(self, "Agency", "agency")
        self.worker = Person(self, "Worker", "worker")

    def person(self, *args, **kwargs):
        return Person(self, *args, **kwargs)

    def revoke(self, person):
        self.trust.issuing_crl = crl.update_crl(
            self.trust.issuing, self.issuing_key, self.trust.issuing_crl, person.cert, NOW)

    def refresh_crls(self, now):
        self.trust.root_crl = crl.create_crl(self.trust.root, self.root_key, now)
        self.trust.issuing_crl = crl.update_crl(
            self.trust.issuing, self.issuing_key, self.trust.issuing_crl, now=now)

    def offer(self, **changes):
        values = dict(job="Welder", salary_minor_units=250000, currency="AED", hours_per_week=48,
                      country="UAE", expires_at=NOW + timedelta(days=14),
                      worker_cert=self.worker.cert, other_terms={"housing": "free"})
        return offers.new_offer(**{**values, **changes})

    def signed(self, **changes):
        return offers.sign_offer(
            self.offer(**changes), self.employer.key, self.employer.cert, self.trust, NOW)

    def endorsed(self, **changes):
        return offers.endorse_offer(
            self.signed(**changes), self.agency.key, self.agency.cert, self.trust, NOW)

    def accepted(self, record, bundle=None):
        return offers.cosign_offer(bundle or self.endorsed(), self.worker.key, self.worker.cert,
                                   self.trust, record, NOW)


@pytest.fixture
def world():
    return World()


@pytest.fixture
def rejects():
    """Assert that code is rejected for one exact reason."""
    def check(code, function, *args, **kwargs):
        with pytest.raises(HireTrueError) as caught:
            function(*args, **kwargs)
        assert caught.value.code == code, str(caught.value)
    return check
