import copy
from datetime import timedelta

import pytest
from conftest import NOW

from hiretrue import offers


def test_full_flow(world, tmp_path):
    bundle = world.accepted(tmp_path)
    offers.verify_offer(bundle, world.trust, NOW)
    assert [entry["role"] for entry in bundle["signatures"]] == ["employer", "agency", "worker"]
    assert (tmp_path / f"{bundle['offer']['offer_id']}.json").exists()


@pytest.mark.parametrize("field,value", [
    ("salary_minor_units", 1), ("job", "Cleaner"), ("currency", "USD"), ("hours_per_week", 80),
    ("country", "Elsewhere"), ("expires_at", "2031-01-01T00:00:00Z"),
    ("offer_id", "00000000-0000-0000-0000-000000000000"), ("other_terms", {})])
def test_any_changed_field_breaks_signature(world, field, value, rejects):
    bundle = copy.deepcopy(world.endorsed())
    bundle["offer"][field] = value
    rejects("BAD_SIGNATURE", offers.verify_offer, bundle, world.trust, NOW)


@pytest.mark.parametrize("change", [
    {"salary_minor_units": 1.5}, {"salary_minor_units": True}, {"salary_minor_units": -5},
    {"currency": "aed"}, {"hours_per_week": 200}, {"job": " "}, {"offer_id": "../../evil"},
    {"expires_at": "tomorrow"}, {"other_terms": {"x": 1}}, {"worker_fingerprint": "ab"},
    {"unexpected": "x"}])
def test_bad_offer_formats(world, change, rejects):
    rejects("BAD_FORMAT", offers.check_offer_format, {**world.offer(), **change})


def test_later_signature_covers_earlier_ones(world, tmp_path, rejects):
    """A second genuine employer signature cannot replace the one that was endorsed."""
    bundle = world.accepted(tmp_path)
    bundle["signatures"][0] = world_resign(world, bundle)
    rejects("BAD_SIGNATURE", offers.verify_offer, bundle, world.trust, NOW)
    # The employer part alone is genuine, so the failure came from the link.
    offers.verify_offer({"offer": bundle["offer"], "signatures": bundle["signatures"][:1]},
                        world.trust, NOW)


def world_resign(world, bundle):
    fresh = {"offer": bundle["offer"], "signatures": []}
    return offers.add_signature(fresh, world.employer.key, world.employer.cert)["signatures"][0]


def test_signature_cannot_be_reused_for_other_purpose(world, rejects):
    bundle = world.signed()
    entry = {**bundle["signatures"][0], "role": "agency", "purpose": "endorse-offer"}
    reused = {"offer": bundle["offer"], "signatures": [bundle["signatures"][0], entry]}
    rejects("WRONG_ROLE", offers.verify_offer, reused, world.trust, NOW)
    # With a real agency certificate attached, the signature itself still fails.
    entry["certificate"] = world.endorsed()["signatures"][1]["certificate"]
    rejects("BAD_SIGNATURE", offers.verify_offer, reused, world.trust, NOW)
    mislabelled = {"offer": bundle["offer"], "signatures": [{**entry}]}
    rejects("WRONG_PURPOSE", offers.verify_offer, mislabelled, world.trust, NOW)


def test_signature_count(world, tmp_path, rejects):
    args = (world.worker.key, world.worker.cert, world.trust, tmp_path, NOW)
    rejects("WRONG_SIGNATURE_COUNT", offers.cosign_offer, world.signed(), *args)
    done = world.accepted(tmp_path)
    rejects("WRONG_SIGNATURE_COUNT", offers.verify_offer,
            {"offer": done["offer"], "signatures": []}, world.trust, NOW)
    four = {"offer": done["offer"], "signatures": done["signatures"] * 2}
    rejects("WRONG_SIGNATURE_COUNT", offers.verify_offer, four, world.trust, NOW)


def test_expired_offer(world, tmp_path, rejects):
    bundle, later = world.endorsed(), NOW + timedelta(days=15)
    world.refresh_crls(later)
    rejects("OFFER_EXPIRED", offers.verify_offer, bundle, world.trust, later)
    rejects("OFFER_EXPIRED", offers.cosign_offer, bundle, world.worker.key, world.worker.cert,
            world.trust, tmp_path, later)


def test_accepted_offer_still_verifies_after_offer_expiry(world, tmp_path):
    bundle, later = world.accepted(tmp_path), NOW + timedelta(days=15)
    world.refresh_crls(later)
    offers.verify_offer(bundle, world.trust, later)


def test_offer_for_another_worker(world, tmp_path, rejects):
    other = world.person("Other", "worker")
    bundle = world.endorsed()
    rejects("WRONG_WORKER", offers.cosign_offer, bundle, other.key, other.cert,
            world.trust, tmp_path, NOW)
    forced = offers.add_signature(bundle, other.key, other.cert)
    rejects("WRONG_WORKER", offers.verify_offer, forced, world.trust, NOW)


def test_key_must_match_certificate(world, rejects):
    rejects("KEY_MISMATCH", offers.sign_offer, world.offer(), world.agency.key,
            world.employer.cert, world.trust, NOW)


@pytest.mark.parametrize("bundle", [{}, {"offer": {}, "signatures": []}, []])
def test_malformed_bundle(world, bundle, rejects):
    rejects("BAD_FORMAT", offers.verify_offer, bundle, world.trust, NOW)


def test_malformed_entries(world, rejects):
    bundle = world.signed()
    for change, code in (({"signature": "!!"}, "BAD_SIGNATURE"),
                         ({"certificate": "x"}, "BAD_FORMAT"), ({"signature": 5}, "BAD_FORMAT")):
        bad = {"offer": bundle["offer"], "signatures": [{**bundle["signatures"][0], **change}]}
        rejects(code, offers.verify_offer, bad, world.trust, NOW)
