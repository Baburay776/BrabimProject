import copy
from datetime import timedelta

import pytest
from conftest import NOW

from hiretrue.compare import compare_contracts, find_differences


@pytest.fixture
def original(world, tmp_path):
    return world.accepted(tmp_path)


def test_same_contract(world, original):
    assert compare_contracts(original, original["offer"], world.trust, NOW) == ([], [])
    assert compare_contracts(original, original, world.trust, NOW) == ([], [])


def test_changed_added_removed(world, original):
    later = copy.deepcopy(original["offer"])
    later["salary_minor_units"] = 120000
    del later["other_terms"]["housing"]
    later["other_terms"]["deduction"] = "300 per month"
    found, warnings = compare_contracts(original, later, world.trust, NOW)
    assert [(item.kind, item.term, item.old, item.new) for item in found] == [
        ("added", "other_terms.deduction", None, "300 per month"),
        ("removed", "other_terms.housing", "free", None),
        ("changed", "salary_minor_units", 250000, 120000)]
    assert str(found[2]) == "CHANGED  salary_minor_units: 250000 -> 120000"
    assert warnings == []


def test_type_changes_and_empty_values_are_noticed():
    assert find_differences({"a": 1}, {"a": True})[0].kind == "changed"
    assert find_differences({"a": 1}, {"a": "1"})[0].kind == "changed"
    assert find_differences({}, {"a": {}})[0].kind == "added"
    assert find_differences({"a": {"b": 1}}, {"a.b": 1}) != []


def test_output_cannot_control_terminal():
    text = str(find_differences({}, {"a\x1b[2J": "\x1b[2J"})[0])
    assert "\x1b" not in text


def test_tampered_original_is_refused(world, original, rejects):
    original["offer"]["salary_minor_units"] = 1
    rejects("BAD_SIGNATURE", compare_contracts, original, original["offer"], world.trust, NOW)


def test_original_must_be_cosigned(world, rejects):
    bundle = world.endorsed()
    rejects("WRONG_SIGNATURE_COUNT", compare_contracts, bundle, bundle["offer"], world.trust, NOW)


def test_revoked_and_expired_still_show_differences(world, original):
    world.revoke(world.agency)
    later = NOW + timedelta(days=400)
    world.refresh_crls(later)
    changed = {**original["offer"], "hours_per_week": 80}
    found, warnings = compare_contracts(original, changed, world.trust, later)
    assert [item.term for item in found] == ["hours_per_week"]
    assert sorted(item.code for item in warnings) == ["CERT_EXPIRED"] * 3 + ["CERT_REVOKED"]


def test_missing_crl_stops_comparison(world, original, rejects):
    world.trust.issuing_crl = None
    rejects("CRL_MISSING", compare_contracts, original, original["offer"], world.trust, NOW)
