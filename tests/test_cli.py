"""Run the real CLI from start to finish. Only the hidden prompt is replaced."""
import json

import pytest
from conftest import PASSPHRASE

from hiretrue import cli


@pytest.fixture
def run(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr("getpass.getpass", lambda prompt: PASSPHRASE)
    return lambda command, *extra: cli.main([*command.split(), *extra])


def set_up(run):
    assert run("ca-init --root-key root.key --issuing-key issuing.key --trust trust") == 0
    for name, role, kind in (("employer", "employer", "signing"), ("box", "employer", "encryption"),
                             ("agency", "agency", "signing"), ("worker", "worker", "signing")):
        assert run(f"keygen --type {kind} --key {name}.key --public {name}.pub") == 0
        assert run(f"issue --issuing-key issuing.key --trust trust --public {name}.pub "
                   f"--name {name} --role {role} --out {name}.crt") == 0


def make_contract(run):
    assert run("new-offer --job Welder --salary-minor-units 250000 --currency AED "
               "--hours-per-week 48 --country UAE --worker-cert worker.crt --trust trust "
               "--other housing=free --out offer.json") == 0
    assert run("sign --in offer.json --key employer.key --cert employer.crt --trust trust "
               "--out signed.json") == 0
    assert run("endorse --in signed.json --key agency.key --cert agency.crt --trust trust "
               "--out endorsed.json") == 0
    return run("cosign --in endorsed.json --key worker.key --cert worker.crt --trust trust "
               "--record record --out final.json")


def test_whole_story(run, tmp_path, capsys):
    set_up(run)
    assert make_contract(run) == 0
    assert run("verify --in final.json --trust trust") == cli.SAME
    compare = "compare --original final.json --trust trust --later "
    assert run(compare + "offer.json") == cli.SAME

    offer = json.loads((tmp_path / "offer.json").read_text())
    (tmp_path / "worse.json").write_text(json.dumps({**offer, "salary_minor_units": 1200.50}))
    capsys.readouterr()
    assert run(compare + "worse.json") == cli.DIFFERENT
    assert 'salary_minor_units: 250000 -> "1200.5"' in capsys.readouterr().out

    again = ("cosign --in endorsed.json --key worker.key --cert worker.crt --trust trust "
             "--record record --out again.json")
    assert run(again) == cli.REJECTED
    assert "OFFER_REPLAYED" in capsys.readouterr().err

    (tmp_path / "scan.txt").write_bytes(b"fake passport")
    offer_id = offer["offer_id"]
    assert run(f"encrypt --in scan.txt --offer-id {offer_id} --recipient box.crt --trust trust "
               "--out scan.enc") == 0
    assert run(f"decrypt --in scan.enc --offer-id {offer_id} --key box.key --cert box.crt "
               "--trust trust --out opened.txt") == 0
    assert (tmp_path / "opened.txt").read_bytes() == b"fake passport"

    assert run("revoke --ca-key issuing.key --trust trust --cert agency.crt") == 0
    assert run("refresh-crl --ca-key issuing.key --trust trust") == 0
    assert run("refresh-crl --ca root --ca-key root.key --trust trust") == 0
    assert run("verify --in final.json --trust trust") == cli.REJECTED
    capsys.readouterr()
    assert run(compare + "offer.json") == cli.SAME_WITH_WARNING
    assert "WARNING: [CERT_REVOKED]" in capsys.readouterr().out

    assert run("revoke --ca root --ca-key root.key --trust trust --cert trust/issuing.crt") == 0
    capsys.readouterr()
    assert run("verify --in final.json --trust trust") == cli.REJECTED
    assert "CA_REVOKED" in capsys.readouterr().err


def test_errors_are_clean(run, tmp_path, monkeypatch, capsys):
    set_up(run)
    capsys.readouterr()
    monkeypatch.setattr("getpass.getpass", lambda prompt: "definitely wrong one")
    assert run("refresh-crl --ca-key issuing.key --trust trust") == cli.REJECTED
    error = capsys.readouterr().err
    assert "WRONG_PASSPHRASE" in error and "definitely wrong one" not in error
    assert run("ca-init --root-key root.key --issuing-key issuing.key --trust trust") == cli.REJECTED
    assert run("verify --in nothing.json --trust trust") == cli.REJECTED


def test_mismatched_new_passphrases(run, tmp_path, monkeypatch, capsys):
    answers = iter(["first passphrase", "other passphrase"])
    monkeypatch.setattr("getpass.getpass", lambda prompt: next(answers))
    assert run("keygen --key a.key --public a.pub") == cli.REJECTED
    assert "PASSPHRASE_MISMATCH" in capsys.readouterr().err
    assert not (tmp_path / "a.key").exists()


def test_no_passphrase_option(run, capsys):
    with pytest.raises(SystemExit):
        run("keygen --key a.key --public a.pub --passphrase secret")
