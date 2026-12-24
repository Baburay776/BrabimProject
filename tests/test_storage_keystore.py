import pytest
from conftest import PASSPHRASE
from cryptography.hazmat.primitives import serialization

from hiretrue import keystore, storage


@pytest.mark.parametrize("make", [keystore.new_signing_key, keystore.new_encryption_key])
def test_key_round_trip_is_encrypted(tmp_path, make):
    key, path = make(), tmp_path / "a.key"
    keystore.save_private_key(path, key, PASSPHRASE)
    data = path.read_bytes()
    plain = key.private_bytes(serialization.Encoding.DER, serialization.PrivateFormat.PKCS8,
                              serialization.NoEncryption())
    assert b"BEGIN ENCRYPTED PRIVATE KEY" in data and plain not in data
    loaded = keystore.load_private_key(path, PASSPHRASE)
    assert keystore.public_pem(loaded.public_key()) == keystore.public_pem(key.public_key())


def test_wrong_passphrase(tmp_path, rejects):
    keystore.save_private_key(tmp_path / "a.key", keystore.new_signing_key(), PASSPHRASE)
    rejects("WRONG_PASSPHRASE", keystore.load_private_key, tmp_path / "a.key", "not the passphrase")
    rejects("WRONG_PASSPHRASE", keystore.load_private_key, tmp_path / "a.key", "")


def test_short_passphrase_writes_nothing(tmp_path, rejects):
    rejects("WEAK_PASSPHRASE", keystore.save_private_key, tmp_path / "a.key",
            keystore.new_signing_key(), "short")
    assert not (tmp_path / "a.key").exists()


def test_existing_key_is_never_overwritten(tmp_path, rejects):
    path = tmp_path / "a.key"
    keystore.save_private_key(path, keystore.new_signing_key(), PASSPHRASE)
    before = path.read_bytes()
    rejects("FILE_EXISTS", keystore.save_private_key, path, keystore.new_signing_key(), PASSPHRASE)
    assert path.read_bytes() == before


def test_plaintext_key_is_refused(tmp_path, rejects):
    pem = keystore.new_signing_key().private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
    (tmp_path / "plain.key").write_bytes(pem)
    rejects("KEY_NOT_ENCRYPTED", keystore.load_private_key, tmp_path / "plain.key", PASSPHRASE)


def test_canonical_bytes_ignore_key_order():
    assert storage.canonical_bytes({"b": 1, "a": "é"}) == '{"a":"é","b":1}'.encode("utf-8")
    assert storage.canonical_bytes({"a": "é", "b": 1}) == '{"a":"é","b":1}'.encode("utf-8")


def test_ambiguous_json_is_rejected(rejects):
    for text in (b'{"a":1,"a":2}', b'{"a":1.5}', b'{"a":NaN}', b"[]", b"\xff", b"{"):
        rejects("BAD_FORMAT", storage.parse_json, text)
    rejects("BAD_FORMAT", storage.canonical_bytes, {"a": [1.5]})


def test_missing_file(tmp_path, rejects):
    rejects("FILE_UNREADABLE", storage.read_file, tmp_path / "none")
