"""Command line. Each command loads files, calls one feature and saves the result."""
import argparse
import getpass
import json
import sys
from datetime import timedelta
from pathlib import Path

from . import ca, compare, crl, encryption, keystore, offers
from .errors import HireTrueError
from .storage import parse_json, pretty_json, read_file, replace_file, write_new
from .validation import describe, load_trust, validate

SAME, DIFFERENT, REJECTED, SAME_WITH_WARNING = 0, 1, 2, 3


def _ask_new_passphrase(label) -> str:
    first = getpass.getpass(f"New passphrase for {label}: ")
    if first != getpass.getpass("Repeat it: "):
        raise HireTrueError("PASSPHRASE_MISMATCH", "the two passphrases were different")
    return first


def _load_key(path):
    return keystore.load_private_key(path, getpass.getpass(f"Passphrase for {path}: "))


def _require_absent(*paths) -> None:
    """Check outputs before starting, so we do not stop halfway."""
    for path in paths:
        if Path(path).exists():
            raise HireTrueError("FILE_EXISTS", f"{path} already exists; not overwriting it")


def _load_json(path) -> dict:
    return parse_json(read_file(path))


def cmd_ca_init(args):
    trust = Path(args.trust)
    names = ("root.crt", "issuing.crt", "root.crl", "issuing.crl")
    _require_absent(args.root_key, args.issuing_key, *(trust / name for name in names))
    root_key, issuing_key = keystore.new_signing_key(), keystore.new_signing_key()
    keystore.save_private_key(args.root_key, root_key, _ask_new_passphrase("the ROOT CA key"))
    keystore.save_private_key(
        args.issuing_key, issuing_key, _ask_new_passphrase("the ISSUING CA key"))
    root = ca.create_root(root_key)
    issuing = ca.create_issuing_ca(root, root_key, issuing_key.public_key())
    write_new(trust / "root.crt", ca.certificate_pem(root))
    write_new(trust / "issuing.crt", ca.certificate_pem(issuing))
    write_new(trust / "root.crl",
              crl.crl_pem(crl.create_crl(root, root_key, days=crl.ROOT_CRL_DAYS)))
    write_new(trust / "issuing.crl", crl.crl_pem(crl.create_crl(issuing, issuing_key)))
    print(f"CA ready. Keep {args.root_key} offline. Share only the folder {args.trust}.")


def cmd_keygen(args):
    _require_absent(args.key, args.public)
    make = keystore.new_signing_key if args.type == "signing" else keystore.new_encryption_key
    key = make()
    keystore.save_private_key(args.key, key, _ask_new_passphrase(args.key))
    write_new(args.public, keystore.public_pem(key.public_key()))
    print(f"Saved encrypted private key {args.key} and public key {args.public}")


def cmd_issue(args):
    _require_absent(args.out)
    trust = load_trust(args.trust)
    public_key = keystore.load_public_key(args.public)
    key = _load_key(args.issuing_key)
    keystore.require_matching_key(key, trust.issuing)
    certificate = ca.issue_certificate(
        trust.issuing, key, public_key, args.name, args.role, days=args.days)
    write_new(args.out, ca.certificate_pem(certificate))
    print(f"Certified {describe(certificate)} as {args.role}: {args.out}")


def _update_crl(args, revoke=None):
    trust = load_trust(args.trust)
    is_root = args.ca == "root"
    issuer = trust.root if is_root else trust.issuing
    old = trust.root_crl if is_root else trust.issuing_crl
    if old is None:
        raise HireTrueError("CRL_MISSING", "the old CRL is needed so no revocation is forgotten")
    key = _load_key(args.ca_key)
    keystore.require_matching_key(key, issuer)
    days = crl.ROOT_CRL_DAYS if is_root else crl.ISSUING_CRL_DAYS
    updated = crl.update_crl(issuer, key, old, revoke=revoke, days=days)
    replace_file(Path(args.trust) / f"{args.ca}.crl", crl.crl_pem(updated))
    print(f"New {args.ca} CRL is valid until {updated.next_update_utc:%Y-%m-%d %H:%M} UTC")


def cmd_revoke(args):
    certificate = ca.load_certificate(args.cert)
    _update_crl(args, revoke=certificate)
    print(f"Revoked {describe(certificate)}")


def cmd_refresh_crl(args):
    _update_crl(args)


def _other_terms(items) -> dict:
    terms = {}
    for item in items:
        name, separator, value = item.partition("=")
        if not separator or not name or name in terms:
            raise HireTrueError("BAD_FORMAT", "--other must look like name=value, once per name")
        terms[name] = value
    return terms


def cmd_new_offer(args):
    worker = ca.load_certificate(args.worker_cert)
    validate(worker, load_trust(args.trust), "worker")
    offer = offers.new_offer(
        args.job, args.salary_minor_units, args.currency, args.hours_per_week, args.country,
        ca.current_time() + timedelta(days=args.valid_days), worker, _other_terms(args.other))
    write_new(args.out, pretty_json(offer))
    print(f"Unsigned offer {offer['offer_id']} saved to {args.out}")


def cmd_sign(args):
    _require_absent(args.out)
    signed = offers.sign_offer(_load_json(args.input), _load_key(args.key),
                               ca.load_certificate(args.cert), load_trust(args.trust))
    write_new(args.out, pretty_json(signed))
    print(f"Employer signature added: {args.out}")


def cmd_endorse(args):
    _require_absent(args.out)
    signed = offers.endorse_offer(_load_json(args.input), _load_key(args.key),
                                  ca.load_certificate(args.cert), load_trust(args.trust))
    write_new(args.out, pretty_json(signed))
    print(f"Employer verified, agency endorsement added: {args.out}")


def _print_offer(bundle) -> None:
    print(json.dumps(bundle["offer"], indent=2))  # escapes non-ASCII and control codes
    for entry in bundle["signatures"]:
        certificate = ca.parse_certificate(entry["certificate"].encode("ascii"))
        print(f"Signed by {entry['role']}: {describe(certificate)}")


def cmd_cosign(args):
    _require_absent(args.out)
    bundle, certificate = _load_json(args.input), ca.load_certificate(args.cert)
    trust = load_trust(args.trust)
    offers.check_can_accept(bundle, certificate, trust, args.record)
    # Show verified terms first: typing the passphrase is the act of agreeing.
    _print_offer(bundle)
    print("Both signatures are valid. Enter your passphrase only if you accept these terms.")
    signed = offers.cosign_offer(bundle, _load_key(args.key), certificate, trust, args.record)
    write_new(args.out, pretty_json(signed))
    print(f"Accepted. Keep {args.out} safe: it is your proof.")


def cmd_verify(args):
    bundle = _load_json(args.input)
    offers.verify_offer(bundle, load_trust(args.trust))
    _print_offer(bundle)
    print(f"VALID: {len(bundle['signatures'])} of 3 signatures present, all verified")


def cmd_compare(args):
    # Decimals in someone else's contract are shown as text, not rejected.
    later = parse_json(read_file(args.later), floats_as_text=True)
    differences, warnings = compare.compare_contracts(
        _load_json(args.original), later, load_trust(args.trust))
    for warning in warnings:
        print(f"WARNING: {warning}")
        print("         It may have been fine when signed, but this cannot be proved.")
    for difference in differences:
        print(difference)
    if differences:
        print(f"CONTRACT CHANGED: {len(differences)} difference(s)")
        return DIFFERENT
    print("The terms are identical")
    return SAME_WITH_WARNING if warnings else SAME


def cmd_encrypt(args):
    envelope = encryption.encrypt(read_file(args.input), args.offer_id,
                                  ca.load_certificate(args.recipient), load_trust(args.trust))
    write_new(args.out, pretty_json(envelope))
    print(f"Encrypted: {args.out}")


def cmd_decrypt(args):
    _require_absent(args.out)
    data, warnings = encryption.decrypt(
        _load_json(args.input), _load_key(args.key), ca.load_certificate(args.cert),
        args.offer_id, load_trust(args.trust))
    write_new(args.out, data)
    for warning in warnings:
        print(f"WARNING: {warning}")
    print(f"Decrypted: {args.out}")


def _add(commands, name, function, help_text, *required):
    """Add a command whose listed options are all required text values."""
    parser = commands.add_parser(name, help=help_text)
    for option in required:
        extra = {"dest": "input"} if option == "in" else {}
        parser.add_argument(f"--{option}", required=True, **extra)
    parser.set_defaults(function=function)
    return parser


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="hiretrue", description="Verify job offers. Passphrases are always prompted for.")
    commands = parser.add_subparsers(required=True, metavar="command")
    _add(commands, "ca-init", cmd_ca_init, "create the root and issuing CAs",
         "root-key", "issuing-key", "trust")
    keygen = _add(commands, "keygen", cmd_keygen, "create an encrypted key pair", "key", "public")
    keygen.add_argument("--type", choices=("signing", "encryption"), default="signing")
    issue = _add(commands, "issue", cmd_issue, "certify a user",
                 "issuing-key", "trust", "public", "name", "out")
    issue.add_argument("--role", choices=ca.ROLES, required=True)
    issue.add_argument("--days", type=int, default=365)
    for name, function, text, options in (
            ("revoke", cmd_revoke, "cancel a certificate", ("ca-key", "trust", "cert")),
            ("refresh-crl", cmd_refresh_crl, "renew a CRL before it goes stale",
             ("ca-key", "trust"))):
        _add(commands, name, function, text, *options).add_argument(
            "--ca", choices=("root", "issuing"), default="issuing")
    _add_offer_commands(commands)
    _add(commands, "encrypt", cmd_encrypt, "encrypt a file to an employer",
         "in", "offer-id", "recipient", "trust", "out")
    _add(commands, "decrypt", cmd_decrypt, "decrypt a file sent to you",
         "in", "offer-id", "key", "cert", "trust", "out")
    return parser


def _add_offer_commands(commands) -> None:
    offer = _add(commands, "new-offer", cmd_new_offer, "write an unsigned offer",
                 "job", "currency", "country", "worker-cert", "trust", "out")
    offer.add_argument("--salary-minor-units", type=int, required=True,
                       help="whole number, e.g. 250000 for 2500.00")
    offer.add_argument("--hours-per-week", type=int, required=True)
    offer.add_argument("--valid-days", type=int, default=14)
    offer.add_argument("--other", action="append", default=[], metavar="NAME=VALUE")
    signing = ("in", "key", "cert", "trust", "out")
    _add(commands, "sign", cmd_sign, "employer: sign an offer", *signing)
    _add(commands, "endorse", cmd_endorse, "agency: verify and endorse", *signing)
    _add(commands, "cosign", cmd_cosign, "worker: verify and accept", *signing, "record")
    _add(commands, "verify", cmd_verify, "verify a signed offer", "in", "trust")
    _add(commands, "compare", cmd_compare, "compare with a later contract",
         "original", "later", "trust")


def main(argv=None) -> int:
    args = build_parser().parse_args(argv)
    try:
        return args.function(args) or 0
    except HireTrueError as error:
        print(f"REJECTED {error}", file=sys.stderr)
    except OSError as error:
        print(f"FILE ERROR {error}", file=sys.stderr)
    return REJECTED
