# HireTrue

HireTrue checks that an overseas job offer is genuine, and detects **contract substitution**: a worker is shown one contract at home and given a worse one abroad.

The employer, the agency and the worker each sign the offer digitally. If someone later shows the worker different terms, HireTrue lists every change.

> This is a learning project. It has had no independent security review. Use fake data only.

## How it fits together

```mermaid
flowchart TD
    Root["Root CA<br/>key kept offline"] -->|certifies| Issuing["Issuing CA"]
    Root -->|signs| RootCRL["Root CRL"]
    Issuing -->|signs| UserCRL["User CRL"]
    Issuing -->|certifies and sets role| Employer
    Issuing -->|certifies and sets role| Agency
    Issuing -->|certifies and sets role| Worker

    Employer -->|1. signs offer| Offer["Signed offer"]
    Agency -->|2. verifies and endorses| Offer
    Worker -->|3. verifies and co-signs| Offer
    Worker -->|encrypts passport scan| Employer

    Offer --> Validation["validation.py<br/>chain, dates, revocation, role"]
    RootCRL --> Validation
    UserCRL --> Validation
    Validation --> Compare["Compare with later contract"]
    Later["Contract shown abroad"] --> Compare
    Compare --> Result["List of changed, added<br/>and removed terms"]
```

| File | Job |
| --- | --- |
| `keystore.py` | Creates keys and stores them encrypted |
| `ca.py` | Root CA, issuing CA and user certificates |
| `crl.py` | Signed lists of revoked certificates |
| `validation.py` | The one place that decides whether to trust a certificate |
| `offers.py` | Signing, endorsing, co-signing, replay protection |
| `compare.py` | Finds differences between two contracts |
| `encryption.py` | Encrypts files to an employer |
| `cli.py` | The commands below |

## Install and test (Windows PowerShell)

You need Python 3.12 or newer. Run these from this folder:

```powershell
py -3.12 -m venv .venv
$py = "$PWD\.venv\Scripts\python.exe"
& $py -m pip install -e ".[test]"
& $py -m pytest
& $py demo.py
```

`demo.py` tells the whole story, then runs 8 attacks. It exits with an error if any attack is not blocked.

## Try it yourself

Use the same PowerShell window, so `$py` is still set. Passphrases are asked for and stay hidden as you type. Each needs at least 12 characters.

**1. Set up the labour authority.** The data folder is outside OneDrive so keys are not uploaded.

```powershell
$d = "$HOME\hiretrue-data"
& $py -m hiretrue ca-init --root-key "$d\root\root.key" --issuing-key "$d\ca\issuing.key" --trust "$d\trust"
```

**2. Create keys and certificates.** The employer gets two: one for signing, one for encryption.

```powershell
& $py -m hiretrue keygen --key "$d\employer.key" --public "$d\employer.pub"
& $py -m hiretrue keygen --type encryption --key "$d\employer-box.key" --public "$d\employer-box.pub"
& $py -m hiretrue keygen --key "$d\agency.key" --public "$d\agency.pub"
& $py -m hiretrue keygen --key "$d\worker.key" --public "$d\worker.pub"
& $py -m hiretrue issue --issuing-key "$d\ca\issuing.key" --trust "$d\trust" --public "$d\employer.pub" --name "Fake Employer" --role employer --out "$d\employer.crt"
& $py -m hiretrue issue --issuing-key "$d\ca\issuing.key" --trust "$d\trust" --public "$d\employer-box.pub" --name "Fake Employer" --role employer --out "$d\employer-box.crt"
& $py -m hiretrue issue --issuing-key "$d\ca\issuing.key" --trust "$d\trust" --public "$d\agency.pub" --name "Fake Agency" --role agency --out "$d\agency.crt"
& $py -m hiretrue issue --issuing-key "$d\ca\issuing.key" --trust "$d\trust" --public "$d\worker.pub" --name "Fake Worker" --role worker --out "$d\worker.crt"
```

**3. Sign the offer.** Money is in whole minor units, so `250000` means 2500.00.

```powershell
& $py -m hiretrue new-offer --job "Welder" --salary-minor-units 250000 --currency AED --hours-per-week 48 --country "UAE" --other "salary_period=month" --other "housing=free" --worker-cert "$d\worker.crt" --trust "$d\trust" --out "$d\offer.json"
& $py -m hiretrue sign --in "$d\offer.json" --key "$d\employer.key" --cert "$d\employer.crt" --trust "$d\trust" --out "$d\signed.json"
& $py -m hiretrue endorse --in "$d\signed.json" --key "$d\agency.key" --cert "$d\agency.crt" --trust "$d\trust" --out "$d\endorsed.json"
& $py -m hiretrue cosign --in "$d\endorsed.json" --key "$d\worker.key" --cert "$d\worker.crt" --trust "$d\trust" --record "$d\record" --out "$d\accepted.json"
& $py -m hiretrue verify --in "$d\accepted.json" --trust "$d\trust"
```

**4. Detect a swapped contract.** This makes a copy with a lower salary, then compares it.

```powershell
(Get-Content "$d\offer.json" -Raw) -replace '250000', '120000' | Set-Content "$d\worse.json" -Encoding utf8
& $py -m hiretrue compare --original "$d\accepted.json" --later "$d\worse.json" --trust "$d\trust"
$LASTEXITCODE
```

| Exit code | Meaning of `compare` |
| --- | --- |
| 0 | Terms are identical |
| 1 | Something differs |
| 2 | Rejected: the original could not be verified, or the input was bad |
| 3 | Terms are identical, but a signer's certificate has since expired or been revoked |

**5. Encrypt a file to the employer.**

```powershell
$offerId = (Get-Content "$d\offer.json" -Raw | ConvertFrom-Json).offer_id
Set-Content "$d\passport.txt" "FAKE PASSPORT 000000"
& $py -m hiretrue encrypt --in "$d\passport.txt" --offer-id $offerId --recipient "$d\employer-box.crt" --trust "$d\trust" --out "$d\passport.enc"
& $py -m hiretrue decrypt --in "$d\passport.enc" --offer-id $offerId --key "$d\employer-box.key" --cert "$d\employer-box.crt" --trust "$d\trust" --out "$d\opened.txt"
```

**6. Revoke the agency and renew the lists.** After this, `verify` rejects the offer.

```powershell
& $py -m hiretrue revoke --ca-key "$d\ca\issuing.key" --trust "$d\trust" --cert "$d\agency.crt"
& $py -m hiretrue refresh-crl --ca-key "$d\ca\issuing.key" --trust "$d\trust"
& $py -m hiretrue refresh-crl --ca root --ca-key "$d\root\root.key" --trust "$d\trust"
& $py -m hiretrue verify --in "$d\accepted.json" --trust "$d\trust"
```

The user CRL lasts 7 days and the root CRL 30 days. Once either goes stale, **everything is rejected** until you run `refresh-crl`. This is deliberate.

## Cryptography

All of it comes from the Python [`cryptography`](https://cryptography.io) library.

| Need | Choice |
| --- | --- |
| Signatures | ECDSA P-256 with SHA-256 |
| File encryption | Fresh X25519 key per file, HKDF-SHA256, AES-256-GCM |
| Stored private keys | Passphrase-encrypted PKCS#8 |
| Certificates and revocation | X.509 v3 and signed CRLs |

## Known limitations

- **No trusted timestamps.** HireTrue cannot prove a signature was made before a certificate expired or was revoked. `compare` warns about this.
- **Passphrase stretching is modest.** The library's PKCS#8 format uses only 2,048 PBKDF2 rounds, so a stolen key file with a weak passphrase could be guessed. Use a long passphrase of several random words.
- **The trust folder must come from a safe source.** If an attacker replaces `root.crt`, they control who is trusted. Compare its fingerprint with the authority in person.
- **Old CRLs work until they go stale.** Someone who withholds a new CRL can hide a revocation for up to 7 days.
- **Replay protection is local.** It relies on the worker's record folder. If that is deleted, or another device is used, earlier offer IDs are not recognised.
- **Encryption hides a file but does not prove who sent it.**
- **The CA does not test key ownership.** The operator must confirm in person that a public key belongs to the applicant.
- **The CA must be honest.** A dishonest labour authority could certify anyone.
- **`compare` checks text, not meaning.** It needs both contracts as JSON with the same field names. It cannot read a PDF or paper contract.

## Continuous integration

`.github/workflows/ci.yml` runs the tests and the demo on Windows and Linux. For GitHub to find it, this `hiretrue` folder must be the top level of the repository.

## Licence

[MIT](LICENSE)
