# Combined V2 cutover rehearsal

This file holds four separate records. The first is the rehearsal of this release, including its signer, which
refuses incomplete nonce records, allows one signer process per nonce store, reloads the store after an unproven
rollback, and keeps a refusal's verdict and reason codes when its answer cannot be sealed. The other three are earlier
rehearsals of candidates 6698b31, 99a9382 and 9e05848, kept unchanged as historical evidence. They do not certify this
release.

## Rehearsal of this release

Tested commit: `730e6820646617a3b9e75ac017f9ed727bba831a`

Tested tree: `eeaa12dc7f8fd562a0272a50c4ead0b152ea5fb3`

This release differs from the tested commit only in this file. The rehearsed inputs, by full Git blob ID. "Changed"
means the file differs from the base `d8342f76a7b80e8fbebd6999e1b140acfd370d79`; its `index` line in the release
diff carries an abbreviated form of this ID. An unchanged file has no `index` line.

| File | Blob | Versus base |
|---|---|---|
| `app/__init__.py` | `e69de29bb2d1d6434b8b29ae775ad8c2e48c5391` | unchanged |
| `app/redact.py` | `0b72abecbe549a176e68f051fec085ca5071b289` | unchanged |
| `app/release_gateway.py` | `b0ba0c1276d7364328b3629637df8b2b23c53445` | changed |
| `app/release_gateway_service.py` | `926a71b48aff1d79ea7187892e69909244ac85cc` | changed |
| `app/release_host.py` | `c115ce9c7812565cc7255a497e32a05550f4b589` | unchanged |
| `app/review_signer.py` | `ad0e92f4621dc4aefbd3d3b3c07c32ac6e766122` | changed |
| `Dockerfile` | `7a60b3dcb4b10547ec9c237a799b58d7090b54ce` | changed |
| `docker-compose.yml` | `22dd9cbbbee608051d60408b9482d84a82f152d6` | changed |
| `scripts/install-release-bundle.py` | `b312e34aa7a18fc3b929e576df2400d343550c9b` | unchanged |
| `scripts/verify-review-signer.py` | `7ac9f253245988352cc82966ce02ef04adcde143` | changed |
| `scripts/rehearse-review-signer.py` | `c4d942df992250fd6e6139b7c5537af4af842474` | changed |
| `scripts/verify-signer-provenance.py` | `b67b976e0b9a46bef37a9a98b131bd0b077b34e0` | changed |
| `scripts/activate-review-signer.py` | `75b5e9573acdd96744c63a51d1294558dfa12453` | changed |
| `scripts/check-signer-cutover.py` | `fc90e5189added35397238f130f46feb0bc7f11a` | changed |

Native signer image, built on the production architecture from the tested commit:
`sha256:e9662acbc73286ce031da6bc49636e211d057349b99ec09c46fccad0ffa3cb0e`.

### Native build, smoke and signer integration (Linux x86_64, the image above)

Log SHA256: `b03537f73b990faa6c411960e9bb28ed7ef74b400970c1d2519e3f8f4ecc9991` (smoke log
`6f8a2e284e4320dc8dff5e77decc1d48eb282d2a96048c1edcaf98b9aa4a28e1`)

```text
NATIVE SOCKET: PASS
MISSING AUDIT RECIPIENT REFUSAL (HTTP 503): PASS
NON-ROOT UID 10002: PASS
KERNEL ISOLATION: PASS
LEGACY PACKET REFUSAL: PASS
NONCE TRANSITION REFUSAL: PASS
NONCE TRANSITION RECOVERY: PASS
SIGNED V2 APPROVAL: PASS
NONCE REPLAY REFUSAL: PASS
SIGNED REJECTION ENFORCEMENT: PASS
INVALID OUTPUT REFUSAL: PASS
FOUNDER AND OPERATOR EXACT RECOVERY: PASS
TAMPER AND UNAUTHORIZED RECIPIENT REFUSAL: PASS
UNKNOWN-FORMAT SECRET ABSENT FROM LOG: PASS
LOG CONFIDENTIALITY: PASS
SIGNER INTEGRATION REHEARSAL: PASS
```

### Nonce store and readiness tests

Incomplete-record refusal, one process per store, an unproven rollback, unsealed and oversized answers, the startup
refusal and the gateway's bounded wait.

Log SHA256: `5d43c212b8d6cf35b46e62872359eacc23ee6cfa51185969795c3fd528307acb`

```text
57 passed
```

### Coordinated cutover (base `d8342f76a7b80e8fbebd6999e1b140acfd370d79` to the tested commit)

Log SHA256: `f36ae86ee3b477cd403bf40d97d19d6d9b8bd0e58be966c4f269d570b8481182`

```text
V1 BASELINE BUNDLES: PASS
REAL SYSTEMD FENCE: PASS
INTERRUPTED MIXED STATE: PASS
FORWARD RECOVERY: PASS
EXACT BUNDLE SOURCE PARITY: PASS
LEDGER PRESERVATION: PASS
WRONG SIGNER BLOCKED: PASS
LEGACY PACKET REFUSAL: PASS
NONCE TRANSITION REFUSAL: PASS
NONCE TRANSITION RECOVERY: PASS
SIGNED V2 APPROVAL: PASS
NONCE REPLAY REFUSAL: PASS
SIGNED REJECTION ENFORCEMENT: PASS
INVALID OUTPUT REFUSAL: PASS
FOUNDER AND OPERATOR EXACT RECOVERY: PASS
TAMPER AND UNAUTHORIZED RECIPIENT REFUSAL: PASS
UNKNOWN-FORMAT SECRET ABSENT FROM LOG: PASS
LOG CONFIDENTIALITY: PASS
SIGNER INTEGRATION REHEARSAL: PASS
COORDINATED ACCEPTANCE: PASS
SCHEDULING RESTORATION: PASS
BUNDLE REHEARSAL: PASS
```

### Evidence boundaries

- The signer build, smoke and integration ran natively on Linux x86_64.
- The coordinated rehearsal ran in an isolated ARM Linux VM with systemd, using the exact image above under amd64
  emulation, a fixture pack of exactly the base and tested commits
  (sha256 `ad7bd09466ceb1f69186181dabf90791c0127f3fca923cd4156bd6582437ee83`), and the unchanged rehearsal harness
  (sha256 `6b67ffc1df2e33646a7256c81c802ef9926ddd80735c818ce9edaad7eee23bf0`).
- Disposable keys, systemd units and a post-apply ledger fixture were used.
- The rehearsal did not perform a production apply or a live production signer replacement.
- Production review, signed provenance and activation remain mandatory.

## Historical record: candidate 6698b31 (does not certify this release)

Tested commit: `38e059ce7c4e705116afac6d0397d28a5e4f7813`

Tested tree: `23b7941db40a9adb4305f8bdafd793a8096b3410`

Candidate 6698b31 differed from the tested commit only in this file. The rehearsed inputs, by full Git blob ID. "Changed"
means the file differs from the base `d8342f76a7b80e8fbebd6999e1b140acfd370d79`; its `index` line in the release
diff carries an abbreviated form of this ID. An unchanged file has no `index` line.

| File | Blob | Versus base |
|---|---|---|
| `app/__init__.py` | `e69de29bb2d1d6434b8b29ae775ad8c2e48c5391` | unchanged |
| `app/redact.py` | `0b72abecbe549a176e68f051fec085ca5071b289` | unchanged |
| `app/release_gateway.py` | `b0ba0c1276d7364328b3629637df8b2b23c53445` | changed |
| `app/release_gateway_service.py` | `926a71b48aff1d79ea7187892e69909244ac85cc` | changed |
| `app/release_host.py` | `c115ce9c7812565cc7255a497e32a05550f4b589` | unchanged |
| `app/review_signer.py` | `b223aea312f8364a202a1a1d68a9937d7bd39afc` | changed |
| `Dockerfile` | `7a60b3dcb4b10547ec9c237a799b58d7090b54ce` | changed |
| `docker-compose.yml` | `22dd9cbbbee608051d60408b9482d84a82f152d6` | changed |
| `scripts/install-release-bundle.py` | `b312e34aa7a18fc3b929e576df2400d343550c9b` | unchanged |
| `scripts/verify-review-signer.py` | `7ac9f253245988352cc82966ce02ef04adcde143` | changed |
| `scripts/rehearse-review-signer.py` | `c4d942df992250fd6e6139b7c5537af4af842474` | changed |
| `scripts/verify-signer-provenance.py` | `b67b976e0b9a46bef37a9a98b131bd0b077b34e0` | changed |
| `scripts/activate-review-signer.py` | `75b5e9573acdd96744c63a51d1294558dfa12453` | changed |
| `scripts/check-signer-cutover.py` | `fc90e5189added35397238f130f46feb0bc7f11a` | changed |

Native signer image, built on the production architecture from the tested commit:
`sha256:b2b4fd71c1e40c4ad5833fbaba872f4e1b0c51d71ec37fbb0f8f7fca77f0c76a`.

### Native build, smoke and signer integration (Linux x86_64, the image above)

Log SHA256: `9bb70fd4a6e36c1f0fa984380c3a99fa5ffb0e83a0473f32b074682b800dc2ef` (smoke log
`6d9fbe240780aa15932a168cbe89b9aeb3b27e2b9a4e7b060c05b0b4bc4cb5e4`)

```text
NATIVE SOCKET: PASS
MISSING AUDIT RECIPIENT REFUSAL (HTTP 503): PASS
NON-ROOT UID 10002: PASS
KERNEL ISOLATION: PASS
LEGACY PACKET REFUSAL: PASS
NONCE TRANSITION REFUSAL: PASS
NONCE TRANSITION RECOVERY: PASS
SIGNED V2 APPROVAL: PASS
NONCE REPLAY REFUSAL: PASS
SIGNED REJECTION ENFORCEMENT: PASS
INVALID OUTPUT REFUSAL: PASS
FOUNDER AND OPERATOR EXACT RECOVERY: PASS
TAMPER AND UNAUTHORIZED RECIPIENT REFUSAL: PASS
UNKNOWN-FORMAT SECRET ABSENT FROM LOG: PASS
LOG CONFIDENTIALITY: PASS
SIGNER INTEGRATION REHEARSAL: PASS
```

### Nonce store and readiness tests

Incomplete-record refusal, one process per store, the startup refusal and the gateway's bounded wait.

Log SHA256: `e0789ba0c09bfdab175203d6d46ede3a4663b07228725f77c2eccea9581a93e6`

```text
40 passed
```

### Coordinated cutover (base `d8342f76a7b80e8fbebd6999e1b140acfd370d79` to the tested commit)

Log SHA256: `a175f3880d009f032d694013070c3d92f2ca19a4824bd4a11345b62a17baf15a`

```text
V1 BASELINE BUNDLES: PASS
REAL SYSTEMD FENCE: PASS
INTERRUPTED MIXED STATE: PASS
FORWARD RECOVERY: PASS
EXACT BUNDLE SOURCE PARITY: PASS
LEDGER PRESERVATION: PASS
WRONG SIGNER BLOCKED: PASS
LEGACY PACKET REFUSAL: PASS
NONCE TRANSITION REFUSAL: PASS
NONCE TRANSITION RECOVERY: PASS
SIGNED V2 APPROVAL: PASS
NONCE REPLAY REFUSAL: PASS
SIGNED REJECTION ENFORCEMENT: PASS
INVALID OUTPUT REFUSAL: PASS
FOUNDER AND OPERATOR EXACT RECOVERY: PASS
TAMPER AND UNAUTHORIZED RECIPIENT REFUSAL: PASS
UNKNOWN-FORMAT SECRET ABSENT FROM LOG: PASS
LOG CONFIDENTIALITY: PASS
SIGNER INTEGRATION REHEARSAL: PASS
COORDINATED ACCEPTANCE: PASS
SCHEDULING RESTORATION: PASS
BUNDLE REHEARSAL: PASS
```

### Evidence boundaries

- The signer build, smoke and integration ran natively on Linux x86_64.
- The coordinated rehearsal ran in an isolated ARM Linux VM with systemd, using the exact image above under amd64
  emulation, a fixture pack of exactly the base and tested commits
  (sha256 `8c1db81afd722d83f359f4792d070d7032c4e15baa208ca920cffecf16d7c0c1`), and the unchanged rehearsal harness
  (sha256 `6b67ffc1df2e33646a7256c81c802ef9926ddd80735c818ce9edaad7eee23bf0`).
- Disposable keys, systemd units and a post-apply ledger fixture were used.
- The rehearsal did not perform a production apply or a live production signer replacement.
- Production review, signed provenance and activation remain mandatory.

## Historical record: candidate 99a9382 (does not certify this release)

Tested commit: `5e837e66fdcb04d4acca18f13de7cf5204b98a7c`

Tested tree: `039a302dc6b4de1529f08363471815871762fee5`

Candidate 99a9382 differs from the tested commit only in this file. The rehearsed inputs, by full Git blob ID. Ten of
them change in that candidate, and their `index` lines in the release diff carry abbreviated forms of these IDs. The
other four (`app/__init__.py`, `app/redact.py`, `app/release_host.py`, `scripts/install-release-bundle.py`) are
unchanged from the base, so they have no `index` line:

| File | Blob |
|---|---|
| `app/__init__.py` | `e69de29bb2d1d6434b8b29ae775ad8c2e48c5391` |
| `app/redact.py` | `0b72abecbe549a176e68f051fec085ca5071b289` |
| `app/release_gateway.py` | `b0ba0c1276d7364328b3629637df8b2b23c53445` |
| `app/release_gateway_service.py` | `926a71b48aff1d79ea7187892e69909244ac85cc` |
| `app/release_host.py` | `c115ce9c7812565cc7255a497e32a05550f4b589` |
| `app/review_signer.py` | `1259d84e54ec043e08a5cc318193bb3259ec7792` |
| `Dockerfile` | `7a60b3dcb4b10547ec9c237a799b58d7090b54ce` |
| `docker-compose.yml` | `22dd9cbbbee608051d60408b9482d84a82f152d6` |
| `scripts/install-release-bundle.py` | `b312e34aa7a18fc3b929e576df2400d343550c9b` |
| `scripts/verify-review-signer.py` | `7ac9f253245988352cc82966ce02ef04adcde143` |
| `scripts/rehearse-review-signer.py` | `c4d942df992250fd6e6139b7c5537af4af842474` |
| `scripts/verify-signer-provenance.py` | `b67b976e0b9a46bef37a9a98b131bd0b077b34e0` |
| `scripts/activate-review-signer.py` | `75b5e9573acdd96744c63a51d1294558dfa12453` |
| `scripts/check-signer-cutover.py` | `fc90e5189added35397238f130f46feb0bc7f11a` |

Native signer image, built on the production architecture from the tested commit:
`sha256:91ac2589b67bc73df9c26f972acfb3fba024ff0dc39ee3615c4e805e01c8a0de`
(saved archive sha256 `3e312b9c2de5413505533c3905bbf07ff07bf52c137ff3a37dcbb1d260f20d39`).

### Native build, smoke and signer integration (Linux x86_64, the image above)

Log SHA256: `3f50b546a8e4d872dac28d58f8ada9a91222476f3cac805aed236ccb5654d5a1` (smoke log
`05596c3c102bac500e48d2f570e2b25ed7c6f6944a214133ffc828b61475e634`)

```text
NATIVE SOCKET: PASS
MISSING AUDIT RECIPIENT REFUSAL (HTTP 503): PASS
NON-ROOT UID 10002: PASS
KERNEL ISOLATION: PASS
LEGACY PACKET REFUSAL: PASS
NONCE TRANSITION REFUSAL: PASS
NONCE TRANSITION RECOVERY: PASS
SIGNED V2 APPROVAL: PASS
NONCE REPLAY REFUSAL: PASS
SIGNED REJECTION ENFORCEMENT: PASS
INVALID OUTPUT REFUSAL: PASS
FOUNDER AND OPERATOR EXACT RECOVERY: PASS
TAMPER AND UNAUTHORIZED RECIPIENT REFUSAL: PASS
UNKNOWN-FORMAT SECRET ABSENT FROM LOG: PASS
LOG CONFIDENTIALITY: PASS
SIGNER INTEGRATION REHEARSAL: PASS
```

### Nonce readiness tests (signer startup refusal and the gateway's bounded wait)

Log SHA256: `43eae67f3a4c1911e1cc02394e7663b40169ee4f8389ffbe74bc3ddfeeb0d197`

```text
34 passed
```

### Coordinated cutover (base `d8342f76a7b80e8fbebd6999e1b140acfd370d79` to the tested commit)

Log SHA256: `c6a8664eba67bc2d3b49f7361a58286511f8e0e264304f43df3d420c53c43ee4`

```text
V1 BASELINE BUNDLES: PASS
REAL SYSTEMD FENCE: PASS
INTERRUPTED MIXED STATE: PASS
FORWARD RECOVERY: PASS
EXACT BUNDLE SOURCE PARITY: PASS
LEDGER PRESERVATION: PASS
WRONG SIGNER BLOCKED: PASS
LEGACY PACKET REFUSAL: PASS
NONCE TRANSITION REFUSAL: PASS
NONCE TRANSITION RECOVERY: PASS
SIGNED V2 APPROVAL: PASS
NONCE REPLAY REFUSAL: PASS
SIGNED REJECTION ENFORCEMENT: PASS
INVALID OUTPUT REFUSAL: PASS
FOUNDER AND OPERATOR EXACT RECOVERY: PASS
TAMPER AND UNAUTHORIZED RECIPIENT REFUSAL: PASS
UNKNOWN-FORMAT SECRET ABSENT FROM LOG: PASS
LOG CONFIDENTIALITY: PASS
SIGNER INTEGRATION REHEARSAL: PASS
COORDINATED ACCEPTANCE: PASS
SCHEDULING RESTORATION: PASS
BUNDLE REHEARSAL: PASS
```

### Evidence boundaries

- The signer build, smoke and integration ran natively on Linux x86_64.
- The coordinated rehearsal ran in an isolated ARM Linux VM with systemd, using the exact image above under amd64
  emulation, a fixture pack of exactly the base and tested commits
  (sha256 `0458bf4153e0c25453639676ae0df6b05e9a16aa1e2d14753dc5820806eb4897`), and the unchanged rehearsal harness
  used for the historical record (sha256 `6b67ffc1df2e33646a7256c81c802ef9926ddd80735c818ce9edaad7eee23bf0`).
- Disposable keys, systemd units and a post-apply ledger fixture were used.
- The rehearsal did not perform a production apply or a live production signer replacement.
- Production review, signed provenance and activation remain mandatory.

## Historical record: candidate 9e05848 (does not certify this release)

The section below is unchanged. It was produced for the earlier candidate 9e05848 and its signer image, before this
release removed dependency admission and added the gateway's bounded wait for the signer's startup refusal.

Tested candidate: `9e058486dba031cbbea385f1a3b7e42b4dbddb54`

Native build commit: `1e5828f61b6c0050db5e46419e3f79edfcfacbc2`

Immutable signer image: `sha256:b7544db860afc5e4e24166f4a363ef31a403b662ebbfe377a8c017fe78e8b8fc`

### Native build and smoke

Log SHA256: `75d6bfeb339757221d64f797b9a93d6f2bf1eba0f4e0bf2d6db83c85a2b7a48b`

```text
SOURCE INTEGRITY: PASS
NATIVE SOCKET: PASS
MISSING AUDIT RECIPIENT REFUSAL (HTTP 503): PASS
NON-ROOT UID 10002: PASS
KERNEL ISOLATION: PASS
LEGACY PACKET REFUSAL: PASS
NONCE TRANSITION REFUSAL: PASS
```

### Native signer integration

Log SHA256: `6204fc6fa5de16b8d53230dbc8e8c45d7fccfd349b5f1e73e446893dbc527a58`

```text
LEGACY PACKET REFUSAL: PASS
NONCE TRANSITION REFUSAL: PASS
NONCE TRANSITION RECOVERY: PASS
SIGNED V2 APPROVAL: PASS
NONCE REPLAY REFUSAL: PASS
SIGNED REJECTION ENFORCEMENT: PASS
INVALID OUTPUT REFUSAL: PASS
FOUNDER AND OPERATOR EXACT RECOVERY: PASS
TAMPER AND UNAUTHORIZED RECIPIENT REFUSAL: PASS
UNKNOWN-FORMAT SECRET ABSENT FROM LOG: PASS
LOG CONFIDENTIALITY: PASS
SIGNER INTEGRATION REHEARSAL: PASS
```

### Nonce readiness preflight

Log SHA256: `987cbdc3b6e4eb936197b9988c1eb993f2583a964cc1803197a3c2c78c25c4e1`

```text
40 passed in 4.90s
```

### Coordinated cutover

Log SHA256: `e5f163836a65fee941319ad8aa18e5dd8b7d4d09307fc61fe64d2b6179611ac1`

```text
V1 BASELINE BUNDLES: PASS
REAL SYSTEMD FENCE: PASS
INTERRUPTED MIXED STATE: PASS
FORWARD RECOVERY: PASS
EXACT BUNDLE SOURCE PARITY: PASS
LEDGER PRESERVATION: PASS
WRONG SIGNER BLOCKED: PASS
LEGACY PACKET REFUSAL: PASS
NONCE TRANSITION REFUSAL: PASS
NONCE TRANSITION RECOVERY: PASS
SIGNED V2 APPROVAL: PASS
NONCE REPLAY REFUSAL: PASS
SIGNED REJECTION ENFORCEMENT: PASS
INVALID OUTPUT REFUSAL: PASS
FOUNDER AND OPERATOR EXACT RECOVERY: PASS
TAMPER AND UNAUTHORIZED RECIPIENT REFUSAL: PASS
UNKNOWN-FORMAT SECRET ABSENT FROM LOG: PASS
LOG CONFIDENTIALITY: PASS
SIGNER INTEGRATION REHEARSAL: PASS
COORDINATED ACCEPTANCE: PASS
SCHEDULING RESTORATION: PASS
BUNDLE REHEARSAL: PASS
```

### Evidence boundaries

- Signer build and integration ran on native Linux AMD64.
- Coordinated bundle rehearsal ran in an isolated ARM Linux VM with the exact AMD64 image under emulation.
- Disposable keys, systemd units and a post-apply ledger fixture were used.
- Nonce readiness is covered by 40 targeted tests.
- The rehearsal did not perform a production apply or live production signer replacement.
- Production review, signed provenance and activation remain mandatory.
