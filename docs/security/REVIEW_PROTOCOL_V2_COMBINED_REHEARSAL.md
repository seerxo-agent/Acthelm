# Combined V2 cutover rehearsal

The first section is the current evidence. It covers the implementation in this release: code commit
`2fe9811a2f8de6ecb6094f1084325fa604bca033` and tree `b4fa770a2dd4ddef4bc6b855fbf113fde345d4ad`.

Every section after "Historical records" is kept for traceability only. Those sections describe earlier candidates and
earlier signer images, and none of them is evidence for this release.

## Current evidence: tested commit 2fe9811

### Identity

| Item | Value |
|---|---|
| Base (production Sequence 15) | `d8342f76a7b80e8fbebd6999e1b140acfd370d79` |
| Tested commit | `2fe9811a2f8de6ecb6094f1084325fa604bca033` |
| Tested tree | `b4fa770a2dd4ddef4bc6b855fbf113fde345d4ad` |
| Native signer image (linux/amd64) | `sha256:8777fd2c113ea89640b21aa472b5f619598e6b62761897977b572ac86c1d66b9` |

This release candidate is two evidence-only commits on top of the tested commit. They change only files under
`docs/`. The second corrects two overstatements in the image assessment (which apt packages are pinned; what the
SQLite sampling shows) and documents the release base used for rejection counts in `RELEASE_GATEWAY.md`. The candidate can be checked by running `git diff --name-only 2fe9811a2f8de6ecb6094f1084325fa604bca033 <candidate>`, which lists only `docs/`
paths. Every check below therefore applies to the release code exactly as it is.

Since the earlier candidate f773309, the tested commit changes the signer as follows:

- A reviewer response whose `output` is null, or whose envelope fails validation (provider, model, effort,
  health), keeps its whole envelope, sealed.
- Any verdict that cannot be sealed or recorded, an approval included, fails closed, durably, until a founder-signed
  recovery statement.
- The audit log's pending marker is made durable before the reviewer is asked. It is removed only if the reviewer's
  whole answer was durably recorded, or the request provably never reached the reviewer; there is no exception.
  It stays for:
  - a timeout;
  - a cut-short answer;
  - unverifiable framing;
  - any HTTP error status;
  - an answer still arriving at the whole-exchange deadline, which a watchdog enforces on the clock; the bytes
    received by then are sealed.
- One review runs at a time, and recovery is never applied over a review in flight.
- Founder audit recovery hashes the findings log in bounded 1 MiB reads, so the signer's memory (256 MiB) does not
  limit recovery as the log grows.
- The offline reader labels historical V1 records `V1_LEGACY_UNSEALED`: their findings are plaintext as V1 wrote
  them.

These changes are documented in `REVIEW_PROTOCOL_V2_TRANSITION.md`, "Durable fail-closed audit failure".

The full regression, GitHub Actions, the native build, smoke and integration, the vulnerability scan, the SQLite
exposure measurement, the coordinated rehearsal, the activation drill and the production audit-log compatibility check
all ran against this tested commit and this image, on 2026-12-21 (UTC).

### Signer image build inputs

The image was built natively on Linux x86_64 from the tested commit itself (`docs/security/evidence/signer-2fe9811/`,
assessed in `REVIEW_SIGNER_IMAGE_ASSESSMENT_2FE9811.md`). `BUILD_INPUTS.sha256` there lists these five inputs:

| Build input | Blob | SHA256 |
|---|---|---|
| `Dockerfile` | `a2728e7a8fa5cf03d9b0a654e66e7bb40593b5fc` | `1748c7c5a68a550f405228a14a4e3aeab33f3404a98a76a7e51558d653cb68e5` |
| `app/__init__.py` | `e69de29bb2d1d6434b8b29ae775ad8c2e48c5391` | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| `app/redact.py` | `0b72abecbe549a176e68f051fec085ca5071b289` | `55982df58de65d2d7a203f40b4b6445f55204fb7f160bd1964ac825c63239a53` |
| `app/release_gateway.py` | `f503c5789c6465754d0bbb5caccde289e00c8d54` | `3ffaa21fa08627dcb343d2624b1e42fdf8a4b243ce01c8d0276cfdcfbfc2f0e0` |
| `app/review_signer.py` | `580a33ceb73947b1c44d3e71a003c4d1f04df881` | `e9c7810f3f15af13daa9141b5185dcdcd3d93bb8424511f2b882c62644ef50a4` |

### Release source identities (tested commit)

The table lists each runtime and release-tooling file that differs from the base, along with the unchanged signer and
bundle inputs. "Changed" and "added" files carry an `index` line in the release diff, holding an abbreviated form of
the blob. The complete inventory is in `evidence/current-2fe9811/SOURCE_BLOBS.tsv`. It lists all 55 non-documentation
paths that differ from the base, test files included, each with its full blob ID and SHA256.

| File | Blob | SHA256 | Versus base |
|---|---|---|---|
| `app/__init__.py` | `e69de29bb2d1d6434b8b29ae775ad8c2e48c5391` | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` | unchanged |
| `app/redact.py` | `0b72abecbe549a176e68f051fec085ca5071b289` | `55982df58de65d2d7a203f40b4b6445f55204fb7f160bd1964ac825c63239a53` | unchanged |
| `app/release_host.py` | `c115ce9c7812565cc7255a497e32a05550f4b589` | `ee0919175fd31fbb795526e6fae0e9e87a34d319cd3897344d8205efe37dfbd3` | unchanged |
| `scripts/install-release-bundle.py` | `b312e34aa7a18fc3b929e576df2400d343550c9b` | `5177085d8917001bd5313afa5b3538ec1e3bb7b06cb889e68ef61674b7f5d80f` | unchanged |
| `.github/workflows/python-tests.yml` | `1d41cc222c353daa48b08e794ab6f2641485ac49` | `d03c2ce7fbfef8d549260706a76960b9e8610fef679667a078c257f20b66dfcd` | changed |
| `Dockerfile` | `a2728e7a8fa5cf03d9b0a654e66e7bb40593b5fc` | `1748c7c5a68a550f405228a14a4e3aeab33f3404a98a76a7e51558d653cb68e5` | changed |
| `docker-compose.yml` | `22dd9cbbbee608051d60408b9482d84a82f152d6` | `075bf3956c9a6e8959760c3f741e75b36b38575f71bcfc355f9605df02e9ab9a` | changed |
| `app/providers.py` | `39ca99642788c540b97a778e593eb0cfb87c2f93` | `0dc6e8ef8f86832f631de57330430992d1a2401b473793ea19d9e89e0f050a69` | changed |
| `app/reasoner.py` | `5d043278c11e0875ab0ecedb9e775789160d67ae` | `d63129552bf865fdaf48b6e59a91d913ec2c84681fe6f65b3b98cb2c856e7c03` | changed |
| `app/release_gateway.py` | `f503c5789c6465754d0bbb5caccde289e00c8d54` | `3ffaa21fa08627dcb343d2624b1e42fdf8a4b243ce01c8d0276cfdcfbfc2f0e0` | changed |
| `app/release_gateway_service.py` | `d723b57180b64239e6a35434783f78e0456494e0` | `f73050d62bc024a4d5b2a481e44dd8a241f3835e39b59c76455ca14aa1aa6318` | changed |
| `app/review_signer.py` | `580a33ceb73947b1c44d3e71a003c4d1f04df881` | `e9c7810f3f15af13daa9141b5185dcdcd3d93bb8424511f2b882c62644ef50a4` | changed |
| `scripts/activate-review-signer.py` | `9778ec35e24b0d31ce47c16528f68901e1bf4333` | `9e79684199df6b825c30d8106c17350eb0a641ee5e3c293e4315c1459b93abd3` | added |
| `scripts/audit_boundary.py` | `c30ce768691cad99620b614ad344a1909a8a08d8` | `3e7136a9c2961fca659c9d0c58954abe7134b29a0b97d5cf03b887a488ce61ac` | added |
| `scripts/check-signer-cutover.py` | `68de69239c8e1096b6f8e5921da1c1364babbe98` | `694e8b5850028832d270733539574aea34159ff59d44e5374c0abd797a5d6585` | added |
| `scripts/read-review-findings.py` | `f1d5c6fd69239bebd604a790e90f123ca54da3a6` | `483239c131dd3f2b64d50eabd6c60b0ea86f5ad89aa5a0f050741a9264707fd9` | added |
| `scripts/rehearse-review-bundles.py` | `e0b1af257657c942d30476b6814a1b786f81fff3` | `6b67ffc1df2e33646a7256c81c802ef9926ddd80735c818ce9edaad7eee23bf0` | added |
| `scripts/rehearse-review-signer.py` | `c4d942df992250fd6e6139b7c5537af4af842474` | `7a39d31d23b3e51bd34b8e9903babfb08b14b10bd5d32e78be592ca750ad3749` | added |
| `scripts/verify-review-signer.py` | `7ac9f253245988352cc82966ce02ef04adcde143` | `16645277285fc0efc59d3aba5a8409e6df6730221d456f0de3904fa78938f15f` | added |
| `scripts/verify-signer-provenance.py` | `b67b976e0b9a46bef37a9a98b131bd0b077b34e0` | `99ccdce1d8f266e4085bd6bccf029eeb4270bad757d1e1fd726fa80c876ef4d2` | added |

### Full regression (tested commit)

Evidence is in `evidence/current-2fe9811/final-suite/`. `EVIDENCE.sha256` there binds `CANDIDATE`, `TREE` and
`pytest.log` (SHA256 `986a6c0b6caec19927c9c9bf04ac809c13fb07086b5dfd337d83c2caa0f2a43b`).

```text
5089 passed, 215 skipped, 2 xfailed, 1 warning in 1102.17s (0:18:22)
```

### GitHub Actions on the exact tested commit

All four workflows ran on the `pull_request` event with head `2fe9811a2f8de6ecb6094f1084325fa604bca033`, and each concluded `success`. The record is in
`evidence/current-2fe9811/ci/github-actions-runs.json`.

| Workflow | Run ID | Conclusion |
|---|---|---|
| `frontend` | 50773983084 | success |
| `python-tests` | 50773983122 | success |
| `secret-scan` | 50773983158 | success |
| `workflow-lint` | 50773983101 | success |

### Native signer integration (Linux x86_64, the image above)

The harness is `scripts/rehearse-review-signer.py` at the tested commit (blob
`c4d942df992250fd6e6139b7c5537af4af842474`). It ran on Linux x86_64 in an isolated container (no network,
read-only, all capabilities dropped) with disposable keys. The evidence is in
`evidence/current-2fe9811/native-integration/`.

The log contains no commit, image or timestamp, so its text is deterministic: it is byte-identical to the integration
logs of earlier candidates, and its hash alone does not identify a run. `NATIVE_INTEGRATION.sha256` binds this run's
`CANDIDATE` (the tested commit), its `IMAGE_ID` (the image above), the harness and the log:

```text
ea902c01b45f286b187fcbbad7a09e97d4655c3d6154ee21adaeaceecb3bc5ee  CANDIDATE
84044afaccbb52bc1795772c9a3c8cc603d5aabdde464a8c555b16a28537953d  IMAGE_ID
7a39d31d23b3e51bd34b8e9903babfb08b14b10bd5d32e78be592ca750ad3749  rehearse-review-signer.py
6204fc6fa5de16b8d53230dbc8e8c45d7fccfd349b5f1e73e446893dbc527a58  native-integration.log
```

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

That is 12 of 12. The run ran detached on the host, as a transient systemd unit.

### Coordinated cutover (base `d8342f76` to the tested commit)

The harness is `scripts/rehearse-review-bundles.py` at the tested commit (SHA256 `6b67ffc1df2e33646a7256c81c802ef9926ddd80735c818ce9edaad7eee23bf0`). It ran in an isolated
ARM Linux VM with systemd as PID 1, using the image above under amd64 emulation. Its input is a fixture pack holding
exactly the base and tested commits (pack SHA256 `8f5cddd6c849d82377093370cd79104d304f01eeb59cbaf6e97b949d95cabb19`). The harness runs the candidate tree's own
`scripts/install-release-bundle.py`, `scripts/verify-review-signer.py` and `scripts/rehearse-review-signer.py`.

`PREPARED.sha256` binds the inputs before the run, and `COORDINATED_REHEARSAL.sha256` binds `PREPARED.sha256` and the
log after it. Log SHA256: `1f4ea6f2cc125c3cb63b73ed24fb397a792b50218c46293673838d710efa096a`.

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

That is 22 of 22, with source parity reported for `2fe9811a2f8de6ecb6094f1084325fa604bca033`.

### Activation drill (disposable VM, the image above)

`evidence/current-2fe9811/activation-drill/drill.py` runs the tested commit's own `scripts/activate-review-signer.py`,
including its real `check-signer-cutover.py` preflight, `verify-signer-provenance.py` and `audit_boundary.py`. It runs
them against production paths in a disposable ARM Linux VM (systemd, amd64 images under emulation), with disposable
founder, reviewer, gateway and audit keys:

- a founder-signed policy;
- an applied ledger fixture;
- the maintenance fence;
- a running previous signer;
- a findings log holding two V1-format records.

It then checks the activated signer and the offline reader against the resulting log. `ACTIVATION_DRILL.sha256`
binds `PREPARED.sha256` (the drill, the expired test certificate and the fixture pack) and the log. Log SHA256:
`2a29886216719b86ee1b525d15e3e4153ecc530e488c05dc2e584c9a6c0ee745`.

```text
RELEASE HOST FIXTURE (APPLIED, BUNDLES INSTALLED, FENCED): PASS
ACTIVATION WITHOUT AUDIT RECIPIENT REFUSED, OLD SIGNER UNTOUCHED: PASS
ACTIVATION WITH A SIGNED BUT EXPIRED RECIPIENT REFUSED, OLD SIGNER UNTOUCHED: PASS
SIGNED PROVENANCE: PASS
EXACT RUNTIME IMAGE: PASS
SOURCE PARITY: PASS
SIGNER CUTOVER PREFLIGHT: PASS
HISTORICAL AUDIT BOUNDARY: CAPTURED
REAL ACTIVATION WRAPPER WITH REAL PREFLIGHT AND LEGACY FENCE: PASS
NEW SIGNER RUNNING, OLD RETAINED STOPPED, FENCE, LEDGER AND V1 LOG UNCHANGED: PASS
NEW NONCE STORE FENCE OBSERVED, THEN SIGNED APPROVE AND REJECT VERIFIED: PASS
V1 BOUNDARY CAPTURED; READER: V1 PREFIX LABELLED V1_LEGACY_UNSEALED (PLAINTEXT AS V1 WROTE IT) + V2 SEALED ANSWER, FOUNDER AND OPERATOR: PASS
SIGNER CONTAINER RESTART KEEPS DURABLE STATE: PASS
ACTIVATION DRILL: PASS
```

The drill covers:

- activation refusal with no recipient and with a signed but expired recipient;
- the real wrapper, through signed provenance, the 601-second legacy fence and V1 boundary capture;
- the previous signer retained and stopped;
- the fence, ledger and V1 log unchanged;
- the new nonce store's startup refusal;
- signed APPROVE and REJECT, verified by the gateway code;
- the offline reader reading the V1 prefix as unsealed (`V1_LEGACY_UNSEALED`) and the sealed V2 answer, for both
  founder and operator;
- durable state across a container restart.

The drill harness is the one used for the rejected earlier code 1e776b8, with one change: it expects the reader's new
`V1_LEGACY_UNSEALED` label. It runs outside the repository and is committed here as evidence tooling. This run is its first on this code, from a VM whose drill paths
were reset.

### Production audit-log compatibility (read-only)

`evidence/current-2fe9811/audit-compatibility/production-audit-compatibility.txt` records a read-only check on the
production host:

- The live findings log holds 49 V1 records, with no torn tail, no pending marker and no `answer_not_sealed` or
  recovery record.
- The tested commit's `audit_boundary.describe_prefix` accepts all 49 records.
- The image above, isolated and run on a root-only temporary copy, validates the log without an audit failure.

No record content was printed or copied off the host.

### Evidence artifact inventory

All of these files are under `docs/security/evidence/current-2fe9811/` and are text. `MANIFEST.sha256` covers each of
them. The image evidence is in `docs/security/evidence/signer-2fe9811/`.

| Artifact | Content |
|---|---|
| `SOURCE_BLOBS.tsv` | All 55 non-documentation paths that differ from the base, with blob and SHA256 |
| `final-suite/` | `CANDIDATE`, `TREE`, `pytest.log`, `EVIDENCE.sha256` |
| `ci/github-actions-runs.json` | The four GitHub Actions runs on the tested commit |
| `native-integration/` | `CANDIDATE`, `IMAGE_ID`, `native-integration.log`, `NATIVE_INTEGRATION.sha256` |
| `coordinated/` | `BASE`, `CANDIDATE`, `TREE`, `IMAGE_ID`, `vm-rehearsal.sh`, `coordinated-rehearsal.log`, `PREPARED.sha256`, `COORDINATED_REHEARSAL.sha256` |
| `activation-drill/` | `drill.py`, `expired.crt` (a public test certificate, expired 2020), `activation-drill.log`, `PREPARED.sha256`, `ACTIVATION_DRILL.sha256` |
| `audit-compatibility/` | `production-audit-compatibility.txt` |

Some artifacts are deliberately not committed:

- The fixture pack: it can be rebuilt from the two commits, and its hash is recorded above.
- The image archive and the full vulnerability report: both are referenced by hash in
  `signer-2fe9811/PROVENANCE_ARTIFACTS.sha256`.

No private keys, credentials, production audit records or production logs are part of this evidence.

### Scope and limitations

- No rehearsal ran a production apply or a live production signer replacement. The native build, smoke and
  integration ran on the production host only inside isolated containers, with disposable keys and no production
  service, signer, ledger or timer touched.
- The coordinated rehearsal and the activation drill ran on ARM Linux, with the amd64 image under emulation.
- The durable fail-closed state, the crash window and the founder recovery are exercised by the full regression
  (`tests/test_review_signer.py`, `tests/test_read_review_findings.py`). No rehearsal forces a real CMS
  encryption failure or a crash inside the image.
- The CMS resource measurement in `REVIEW_SIGNER_IMAGE_ASSESSMENT_FEADBC6.md` was taken on the earlier image. The
  functions it exercised (`raw_answer`, `seal_answer`, `_certificates`) are byte-identical in the tested commit (checked
  function by function), but it was not repeated on this image.
- Signed provenance for this image, the founder's CVE risk acceptance, the production binding review and production
  activation are produced only during the production release. They remain mandatory and are not claimed here.

## Historical records (earlier candidates; not evidence for this release)

The sections below describe earlier candidates and earlier signer images. Each lists the tested commit and image it
covered. None of them covers the tested commit or the image above.

Evidence for eight later candidates is not repeated here. It was recorded in evidence commits that local review
rejected:

- 1e776b8 (image `sha256:0f893a07...d827`), in bbfa25c;
- a5f3fb8 (image `sha256:7b09ba0d...0e28`), in 4bc299a;
- be378b1 (image `sha256:cabc7863...ad76`), in 8bed473;
- b64671d (image `sha256:f8a6bb7a...f25f`), in e8919b4;
- c607667 (image `sha256:772442b5...2b03`), in e4f8e26;
- 7b7ec3b, in c72d52f;
- 2929ef1 (image `sha256:40f5ffb6...bcca3`, built from 7b7ec3b), in 04820d3;
- 9a7da41 (image `sha256:90c9ea02...952d`), in 8f69017 and cc46b09.

## Historical record: tested commit f773309 (does not certify this release)

#### Identity

| Item | Value |
|---|---|
| Base (production Sequence 15) | `d8342f76a7b80e8fbebd6999e1b140acfd370d79` |
| Tested commit | `f773309279d65247f71f497ae79ace0364e3f2e4` |
| Tested tree | `19c8924bceecf3da8024ab864e7159846a409951` |
| Signer image build commit | `feadbc6f272bfb4ac787cd92179313c7631337be` |
| Native signer image (linux/amd64) | `sha256:6a07a9dd162b04746c70b5fb5c4fe77d84e6a24a6f1d1f66a55cc343a1ec8a97` |

Candidate d5bf283 was one evidence-only commit on top of this tested commit. It was rejected by local review. That commit changes this file and adds
files under `docs/security/evidence/historical-f773309/`. It changes nothing outside `docs/`. The candidate can be checked
by running `git diff --name-only f773309279d65247f71f497ae79ace0364e3f2e4 <candidate>`, which lists only `docs/` paths.
These checks applied to f773309 and its image only.

The full regression, the coordinated rehearsal and the native integration below all ran against this tested commit
and this image, on 2026-12-17 (UTC).

#### Signer image source parity (build commit versus tested commit)

The image was built from `feadbc6`. Its five build inputs are blob-identical at the tested commit. Between `feadbc6`
and `f773309`, the only non-test, non-documentation change is `scripts/read-review-findings.py`, the offline audit
reader. That file is not part of the image. The build inputs are recorded in `evidence/signer-feadbc6/BUILD_INPUTS.sha256`. The comparison is
in `evidence/historical-f773309/BUILD_INPUT_PARITY.txt`.

| Build input | Blob (at `feadbc6` and `f773309`) | SHA256 |
|---|---|---|
| `Dockerfile` | `a2728e7a8fa5cf03d9b0a654e66e7bb40593b5fc` | `1748c7c5a68a550f405228a14a4e3aeab33f3404a98a76a7e51558d653cb68e5` |
| `app/__init__.py` | `e69de29bb2d1d6434b8b29ae775ad8c2e48c5391` | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| `app/redact.py` | `0b72abecbe549a176e68f051fec085ca5071b289` | `55982df58de65d2d7a203f40b4b6445f55204fb7f160bd1964ac825c63239a53` |
| `app/release_gateway.py` | `f503c5789c6465754d0bbb5caccde289e00c8d54` | `3ffaa21fa08627dcb343d2624b1e42fdf8a4b243ce01c8d0276cfdcfbfc2f0e0` |
| `app/review_signer.py` | `622729c0cbde8d6d2b26f73d8f39c38f783cd9b5` | `fb2f75396a2b712f9740aba55ca99f0a7223344c9a7d8b4b72ea11796a1ad7ad` |

Result: `BUILD INPUT PARITY: PASS 5/5`. The native build, smoke test, CVE parity and CMS resource evidence for this
image are recorded in `REVIEW_SIGNER_IMAGE_ASSESSMENT_FEADBC6.md` and `evidence/signer-feadbc6/`.

#### Release source identities (tested commit)

The table lists each runtime and release-tooling file that differs from the base, along with the unchanged signer
inputs. "Changed" means that the release diff carries an `index` line, holding an abbreviated form of the blob. The
complete inventory is in `evidence/historical-f773309/SOURCE_BLOBS.tsv`. It lists all 55 non-documentation paths that
differ from the base, test files included, each with its full blob ID and SHA256.

| File | Blob | SHA256 | Versus base |
|---|---|---|---|
| `app/__init__.py` | `e69de29bb2d1d6434b8b29ae775ad8c2e48c5391` | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` | unchanged |
| `app/redact.py` | `0b72abecbe549a176e68f051fec085ca5071b289` | `55982df58de65d2d7a203f40b4b6445f55204fb7f160bd1964ac825c63239a53` | unchanged |
| `app/release_host.py` | `c115ce9c7812565cc7255a497e32a05550f4b589` | `ee0919175fd31fbb795526e6fae0e9e87a34d319cd3897344d8205efe37dfbd3` | unchanged |
| `scripts/install-release-bundle.py` | `b312e34aa7a18fc3b929e576df2400d343550c9b` | `5177085d8917001bd5313afa5b3538ec1e3bb7b06cb889e68ef61674b7f5d80f` | unchanged |
| `.github/workflows/python-tests.yml` | `1d41cc222c353daa48b08e794ab6f2641485ac49` | `d03c2ce7fbfef8d549260706a76960b9e8610fef679667a078c257f20b66dfcd` | changed |
| `Dockerfile` | `a2728e7a8fa5cf03d9b0a654e66e7bb40593b5fc` | `1748c7c5a68a550f405228a14a4e3aeab33f3404a98a76a7e51558d653cb68e5` | changed |
| `docker-compose.yml` | `22dd9cbbbee608051d60408b9482d84a82f152d6` | `075bf3956c9a6e8959760c3f741e75b36b38575f71bcfc355f9605df02e9ab9a` | changed |
| `app/providers.py` | `39ca99642788c540b97a778e593eb0cfb87c2f93` | `0dc6e8ef8f86832f631de57330430992d1a2401b473793ea19d9e89e0f050a69` | changed |
| `app/reasoner.py` | `5d043278c11e0875ab0ecedb9e775789160d67ae` | `d63129552bf865fdaf48b6e59a91d913ec2c84681fe6f65b3b98cb2c856e7c03` | changed |
| `app/release_gateway.py` | `f503c5789c6465754d0bbb5caccde289e00c8d54` | `3ffaa21fa08627dcb343d2624b1e42fdf8a4b243ce01c8d0276cfdcfbfc2f0e0` | changed |
| `app/release_gateway_service.py` | `d723b57180b64239e6a35434783f78e0456494e0` | `f73050d62bc024a4d5b2a481e44dd8a241f3835e39b59c76455ca14aa1aa6318` | changed |
| `app/review_signer.py` | `622729c0cbde8d6d2b26f73d8f39c38f783cd9b5` | `fb2f75396a2b712f9740aba55ca99f0a7223344c9a7d8b4b72ea11796a1ad7ad` | changed |
| `scripts/activate-review-signer.py` | `9778ec35e24b0d31ce47c16528f68901e1bf4333` | `9e79684199df6b825c30d8106c17350eb0a641ee5e3c293e4315c1459b93abd3` | added |
| `scripts/audit_boundary.py` | `c30ce768691cad99620b614ad344a1909a8a08d8` | `3e7136a9c2961fca659c9d0c58954abe7134b29a0b97d5cf03b887a488ce61ac` | added |
| `scripts/check-signer-cutover.py` | `5a9ad72f97d727b615357369b7647de372c1b716` | `cd664be386ff62f0c06c91ab7d9c64af43ca98486320b6044c502796ceb2241e` | added |
| `scripts/read-review-findings.py` | `db85fa3255327b48cbdbfae034443be6806f8a36` | `4d7ddb982ae9e7a9dba54eb0b1c10d039f43747bf868bd29ddaee5540f426351` | added |
| `scripts/rehearse-review-bundles.py` | `e0b1af257657c942d30476b6814a1b786f81fff3` | `6b67ffc1df2e33646a7256c81c802ef9926ddd80735c818ce9edaad7eee23bf0` | added |
| `scripts/rehearse-review-signer.py` | `c4d942df992250fd6e6139b7c5537af4af842474` | `7a39d31d23b3e51bd34b8e9903babfb08b14b10bd5d32e78be592ca750ad3749` | added |
| `scripts/verify-review-signer.py` | `7ac9f253245988352cc82966ce02ef04adcde143` | `16645277285fc0efc59d3aba5a8409e6df6730221d456f0de3904fa78938f15f` | added |
| `scripts/verify-signer-provenance.py` | `b67b976e0b9a46bef37a9a98b131bd0b077b34e0` | `99ccdce1d8f266e4085bd6bccf029eeb4270bad757d1e1fd726fa80c876ef4d2` | added |

#### Full regression (tested commit)

The full suite ran on macOS (Python 3.12) with the delivery virtual environment. Evidence is in
`evidence/historical-f773309/final-suite/`, and `EVIDENCE.sha256` there binds `CANDIDATE`, `TREE` and `pytest.log`.

`pytest.log` SHA256: `82ae9b480374489334f4fd488a00467be27d04e20457f7b392c97f59387d8d16`

```text
5052 passed, 215 skipped, 2 xfailed, 1 warning in 1041.33s (0:17:21)
```

#### GitHub Actions on the exact tested commit

All four workflows ran on the `pull_request` event with head `f773309279d65247f71f497ae79ace0364e3f2e4`, and each
concluded `success`. The record is in `evidence/historical-f773309/ci/github-actions-runs.json`.

| Workflow | Run ID | Conclusion |
|---|---|---|
| `frontend` | 50100190605 | success |
| `python-tests` | 50100190376 | success |
| `secret-scan` | 50100190354 | success |
| `workflow-lint` | 50100190449 | success |

#### Native signer integration (Linux x86_64, the image above)

The integration harness is `scripts/rehearse-review-signer.py` at the tested commit (blob
`c4d942df992250fd6e6139b7c5537af4af842474`). It ran natively on Linux x86_64 against image `sha256:6a07a9dd…8a97`. The
evidence is in `evidence/historical-f773309/native-integration/`.

The log contains no commit, image or timestamp, so its text is deterministic. This log is byte-identical to the
historical 9e05848 integration log recorded below (SHA256 `6204fc6f…`), and its hash alone does not identify a run. The
run is bound by `NATIVE_INTEGRATION.sha256`, which covers this run's `CANDIDATE` (the tested commit), its `IMAGE_ID`
(the image above), the harness at the tested commit and the log:

```text
d182cacce680e7f1ffe5df05dc8321ac7e3da9413fb64e658bd03e1550ad3d1e  CANDIDATE
d2c1ddb6048d041446480f99b56a1b3c8c7d2c13e7667e07c2c9c5c5afa371a6  IMAGE_ID
7a39d31d23b3e51bd34b8e9903babfb08b14b10bd5d32e78be592ca750ad3749  rehearse-review-signer.py
6204fc6fa5de16b8d53230dbc8e8c45d7fccfd349b5f1e73e446893dbc527a58  native-integration.log
```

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

That is 12 of 12. The native build smoke checks for this image (socket, missing-recipient refusal, non-root UID
10002, kernel isolation) are in `evidence/signer-feadbc6/native-smoke.log`.

#### Coordinated cutover (base `d8342f76` to the tested commit)

The harness is `scripts/rehearse-review-bundles.py` at the tested commit (SHA256 `6b67ffc1…23bf0`, identical to the
historical harness). It ran in an isolated ARM Linux VM with systemd as PID 1, using the image above under amd64
emulation. Its input is a fixture pack containing exactly the base and tested commits (pack SHA256
`0f9ba94716e3afb69aec16793ae2547b51e648f481bf5b5a0e89f072bb14ea5a`). The rehearsal resolves both commits from the
pack before it starts. It then runs the candidate tree's own `scripts/install-release-bundle.py`,
`scripts/verify-review-signer.py` and `scripts/rehearse-review-signer.py`, taken from the pack by `git show`.

The evidence is in `evidence/historical-f773309/coordinated/`. `PREPARED.sha256` binds the `BASE`, `CANDIDATE`, `TREE`
and `IMAGE_ID` files, the pack, the harness and the VM wrapper before the run. `COORDINATED_REHEARSAL.sha256` binds
`PREPARED.sha256` and the log after the run.

Log SHA256: `50804d5375e16538b68438c674ff1392771672f9482cbc46031176e494cd9acc`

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

That is 22 of 22. The log also records the image's source-parity check against the tested commit (`source_sha`
`f773309…`, `source_parity: true`, `architecture: amd64`, `container_executed: false`) and pack
`7391a1d149ed92c9b5ce323848096f346271662c`.

#### Evidence artifact inventory

All of these files are under `docs/security/evidence/historical-f773309/` and are text. `MANIFEST.sha256` covers each of
them.

| Artifact | Content |
|---|---|
| `BUILD_INPUT_PARITY.txt` | The five signer build inputs at `feadbc6` and `f773309` (blob and SHA256) |
| `SOURCE_BLOBS.tsv` | All 55 non-documentation paths that differ from the base, with blob and SHA256 |
| `final-suite/` | `CANDIDATE`, `TREE`, `pytest.log`, `EVIDENCE.sha256` |
| `ci/github-actions-runs.json` | The four GitHub Actions runs on the tested commit |
| `native-integration/` | `CANDIDATE`, `IMAGE_ID`, `native-integration.log`, `NATIVE_INTEGRATION.sha256` (the harness is the tested commit's blob) |
| `coordinated/` | `BASE`, `CANDIDATE`, `TREE`, `IMAGE_ID`, `vm-rehearsal.sh`, `coordinated-rehearsal.log`, `PREPARED.sha256`, `COORDINATED_REHEARSAL.sha256` |

Some artifacts are deliberately not committed. The fixture pack (4.2 MB of Git objects for the base and tested
commits) can be rebuilt from those two commits, and its hash is recorded above. The signer image archive and the full
vulnerability report are referenced by hash in `evidence/signer-feadbc6/PROVENANCE_ARTIFACTS.sha256`. No private keys,
credentials, production audit records or production logs are part of this evidence. The rehearsals used only
disposable keys.

#### Scope and limitations

- The native integration ran on Linux x86_64. The coordinated rehearsal ran on ARM Linux, with the amd64 image under
  emulation. Neither ran on the production host.
- Both rehearsals used disposable keys, disposable systemd units and a post-apply ledger fixture.
- Neither rehearsal performed a production apply, and neither performed a live replacement of the production signer.
- The coordinated rehearsal does not execute `scripts/activate-review-signer.py`, `scripts/check-signer-cutover.py`,
  `scripts/read-review-findings.py` or `scripts/audit_boundary.py`. These are covered only by the full regression,
  through `tests/test_signer_activation.py`, `tests/test_signer_cutover.py`, `tests/test_read_review_findings.py` and
  `tests/test_audit_boundary.py`.
- A separate end-to-end rehearsal of the activation wrapper for this commit was attempted and did not complete. It
  failed at its first step: the drill VM's SSH host identity check did not pass, so no activation step ran. There is
  no activation-wrapper rehearsal result for this commit. No PASS is claimed for one.
- `REVIEW_PROTOCOL_V2_REHEARSAL.md` requires signer provenance and activation evidence. These are produced only during
  the production release: signed provenance for the image above, the founder-authorized production review, and
  production activation followed by verification. They remain mandatory and are not claimed here.

## Historical record: candidate 730e682 (does not certify this release)

Tested commit: `730e6820646617a3b9e75ac017f9ed727bba831a`

Tested tree: `eeaa12dc7f8fd562a0272a50c4ead0b152ea5fb3`

The following blob IDs identify historical rehearsed inputs,
not the current working tree. "Changed"
means the historical file differs from the base `d8342f76a7b80e8fbebd6999e1b140acfd370d79`; its `index` line in the release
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
