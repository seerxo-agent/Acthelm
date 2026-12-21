# Current review signer image security assessment

## Exact identity

Build source (the tested release code):
7b7ec3bec8acaa91c0bfab39c572e8efb5c4287f

Source tree:
d5dbac9dc7462493fdbca49de3ea5c15be0051de

Native linux/amd64 image:
sha256:40f5ffb6e3cb9d31b8ebdc784290b320deda952f8cd57ab9655a284aeb4bcca3

Evidence: evidence/signer-7b7ec3b/ (EVIDENCE.sha256 binds every file there).

It was built with `docker buildx build --no-cache --target review-signer` from a clean `git archive` of the build
source, natively on Linux x86_64, with the classic image store, so the image ID is the config digest. The base image
is pinned by digest and every installed apt package by version (Dockerfile). REVIEW_SIGNER_IMAGE_ASSESSMENT_FEADBC6.md
and REVIEW_SIGNER_IMAGE_ASSESSMENT.md concern earlier images; they are historical.

## Vulnerability inventory

Trivy 0.77.0. The scanner database is the one recorded in scanner-version.txt (updated 2026-12-20). It was refreshed
before the scan, the scan ran with `--skip-db-update`, and the version was checked again afterwards.

Unsuppressed findings:

- Critical: 1
- High: 60
- Medium: 114
- Low: 94
- Unknown: 11
- Total: 280

The scanner reported a fixed package version for 0 findings. There are 22 unique Critical/High
identifiers, listed with package and installed version in evidence/signer-7b7ec3b/cve-assessment-input.json:

CVE-2025-69720, CVE-2026-106553, CVE-2026-106555, CVE-2026-106583, CVE-2026-119373, CVE-2026-119374, CVE-2026-119379, CVE-2026-119586, CVE-2026-137717, CVE-2026-154739, CVE-2026-154740, CVE-2026-16742, CVE-2026-54369, CVE-2026-59999, CVE-2026-60000, CVE-2026-60002, CVE-2026-76642, CVE-2026-78408, CVE-2026-78409, CVE-2026-78410, CVE-2026-91094, CVE-2026-9538

Compared with the previous candidate image, scanned with the same database:

```text
PREVIOUS_IMAGE sha256:772442b5cff50aa2d4661baaf091116164fe89efc5bda5aeffe9b9e2fca52b03 (database updated 2026-12-20)
CURRENT_IMAGE sha256:40f5ffb6e3cb9d31b8ebdc784290b320deda952f8cd57ab9655a284aeb4bcca3
PREVIOUS_TOTAL 280
CURRENT_TOTAL 280
ADDED 0
REMOVED 0
UNIQUE_CRITICAL_HIGH 22
CVE-2025-69720
CVE-2026-106553
CVE-2026-106555
CVE-2026-106583
CVE-2026-119373
CVE-2026-119374
CVE-2026-119379
CVE-2026-119586
CVE-2026-137717
CVE-2026-154739
CVE-2026-154740
CVE-2026-16742
CVE-2026-54369
CVE-2026-59999
CVE-2026-60000
CVE-2026-60002
CVE-2026-76642
CVE-2026-78408
CVE-2026-78409
CVE-2026-78410
CVE-2026-91094
CVE-2026-9538
EXACT_CVE_PARITY True
```

Database history (cve-db-attribution.log):

```text
Vulnerability database history for the Seq16 signer images (Trivy 0.77.0, unchanged)
2026-12-17 database: image sha256:0f893a07... (1e776b8) 276 findings, 20 unique CRITICAL/HIGH (identical to feadbc6)
2026-12-20 database: the same 0f893a07 image rescanned gives 280 findings (added 18, removed 14); the vulnerable
  package names and installed versions are unchanged
2026-12-20 database: image sha256:7b09ba0d... (a5f3fb8) 280 findings, identical to that rescan
2026-12-20 database: image sha256:cabc7863... (be378b1) 280 findings, identical to 7b09ba0d
2026-12-20 database: image sha256:f8a6bb7a... (b64671d) 280 findings, identical to cabc7863
2026-12-20 database: image sha256:772442b5... (c607667) 280 findings, identical to f8a6bb7a
2026-12-20 database: this image (7b7ec3b) 280 findings, identical to 772442b5 (cve-parity.log)
New CRITICAL/HIGH identifiers from the 2026-12-20 database:
CVE-2026-154739 libsqlite3-0 3.46.1-7+deb13u2 HIGH, no fixed version reported
CVE-2026-154740 libsqlite3-0 3.46.1-7+deb13u2 HIGH, no fixed version reported
scanner-version.txt is recorded after the database refresh and before the scan, which runs with --skip-db-update;
the version is re-checked after the scan.
Base image (digest-pinned) and apt package versions (pinned in the Dockerfile) are unchanged.
```

The only build input that differs from the earlier images is app/review_signer.py, which is standard-library Python.

No vulnerability is claimed to be remediated, and no earlier founder acceptance is inherited by this image.
CVE-2026-154739 and CVE-2026-154740 have never been accepted. The absence of a scanner-reported fix does not
establish that no upstream remediation exists.

## Native runtime evidence

```text
2026-12-21T05:58:18Z
NATIVE SOCKET: PASS
MISSING AUDIT RECIPIENT REFUSAL (HTTP 503): PASS
NON-ROOT UID 10002: PASS
CapEff:	0000000000000000
CapBnd:	0000000000000000
NoNewPrivs:	1
KERNEL ISOLATION: PASS
MEMORY LIMIT: 268435456
PLATFORM: x86_64 native
PRODUCTION KEYS USED: NO
PRODUCTION DEPLOYMENT: NONE
```

The native signer integration (12/12), the coordinated cutover (22/22) and the activation drill all ran with this
image. See REVIEW_PROTOCOL_V2_COMBINED_REHEARSAL.md, "Current evidence".

## Residual risk and release authorization

The image retains unresolved vulnerability findings. No scanner suppression or vulnerability waiver is introduced. The
full scan and the image archive are bound by PROVENANCE_ARTIFACTS.sha256.

This evidence supports independent release review. It does not constitute founder risk acceptance, a binding
reviewer approval or deployment authorization. Production keys were not used, and no production deployment was
performed.
