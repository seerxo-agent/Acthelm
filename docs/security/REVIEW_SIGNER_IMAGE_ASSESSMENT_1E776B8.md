# Current review signer image security assessment

## Exact identity

Build source (the tested release code):
1e776b812c061547b94ad02e628f43b5ac484ea4

Source tree:
ddac0066c83f44e9a0d98e49ef3989027edee5c4

Native linux/amd64 image:
sha256:0f893a0756119e9ea7dd427a12baa00b051d8cc0415d05cac96d1c2fdc3ad827

Evidence: evidence/signer-1e776b8/ (EVIDENCE.sha256 binds every file there).

It was built with `docker buildx build --no-cache --target review-signer` from a clean `git archive` of the build
source, natively on Linux x86_64, with the classic image store, so the image ID is the config digest.
REVIEW_SIGNER_IMAGE_ASSESSMENT_FEADBC6.md and REVIEW_SIGNER_IMAGE_ASSESSMENT.md concern earlier images. They are
retained as historical evidence.

## Vulnerability inventory

Trivy 0.77.0 (scanner-version.txt), scanning the saved image archive.

Unsuppressed findings:

- Critical: 1
- High: 58
- Medium: 98
- Low: 94
- Unknown: 25
- Total: 276

There are 20 unique Critical/High CVE identifiers, and the scanner reported no fixed package version for any of them.
They are listed in evidence/signer-1e776b8/cve-assessment-input.json.

Compared with the feadbc6 image inventory (by identifier, package, installed version and severity):

```text
PREVIOUS_IMAGE sha256:6a07a9dd162b04746c70b5fb5c4fe77d84e6a24a6f1d1f66a55cc343a1ec8a97
CURRENT_IMAGE sha256:0f893a0756119e9ea7dd427a12baa00b051d8cc0415d05cac96d1c2fdc3ad827
PREVIOUS_TOTAL 276
CURRENT_TOTAL 276
ADDED 0
REMOVED 0
UNIQUE_CRITICAL_HIGH 20
CVE-2025-69720
CVE-2026-106553
CVE-2026-106555
CVE-2026-106583
CVE-2026-119373
CVE-2026-119374
CVE-2026-119379
CVE-2026-119586
CVE-2026-137717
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

The base image and the packages are unchanged. The only build input that differs from feadbc6 is
app/review_signer.py, which is standard-library Python.

No vulnerability is claimed to be remediated by parity, and no earlier founder acceptance is inherited by this image.
The absence of a scanner-reported fix does not establish that no upstream remediation exists.

## Native runtime evidence

```text
2026-12-17T19:35:11Z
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
