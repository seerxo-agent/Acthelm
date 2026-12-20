# Current review signer image security assessment

## Exact identity

Build source (the tested release code):
a5f3fb8c5b0272243fa033b3c0968f17c3c830c7

Source tree:
396fe99315913d21ced8089038096e0471be2eba

Native linux/amd64 image:
sha256:7b09ba0dea96c756c2031fe44b659984193ee72f6f6c7d62b5c2cdb0943d0e28

Evidence: evidence/signer-a5f3fb8/ (EVIDENCE.sha256 binds every file there).

It was built with `docker buildx build --no-cache --target review-signer` from a clean `git archive` of the build
source, natively on Linux x86_64, with the classic image store, so the image ID is the config digest. The base image
is pinned by digest and every installed apt package by version (Dockerfile). REVIEW_SIGNER_IMAGE_ASSESSMENT_FEADBC6.md
and REVIEW_SIGNER_IMAGE_ASSESSMENT.md concern earlier images; they are historical.

## Vulnerability inventory

Trivy 0.77.0 (scanner-version.txt), scanning the saved image archive on 2026-12-20.

Unsuppressed findings:

- Critical: 1
- High: 60
- Medium: 114
- Low: 94
- Unknown: 11
- Total: 280

The scanner reported a fixed package version for 0 findings. There are 22 unique Critical/High
identifiers, listed with package and installed version in evidence/signer-a5f3fb8/cve-assessment-input.json:

CVE-2025-69720, CVE-2026-106553, CVE-2026-106555, CVE-2026-106583, CVE-2026-119373, CVE-2026-119374, CVE-2026-119379, CVE-2026-119586, CVE-2026-137717, CVE-2026-154739, CVE-2026-154740, CVE-2026-16742, CVE-2026-54369, CVE-2026-59999, CVE-2026-60000, CVE-2026-60002, CVE-2026-76642, CVE-2026-78408, CVE-2026-78409, CVE-2026-78410, CVE-2026-91094, CVE-2026-9538

### Change since the earlier image

cve-parity.log compares this scan with the 2026-12-17 scan of the earlier image: 18 findings added, 14 removed. That
earlier image, rescanned on 2026-12-20, gives a set identical to this image's. The change therefore comes from the
vulnerability database, not from the image (cve-db-attribution.log):

```text
CVE inventory change versus image sha256:0f893a0756119e9ea7dd427a12baa00b051d8cc0415d05cac96d1c2fdc3ad827 (1e776b8)
Scanner: Trivy 0.77.0 (scanner-version.txt, unchanged)
1e776b8 image scanned 2026-12-17 (database of that day): 276 findings
Same 1e776b8 image rescanned 2026-12-20 (database of that day): 280 findings, added 18, removed 14
This image (a5f3fb8) scanned 2026-12-20: 280 findings
This image versus the 1e776b8 image rescanned the same day: identical (added 0, removed 0)
Vulnerable package names and installed versions: identical
New CRITICAL/HIGH identifiers since 2026-12-17, attributed to the vulnerability database:
CVE-2026-154739 libsqlite3-0 3.46.1-7+deb13u2 HIGH, no fixed version reported
CVE-2026-154740 libsqlite3-0 3.46.1-7+deb13u2 HIGH, no fixed version reported
Base image (digest-pinned) and apt package versions (pinned in the Dockerfile) are unchanged.
```

The only build input that differs from the earlier image is app/review_signer.py, which is standard-library Python.

No vulnerability is claimed to be remediated, and no earlier founder acceptance is inherited by this image.
CVE-2026-154739 and CVE-2026-154740 are new to any assessment and have never been accepted. The absence of a
scanner-reported fix does not establish that no upstream remediation exists.

## Native runtime evidence

```text
2026-12-20T09:57:43Z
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
