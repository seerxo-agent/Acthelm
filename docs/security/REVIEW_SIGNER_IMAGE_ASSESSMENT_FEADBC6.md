# Historical review signer image security assessment (feadbc6)

This image is not the release image. The current assessment is REVIEW_SIGNER_IMAGE_ASSESSMENT_1E776B8.md.

## Exact identity

Build source:
feadbc6f272bfb4ac787cd92179313c7631337be

Source tree:
5fac666277bbf7a16849cafc900f195dac5fb7cc

Native linux/amd64 image:
sha256:6a07a9dd162b04746c70b5fb5c4fe77d84e6a24a6f1d1f66a55cc343a1ec8a97

Evidence: evidence/signer-feadbc6/

The earlier REVIEW_SIGNER_IMAGE_ASSESSMENT.md concerns
a different image and is retained as historical evidence.

## Current vulnerability inventory

Trivy 0.77.0.
Database updated 2026-12-17 07:10:57 UTC.

Unsuppressed findings:

- Critical: 1
- High: 58
- Medium: 98
- Low: 94
- Unknown: 25
- Total: 276

There are 20 unique Critical/High CVE identifiers.
No fixed package version was reported by the scanner.

The current scan was compared with the earlier signer
inventory using vulnerability identifier, package,
installed version, fixed version, severity and result type.

Added findings: 0.
Removed findings: 0.
Exact inventory parity: true.

The current Critical/High inventory is recorded in
evidence/signer-feadbc6/cve-assessment-input.json.

The earlier assessment contains individual conditional
exposure analyses for these same CVE identifiers.
Those analyses are historical, not fresh execution tracing
of every affected component in this image.

No vulnerability is claimed to be remediated by parity.
The absence of a scanner-reported fix does not establish
that no upstream remediation exists.

## Current native runtime evidence

Native x86_64 smoke verification passed:

- Unix socket startup.
- Missing audit recipient refusal with HTTP 503.
- Non-root UID 10002.
- Zero effective and bounding capabilities.
- NoNewPrivs enabled.
- Container memory limit of 256 MiB.

The maximum-response CMS test exercised the actual
raw_answer and seal_answer functions in this image.

Observed results:

- Raw response: 1,000,000 bytes.
- CMS output: 1,806,579 bytes.
- CMS encryption: 0.099 seconds.
- Total test: 0.5647 seconds.
- Founder exact recovery: PASS.
- Operator exact recovery: PASS.
- Container memory peak: 34,324,480 bytes.
- Memory limit utilization: 12.79 percent.
- OOM events: 0.
- OOM kills: 0.

The test used disposable keys, no network, a read-only
root filesystem and restricted container privileges.

It does not establish maximum concurrent production
memory consumption or exhaustive runtime reachability.

## Residual risk and release authorization

The current image retains unresolved vulnerability findings.
No scanner suppression or vulnerability waiver is introduced.

The full scan and image archive are bound by
PROVENANCE_ARTIFACTS.sha256.

The evidence supports independent release review.
It does not constitute founder risk acceptance,
a binding reviewer approval or deployment authorization.

Production keys were not used.
Production deployment was not performed.
