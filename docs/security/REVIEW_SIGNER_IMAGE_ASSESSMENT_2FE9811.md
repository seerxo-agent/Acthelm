# Current review signer image security assessment

## Exact identity

Build source (the tested release code):
2fe9811a2f8de6ecb6094f1084325fa604bca033

Source tree:
b4fa770a2dd4ddef4bc6b855fbf113fde345d4ad

Native linux/amd64 image:
sha256:8777fd2c113ea89640b21aa472b5f619598e6b62761897977b572ac86c1d66b9

Evidence: evidence/signer-2fe9811/ (EVIDENCE.sha256 binds every file there).

It was built with `docker buildx build --no-cache --target review-signer` from a clean `git archive` of the build
source, natively on Linux x86_64, with the classic image store, so the image ID is the config digest. The base image
is pinned by digest, and the apt packages the Dockerfile names are pinned by version. Any package apt adds as a new
dependency of those is resolved from the Debian repository at build time and is not pinned, so a rebuild could
differ. The release is therefore bound to this exact image ID (signed provenance), not to a rebuild. REVIEW_SIGNER_IMAGE_ASSESSMENT_FEADBC6.md
and REVIEW_SIGNER_IMAGE_ASSESSMENT.md concern earlier images; they are historical.

## Vulnerability inventory

Trivy 0.77.0. The scanner database is the one recorded in scanner-version.txt (updated 2026-12-21). It was refreshed
before the scan, the scan ran with `--skip-db-update`, and the version was checked again afterwards.

Unsuppressed findings:

- Critical: 1
- High: 60
- Medium: 114
- Low: 94
- Unknown: 20
- Total: 289

The scanner reported a fixed package version for 0 findings. There are 22 unique Critical/High
identifiers, listed with package and installed version in evidence/signer-2fe9811/cve-assessment-input.json:

CVE-2025-69720, CVE-2026-106553, CVE-2026-106555, CVE-2026-106583, CVE-2026-119373, CVE-2026-119374, CVE-2026-119379, CVE-2026-119586, CVE-2026-137717, CVE-2026-154739, CVE-2026-154740, CVE-2026-16742, CVE-2026-54369, CVE-2026-59999, CVE-2026-60000, CVE-2026-60002, CVE-2026-76642, CVE-2026-78408, CVE-2026-78409, CVE-2026-78410, CVE-2026-91094, CVE-2026-9538

Compared with the previous candidate image, scanned with the same database:

```text
PREVIOUS_IMAGE sha256:90c9ea0245dd517d3d0633cf2c24fdf4f01d8fb286af615a021b0308f52a952d (scanned 2026-12-21; database: 2026-12-21)
CURRENT_IMAGE sha256:8777fd2c113ea89640b21aa472b5f619598e6b62761897977b572ac86c1d66b9
PREVIOUS_TOTAL 289
CURRENT_TOTAL 289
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
2026-12-20 database: image sha256:40f5ffb6... (7b7ec3b) 280 findings, identical to 772442b5
2026-12-21 database: the same 40f5ffb6 image rescanned gives 289 findings (added 9, removed 0); all nine are
  libsqlite3-0 3.46.1-7+deb13u2, severity UNKNOWN, no fixed version (CVE-2026-156327 to CVE-2026-156335)
2026-12-21 database: image sha256:90c9ea02... (9a7da41) 289 findings, identical to that rescan
2026-12-21 database: this image (2fe9811) 289 findings, identical to 90c9ea02 (cve-parity.log)
New CRITICAL/HIGH identifiers from the 2026-12-20 database (none added on 2026-12-21):
CVE-2026-154739 libsqlite3-0 3.46.1-7+deb13u2 HIGH, no fixed version reported
CVE-2026-154740 libsqlite3-0 3.46.1-7+deb13u2 HIGH, no fixed version reported
scanner-version.txt is recorded after the database refresh and before the scan, which runs with --skip-db-update;
the version is re-checked after the scan.
Base image (digest-pinned) and the apt package versions the Dockerfile pins are unchanged.
```

The only build input that differs from the earlier images is app/review_signer.py, which is standard-library Python.

No vulnerability is claimed to be remediated, and no earlier founder acceptance is inherited by this image.
CVE-2026-154739 and CVE-2026-154740 have never been accepted. The absence of a scanner-reported fix does not
establish that no upstream remediation exists.

## Exposure of the SQLite findings

| CVE | Package | Severity | Scanner description (summary) |
|---|---|---|---|
| CVE-2026-154739 | libsqlite3-0 3.46.1-7+deb13u2 | HIGH | Heap buffer overflow in FTS5 NEAR queries (`fts5ExprNearIsMatch`); needs an attacker able to execute SQL on FTS5 tables with pgsz=65536 |
| CVE-2026-154740 | libsqlite3-0 3.46.1-7+deb13u2 | HIGH | Heap buffer overflow in `fts5MergePrefixLists`; needs a malicious database file or SQL that builds a malformed FTS5 index, then a prefix MATCH query |
| CVE-2026-156327 to CVE-2026-156335 | libsqlite3-0 3.46.1-7+deb13u2 | UNKNOWN | Nine findings added by the 2026-12-21 database; no severity, description or fixed version yet. The scanner titles name defects in SQLite's SQL engine and extensions (NULL dereference, uncontrolled recursion incl. R-Tree, FTS3/4/5 memory leaks and divide by zero, integer overflow in `qrfEscape`, hidden columns), all "before 3.55.0" |

The two HIGH findings need a process that loads SQLite and either runs attacker-influenced SQL or opens an
attacker-supplied database. By their titles the nine new findings are likewise defects reached only through SQLite
executing SQL; that is the scanner's title text, not an analysis of each defect.
The signer was measured on this exact image, natively on Linux x86_64, isolated (no network, read-only, all
capabilities dropped, uid 10002). The probe runs the full native signer integration, which starts the real signer
(`python -m app.review_signer`) as a subprocess and takes it through complete review cycles: nonce store, reviewer
exchange, strict answer validation, recording, CMS sealing and signing. Throughout, a watcher thread reads
`/proc/<pid>/maps` of every process in the container every 10 ms. A shared library stays mapped until its process
exits, so a signer that ever loaded SQLite would be seen. Evidence: evidence/exposure-2fe9811/ (EXPOSURE.sha256 binds the image ID, the probe,
the integration harness and the log).

```text
IMAGE_SQLITE_FILES ['/usr/lib/x86_64-linux-gnu/libsqlite3.so.0', '/usr/lib/x86_64-linux-gnu/libsqlite3.so.0.8.6', '/usr/local/lib/python3.12/lib-dynload/_sqlite3.cpython-312-x86_64-linux-gnu.so']
LINKS_LIBSQLITE3 /usr/bin/openssl False
LINKS_LIBSQLITE3 /usr/bin/ssh-keygen False
LINKS_LIBSQLITE3 /usr/local/bin/python False
GIT_IN_IMAGE False
SIGNER INTEGRATION REHEARSAL: PASS
REHEARSAL_EXIT 0
PROCESSES_OBSERVED 73
SIGNER_PROCESSES_OBSERVED 1 ['/usr/local/bin/python -m app.review_signer']
PROBE_PROCESS_SQLITE_MODULES [] MAPS False
ANY_OTHER_PROCESS_MAPPED_LIBSQLITE3 False
```

- The library is present on disk (it is a dependency of the base image's Python `_sqlite3` extension).
- No executable the signer starts links it: `openssl` (x509 and cms) and `ssh-keygen` do not. `git` is not in the
  image.
- The signer process, which runs for the whole rehearsal, never mapped `libsqlite3`. A library stays mapped until
  its process exits, so a load at any time would have been seen at the next 10 ms sample.
- Sampling can miss a process that starts and exits within one interval. The programs the signer starts are covered
  by the static check above instead: `openssl` and `ssh-keygen` do not link `libsqlite3`. No other process in the
  container was seen mapping it.
- The signer has no code path that opens a database or executes SQL.

So on the signer's runtime path none of these SQLite findings is reachable. This is a measurement of the code paths
exercised here, not a proof for every possible future code change. Removing the library from the image is not done
in V1 (DEC-005 freeze; it would change the pinned base image). This assessment does not accept the risk: that is the
founder's decision when signing provenance.

## Native runtime evidence

```text
2026-12-21T10:10:16Z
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
