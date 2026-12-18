# Review signer image security assessment

## Scope and identity

This assessment concerns the native linux/amd64 signer
image built from source commit:

21383db59fcc7ae2dab6c8cf0fc7a73efca1cbc4

Source tree:

ced5a101e97d8fd6fb6d8636d9ce95697272b002

Image ID:

sha256:6cd43e0ad863999b304f37a5bfc12a4e18fc59699f9689c791a5c64021d201b2

The assessment applies to this exact image, not to
historical rehearsal images or arbitrary future builds.

## Vulnerability inventory

Trivy 0.77.0, database updated 2026-12-17 07:10:57 UTC.

Debian 13.8, 97 OS packages.

Unsuppressed findings:
- Total: 276
- Critical: 1
- High: 58
- Medium: 98
- Low: 94
- Unknown: 25

There are 20 unique Critical/High CVE identifiers.
The scanner reports no fixed package version for these
findings. This does not prove that no upstream fix or
alternative supported package exists.

No findings have been suppressed.

## Observed runtime controls

Native execution confirmed x86_64, UID/GID 10002,
zero effective and bounding capabilities, and
NoNewPrivs=1.

The candidate deployment specifies a read-only root
filesystem, all capabilities dropped, no-new-privileges,
256 MiB memory limit, PID limit 64, and an internal
review network.

The activation code checks the intended isolation,
execution configuration, network and bind mounts.

The isolated inspection used network none. This is
not identical to production networking: production
requires communication with the reasoner.

The signer uses ssh-keygen for signatures and OpenSSL
for certificate validation and CMS encryption.

The source inspection found no direct invocation of
ssh, scp, sftp, infocmp, Perl, mount or nsenter in the
inspected signer execution path.

Importing app.review_signer succeeded without loading
SQLite, ctypes or curses. Dynamic dependency inspection
of Python, ssh-keygen and OpenSSL did not show SQLite,
libacl, ncurses or Kerberos libraries.

These observations are not exhaustive execution tracing.

## Individual Critical/High findings

All findings remain open in the scanner inventory.

| CVE | Conditional exposure assessment |
| --- | --- |
| CVE-2026-76642 | Mount tools present. Privileged mount operations are not part of the inspected signer path; capability and privilege restrictions mitigate exposure. |
| CVE-2026-78408 | nsenter present. No privileged nsenter operation was observed in the inspected signer path. |
| CVE-2026-78409 | Mount tools present. No application mount operation was observed; deployment privilege restrictions mitigate exposure. |
| CVE-2026-78410 | Mount tools present. No privileged bind-mount operation by the signer was observed. |
| CVE-2026-91094 | dpkg present, but dpkg-source was not found. No runtime source-package processing was observed. |
| CVE-2026-54369 | libacl installed. No affected ACL call was identified in the inspected source or observed loaded libraries. |
| CVE-2026-137717 | Kerberos client libraries installed. KDC server executables were not found. |
| CVE-2025-69720 | infocmp present. No invocation or curses import was observed in the inspected signer path. |
| CVE-2026-119373 | SQLite library installed. No SQLite import or FTS5 operation was observed. |
| CVE-2026-119374 | SQLite library installed. No SQLite import or database processing was observed. |
| CVE-2026-119379 | SQLite library installed. No session changeset processing was observed. |
| CVE-2026-119586 | SQLite CLI was not found. No recovery-shell operation was observed. |
| CVE-2026-16742 | systemd libraries installed. systemd-homed and homectl were not found. |
| CVE-2026-60002 | CRITICAL. SSH client present. No SSH client session was identified in the inspected signer path. ssh-keygen signing is distinct from SSH client key exchange. |
| CVE-2026-106553 | sshd was not found; the reported server authentication path was not observed. |
| CVE-2026-106555 | sshd was not found; the reported server authentication path was not observed. |
| CVE-2026-106583 | SSH client present. No application invocation of the affected client path was identified. |
| CVE-2026-59999 | sshd was not found; server forwarding functionality was not observed. |
| CVE-2026-60000 | sshd was not found; server authentication functionality was not observed. |
| CVE-2026-9538 | Perl present. Archive/Tar.pm was not found under the inspected /usr and /opt paths. No Perl archive processing was observed. |

## Residual risk and limitations

The signer holds a release reviewer private key.
Compromise therefore has significant consequences.

Read-only mounts do not prevent unauthorized reading
of a key after arbitrary code execution.

Container isolation reduces exposure but does not
establish universal vulnerability unreachability.

Executable absence checks were limited to PATH and
the inspected filesystem locations. Import checks
represent observed startup behavior, not every possible
execution path.

The scan does not establish complete coverage of
Python, native code or vulnerabilities absent from
the scanner database.

These findings are not remediation, a signed risk
acceptance, or authorization to deploy.

Any change to signer build inputs, runtime controls,
image identity or relevant vulnerability information
requires reassessment.

Before activation, require verified image provenance,
source parity, independent review, applicable release
gates and explicit founder risk acceptance.

Production remains NO-GO until those gates pass.

## Evidence hashes

The following hashes identify the actual inspection
artifacts. Hashes alone do not authenticate the
observations or replace independent verification.

```text
1c2e2c1d078894ddeec3bd44e957df6bc5fa95d177281561588e3cf0422464c5  SOURCE_SHA
1e6205a26e5be07b1f272f2a59488689f0db37cdcb0d340acfb426da8c321fc5  SOURCE_TREE
1c28af1faba4ae5eae404c16073e547b5238e9a1dfa7dbdbdca2f627f6cd1ea5  IMAGE_ID
9acf918269d658843e9d5a35c32a8cd8a5fbad8286810f6355df4117868832aa  BUILD_INPUTS.sha256
e6980c98a096cd1c398d0d59cce34d244818b15655f0bcc1004faa5dd5acfdd8  scanner-version.txt
cf969e6a653a122bee4876663f53e2fea63c6f2968b8567681debe6a879426cf  vulnerability-report.json
db11d1f27749ccb46099950723f13f68a9b05c2f21559f420234682f2b0df4b7  IMAGE_ARCHIVE.sha256
1dd15b18b8faa3e46dc6a33b4a571b0d1c2d0e95693ac4dc7a6dc1eaf1eb3407  native-smoke.log
c2a8c4b101e18f5e2d96c6e8b8fc67daa0d305a0f8f91f16fd4f1244a1f7f640  cve-parity.log
0f766436b7fd77b6cfc575d73cdb71d6973ee05b4e559690edd64884f95b3d65  runtime-exposure.log
89078e15fae07c3e36146ff8fff1e14ac30171413188b06dc5af24922f4ba1c6  source-exposure.log
924e2b33a6e8c64386d33b5c2a01f1a876397b068a33a3ebf7f27bd87a1cace9  runtime-dependencies.log
9f8754540cb78148f6c163d5d5c66a9d5c487470038663f989ebd2e3285e70c9  cve-assessment-input.json
5475ad48de9d138a983c396b8243f7c67e418e84d6d9bbbdceca4a33a760e801  SECURITY_ASSESSMENT_INPUT.sha256
```

## Reviewer-visible supporting artifacts

Selected original inspection artifacts are included in
docs/security/evidence/signer-21383db/.

EVIDENCE.sha256 binds the included files.

The complete unsuppressed Trivy report is retained in
the external provenance evidence bundle and identified
by its SHA-256 digest above.

The included CVE assessment input contains all 20
unique Critical/High findings and their affected
package records. It is a derived inventory, not a
replacement for the complete scanner report.

The image was built from the identified source commit.
Reuse for a descendant release requires verification
of unchanged signer build inputs and image identity.
