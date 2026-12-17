#!/usr/bin/env python3
"""Read the release reviewer's exact answers from a copy of the findings log, offline.

For the founder and each enrolled operator, on their own machine, with their own audit key. Never on the server: the
audit private key must not reach it. Copy /var/lib/review-signer/findings.jsonl off the host first.

Each record is printed as JSON with its plaintext metadata and "answer": the reviewer's whole structured answer, also
for INVALID (never signed) ones. A legitimate approval or an invalid review without an answer has a null answer.
Missing required evidence, failed sealing, malformed records and decryption failures are reported with exit status 1.
Readable metadata is still printed. This reader does not authenticate the entire log or detect every record deletion. Standard library and OpenSSL 3 or later only: the `openssl` macOS
ships is LibreSSL, which cannot open these records.

Usage: read-review-findings.py LOG PRIVATE_KEY

Historical V1 records require all three options:
  --boundary
  --boundary-signature
  --founder-key

The founder public key must be independently trusted.
Without these options, only V2 records are accepted.
"""
import argparse
import io
import json
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import audit_boundary


def open_answer(cms: str, key: str):
    # The key alone, no -recip: openssl then tries every recipient entry. With a certificate it picks one by issuer and
    # serial number, and two enrolled certificates may share those.
    r = subprocess.run(["openssl", "cms", "-decrypt", "-inform", "PEM", "-inkey", key],
                       input=cms.encode(), capture_output=True, timeout=60)
    # openssl can print unauthenticated bytes before it reports a bad tag: use its output only after success.
    if r.returncode != 0:
        detail = (r.stderr.decode("utf-8", "replace").strip().splitlines() or ["no detail"])[-1]
        raise ValueError(f"cannot be opened with this key, or was altered (openssl: {detail})")
    return json.loads(r.stdout)


def main(log: str, key: str, *, trusted_boundary=None) -> int:
    version = subprocess.run(["openssl", "version"], capture_output=True, text=True).stdout
    if not version.startswith("OpenSSL ") or int(version.split()[1].split(".")[0]) < 3:
        sys.exit(f"OpenSSL 3 or later is required; this openssl is {version.strip() or 'unknown'}")
    failed = 0
    data = Path(log).read_bytes()
    prefix_size = 0

    if trusted_boundary is not None:
        try:
            prefix_size = audit_boundary.verify_prefix(
                data, trusted_boundary
            )
        except (ValueError, TypeError, RecursionError) as error:
            print(f"audit boundary refused: {error}", file=sys.stderr)
            return 1

    offset = 0

    with io.BytesIO(data) as lines:
        for number, line in enumerate(lines, 1):
            offset += len(line)

            if not line.endswith(b"\n"):
                failed = 1
                print(
                    f"record {number}: incomplete record",
                    file=sys.stderr,
                )
                continue
            try:
                entry = audit_boundary.decode(line)
            except ValueError:
                failed = 1
                print(f"record {number}: not a JSON record", file=sys.stderr)
                continue
            if not isinstance(entry, dict):
                failed = 1
                print(f"record {number}: not a JSON object", file=sys.stderr)
                continue

            if offset <= prefix_size:
                entry = audit_boundary.validate_v1(entry)
                entry["answer"] = None
                entry["audit_format"] = "V1_LEGACY_REDACTED"
                print(json.dumps(entry, indent=2, sort_keys=True))
                continue

            present = "finding_claims_cms" in entry
            cms = entry.pop("finding_claims_cms", None)
            entry["answer"] = None

            try:
                verdict = entry.get("verdict")
                findings = entry.get("findings", [])

                if not isinstance(findings, list):
                    raise ValueError("invalid findings metadata")

                if not present:
                    raise ValueError("missing sealed-answer field")

                if ("answer_not_sealed" in findings
                        or "answer_sha256" in entry
                        or "answer_bytes" in entry):
                    raise ValueError("incomplete audit evidence: answer not sealed")

                if cms is None:
                    if verdict == "APPROVE":
                        if findings or entry.get("finding_count") != 0:
                            raise ValueError("inconsistent approval metadata")
                    elif verdict == "INVALID":
                        if (findings != ["invalid_review_output"]
                                or entry.get("finding_count") != 0):
                            raise ValueError("inconsistent invalid-answer metadata")
                    else:
                        raise ValueError("missing required sealed answer")
                else:
                    if not isinstance(cms, str) or not cms.strip():
                        raise ValueError("invalid sealed-answer field")
                    entry["answer"] = open_answer(cms, key)

            except (ValueError, OSError, subprocess.TimeoutExpired) as error:
                failed = 1
                print(f"record {number}: {error}", file=sys.stderr)
            print(json.dumps(entry, indent=2, sort_keys=True))
    return failed


def cli():
    parser = argparse.ArgumentParser(
        description="Read offline review audit evidence."
    )

    parser.add_argument("log")
    parser.add_argument("private_key")
    parser.add_argument("--boundary", type=Path)
    parser.add_argument("--boundary-signature", type=Path)
    parser.add_argument("--founder-key", type=Path)
    parser.add_argument("--release-sha")
    parser.add_argument("--image-id")
    parser.add_argument("--previous-container")

    args = parser.parse_args()

    supplied = (
        args.boundary,
        args.boundary_signature,
        args.founder_key,
        args.release_sha,
        args.image_id,
        args.previous_container,
    )

    if any(supplied) and not all(supplied):
        parser.error(
            "all boundary authentication and transition "
            "identity arguments must be supplied together"
        )

    boundary = None

    try:
        if all(supplied):
            boundary = audit_boundary.verify_authorization(
                args.boundary,
                args.boundary_signature,
                args.founder_key,
            )

            boundary = audit_boundary.verify_transition(
                boundary,
                args.release_sha,
                args.image_id,
                args.previous_container,
            )

        return main(
            args.log,
            args.private_key,
            trusted_boundary=boundary,
        )

    except (
        ValueError,
        OSError,
        TypeError,
        RecursionError,
        subprocess.SubprocessError,
    ) as error:
        print(f"audit reader refused: {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(cli())
