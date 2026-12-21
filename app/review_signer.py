"""Release review signer (F1): the only holder of the reviewer private key. Runs no model and accepts no verdict.

Why a separate container: in company-reasoner the key would sit beside model CLIs that the worker can drive through
the unauthenticated /run; a read-only sandbox still reads files, so the key could be exfiltrated. Here:

- no model CLI, no npm, no Docker socket, read-only root, all capabilities dropped, its own uid (10002), its own
  internal network shared only with company-reasoner (the worker is not on it), no route to the internet;
- the gateway reaches it through a Unix socket in a host directory no agent container mounts;
- each request must be signed by the gateway key (namespace seerxo-review-request), be fresh, and carry a nonce
  never seen before; only then does the signer build the review itself (rg.reasoner_request: the fixed instructions
  for the packet's format + the packet), ask company-reasoner, validate the structured answer strictly, and sign the
  attestation. It accepts the formats in rg.PACKET_FORMATS and says so in every 400.

Nothing a caller sends can become the verdict: the request has no verdict field, and the reasoner's answer is
accepted only if it comes from the reviewer provider, matches the schema and copies this packet's fingerprint.

The reviewer is fixed in this reviewed code, never chosen on the host (a root-chosen reviewer was withdrawn on
2026-10-23): the provider asked is REVIEW_PROVIDER and the identity signed is REVIEWER_ID, which must be enrolled in
the founder-signed policy and differ from every coder identity (release_gateway.verify_review). Each verdict's
finding kinds, allowlisted reason codes (release_gateway.REASON_CODES), changed-path indices and hunk-validated line
numbers are appended to the private 0600 log in plaintext. An approval is nothing more: its whole answer is its verdict,
the fingerprint and no finding. Any other structured answer, exactly as given, is appended only encrypted (seal_answer:
OpenSSL CMS, AES-256-GCM) to the founder and at least one operator, whose certificates the founder signs as one file
with the founder SSH key in NS_AUDIT_RECIPIENT. Each of them reads it offline with their own key
(scripts/read-review-findings.py); root on this host reads only the plaintext metadata, so every approval but no claim.
The signer holds no decryption key. This is encrypted retention, not the absence of retention: whoever holds one
recipient's private key can read every answer sealed to it, and a compromised signer runtime sees answers in plaintext
before they are sealed. An answer that fails validation is never signed; it is sealed the same way. Plaintext claims, the reasoner's
response envelope, prompts and the diff are never persisted.
If a valid verdict cannot be recorded completely, nothing is signed. A rejection whose claims cannot be sealed
is recorded as an audit failure with safe metadata, marked answer_not_sealed, and is never signed. Standard
library only.

Audit failures fail closed, durably. Before the reviewer is asked, the log's pending marker is created and made
durable (one review at a time; if it cannot be, the reviewer is not asked). It is removed only once nothing the
reviewer said can be lost: no answer arrived, an approval, or a rejection or invalid answer durably recorded. A
rejection or invalid answer that cannot be sealed leaves its answer_not_sealed record; one that cannot be recorded,
or any crash or restart while a review is in flight, leaves the marker. Either refuses every later review (503) across
restarts, whatever the recipients become. Only a founder
SSH signature (NS_AUDIT_RECOVERY) over {"action": "resolve-audit-failure", "findings_log_sha256": <sha256 of the
whole log as it is>, "pending_marker_sha256": <sha256 of the pending marker as it is, or null>}, installed as AUDIT_RECOVERY and AUDIT_RECOVERY + ".sig", ends it: the signer appends the
statement and signature to the log, where every later load verifies them again against the bytes before them, and
removes the marker. It acknowledges the failure; the lost answer stays lost (the reader still reports it).

Nonces survive restarts: each authenticated nonce is appended and fsynced to NONCE_STORE (0600, the same volume)
before the reasoner is asked, so a request interrupted by a crash stays used. A store that cannot be read or holds a
corrupt record refuses every request (503) until an operator repairs it. An unterminated line is corruption:
it could be all that remains of a durable reservation. Loading never discards it. Old-to-new transition: an
in-memory signer's nonces died with it, so a store starts with {"created": <signer clock>} and refuses requests (503,
retried by the gateway) while now - created <= 2 * CLOCK_SKEW_S, the window the in-memory signer kept a nonce; any
request it accepted is stale by then. The first deploy, or a wiped volume, pauses reviews for about ten minutes. This
assumes the old signer stopped before the store was created (compose recreates the container). The index is read
once at start, so one signer process holds an exclusive lock on <store>.owner for its lifetime; a second
process on the same store refuses every request (503).

Usage (container): python -m app.review_signer
"""
import base64
import fcntl
import hashlib
import http.client
import json
import os
import secrets
import socket
import socketserver
import stat
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler
from pathlib import Path

from app import release_gateway as rg

MAX_BODY = 4_000_000
REVIEW_TIMEOUT_S = rg.REVIEW_TIMEOUT_S     # shared with the gateway's preflight (rg.reasoner_request_fits)
REVIEW_PROVIDER = rg.REVIEW_PROVIDER       # the model CLI company-reasoner runs for the review
REVIEWER_ID = "codex"                  # the identity signed into the attestation; never a coder identity
MAX_FINDINGS = 50                     # plaintext metadata only; the sealed answer keeps every finding
MAX_ANSWER = 1_000_000                # bytes of the reasoner's response; a larger one is no answer
LOG_HASH_CHUNK = 1 << 20              # the findings log is hashed in pieces: it may outgrow the signer's memory
FINDINGS_LOG = "/var/lib/review-signer/findings.jsonl"   # the signer's own volume (compose); fixed like the reviewer
NONCE_STORE = "/var/lib/review-signer/nonces.jsonl"      # used nonces, on the same volume
REQUEST_FIELDS = {"packet", "issued_at", "request_signature"}
# The founder authorizes who can read the answers by signing the exact bytes of one file, the recipients' certificates
# concatenated, with the founder SSH key in this namespace; the signer encrypts to nothing else. Founder decision of
# 2026-12-15: the founder and at least one operator, each with a separate key. No private key reaches the server.
NS_AUDIT_RECIPIENT = "acthelm-review-audit-recipient-v1"
NS_AUDIT_RECOVERY = "acthelm-review-audit-recovery-v1"   # founder only: resolve a durable audit failure
AUDIT_RECOVERY = "/run/review-signer/audit-recovery.json"
AUDIT_RECOVERY_ACTION = "resolve-audit-failure"
OPENSSL = "/usr/bin/openssl"          # the pinned Debian openssl in the signer image (Dockerfile review-signer)
OPENSSL_TIMEOUT_S = 30
MIN_RECIPIENTS = 2
MAX_RESPONSE_JSON_DEPTH = 64


# A response that may not hold the reviewer's whole answer: cut short, framed so it cannot be shown whole, over its
# deadline, or an HTTP error (which can follow a finished review whose answer was never returned). Recording it does
# not end the block. Only a 200 body matching its single Content-Length is complete.
INCOMPLETE_ANSWERS = frozenset({"incomplete_http_response", "interrupted_http_response", "invalid_http_framing",
                                "invalid_content_length", "http_error_response", "response_deadline_exceeded"})
ANSWER_DEADLINE_S = REVIEW_TIMEOUT_S + 60   # the whole exchange, not each socket operation
LOST_ANSWER = "; part of the answer was not received: reviews are blocked until a founder audit recovery"


class MalformedAnswer(ValueError):
    """A bounded response was received but could not be decoded."""

    def __init__(self, raw: bytes, reason="malformed_response"):
        super().__init__("malformed reviewer response")
        self.raw = raw
        self.reason = reason


def strict_response_json(data: bytes):
    """Bound nesting before parsing and reject ambiguous JSON."""
    text = data.decode("utf-8")
    depth = 0
    quoted = False
    escaped = False

    for char in text:
        if quoted:
            if escaped:
                escaped = False
            elif char == "\\":
                escaped = True
            elif char == '"':
                quoted = False
        elif char == '"':
            quoted = True
        elif char in "[{":
            depth += 1
            if depth > MAX_RESPONSE_JSON_DEPTH:
                raise ValueError("response nesting limit exceeded")
        elif char in "]}":
            depth -= 1
            if depth < 0:
                raise ValueError("invalid response nesting")

    def unique_object(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                raise ValueError("duplicate JSON key")
            result[key] = value
        return result

    def reject_constant(value):
        raise ValueError("non-finite JSON constant")

    def finite_float(value):
        import math
        number = float(value)
        if not math.isfinite(number):
            raise ValueError("non-finite JSON number")
        return number

    return json.loads(
        text,
        object_pairs_hook=unique_object,
        parse_constant=reject_constant,
        parse_float=finite_float,
    )


def raw_answer(data: bytes, reason: str) -> dict:
    """Lossless representation for encrypted audit retention only."""
    return {
        "response_error": reason,
        "encoding": "base64",
        "response_bytes": len(data),
        "response_sha256": hashlib.sha256(data).hexdigest(),
        "response_base64": base64.b64encode(data).decode("ascii"),
    }


class AnswerTooLarge(ValueError):
    def __init__(self, prefix: bytes):
        super().__init__("the reasoner's response is too large")
        self.prefix = prefix


def _allowlisted(answer) -> tuple:
    """An invalid answer's verdict and (kind, reason_code) pairs, only values on the allowlist; never its text."""
    if not isinstance(answer, dict):
        return None, []
    verdict = answer.get("verdict") if answer.get("verdict") in ("APPROVE", "REJECT") else None
    found = answer.get("findings") if isinstance(answer.get("findings"), list) else []
    reasons = [[f["kind"], f["reason_code"]] for f in found[:MAX_FINDINGS]
               if isinstance(f, dict) and isinstance(f.get("kind"), str)
               and f.get("reason_code") in rg.REASON_CODES.get(f["kind"], ())]
    return verdict, reasons


class SealFailed(Exception):
    """The answer could not be encrypted. No affected verdict is signed; safe failure metadata is retained where
    possible, marked answer_not_sealed."""


def _certificates(recipients: bytes) -> list[bytes]:
    """The file's certificates one by one, or none if it holds anything else. Given a whole file, openssl silently
    uses only its first certificate, so each is checked and passed to it on its own."""
    begin, end = b"-----BEGIN CERTIFICATE-----\n", b"-----END CERTIFICATE-----\n"
    *certs, rest = recipients.split(end)
    if rest or not all(c.startswith(begin) and c.count(b"-----") == 2 for c in certs):
        return []
    return [c + end for c in certs]


def _stream_sha256(stream) -> str:
    """SHA-256 of the rest of a binary stream, read in bounded chunks: memory does not grow with the log."""
    digest = hashlib.sha256()
    for chunk in iter(lambda: stream.read(LOG_HASH_CHUNK), b""):
        digest.update(chunk)
    return digest.hexdigest()


def audit_recipient(cert_path, sig_path, founder_key: str | None) -> tuple[bytes, str] | None:
    """The founder-authorized recipients file and its sha256, or None. Only a file whose exact bytes the founder key
    signed in NS_AUDIT_RECIPIENT is used, and only if it is nothing but certificates for at least MIN_RECIPIENTS
    different keys, each of which OpenSSL parses and whose validity period includes now."""
    if not (cert_path and sig_path and founder_key):
        return None
    try:
        certs, sig = Path(cert_path).read_bytes(), Path(sig_path).read_text()
    except (OSError, UnicodeDecodeError):
        return None
    if not rg.verify(certs, sig, founder_key, NS_AUDIT_RECIPIENT):
        return None
    keys = [_current_key(cert) for cert in _certificates(certs)]
    if None in keys or len(set(keys)) != len(keys) or len(keys) < MIN_RECIPIENTS:
        return None
    return certs, hashlib.sha256(certs).hexdigest()


def _current_key(cert: bytes) -> str | None:
    """The certificate's public key (PEM), or None unless OpenSSL parses it and it is valid now."""
    try:
        # -checkend 0 refuses an expired certificate; notBefore is compared here, since -checkend ignores it.
        r = subprocess.run([OPENSSL, "x509", "-noout", "-startdate", "-dateopt", "iso_8601", "-pubkey", "-checkend", "0"],
                           input=cert, capture_output=True, timeout=OPENSSL_TIMEOUT_S)
        out = r.stdout.decode("ascii")
        key = out[out.index("-----BEGIN PUBLIC KEY-----"):out.index("-----END PUBLIC KEY-----")]
        not_before = datetime.strptime(out.splitlines()[0], "notBefore=%Y-%m-%d %H:%M:%SZ").replace(tzinfo=timezone.utc)
    except (OSError, subprocess.SubprocessError, UnicodeDecodeError, IndexError, ValueError):
        return None
    return key if r.returncode == 0 and not_before <= datetime.now(timezone.utc) else None


def seal_answer(answer, certs: bytes) -> str:
    """The answer as one PEM CMS AuthEnvelopedData (AES-256-GCM) that each recipient certificate's key opens alone.
    OpenSSL's CMS, no local cryptography. The certificates go in through private temporary files; the plaintext only
    through the pipe. Any failure, including one unusable certificate, raises SealFailed."""
    plain = json.dumps(answer).encode()
    try:
        with tempfile.TemporaryDirectory(prefix="audit-recipients-") as d:
            recipients = []
            for i, cert in enumerate(_certificates(certs)):
                path = Path(d) / f"{i}.pem"
                path.write_bytes(cert)
                recipients += ["-recip", str(path)]
            r = subprocess.run([OPENSSL, "cms", "-encrypt", "-binary", "-aes-256-gcm", "-outform", "PEM", *recipients],
                               input=plain, capture_output=True, timeout=OPENSSL_TIMEOUT_S)
    except (OSError, subprocess.SubprocessError) as error:
        raise SealFailed(type(error).__name__) from None
    out = r.stdout.decode("ascii", "replace")
    if (r.returncode != 0 or not recipients or not out.startswith("-----BEGIN CMS-----")
            or plain.decode() in out):
        raise SealFailed("openssl cms -encrypt failed")
    return out


class Signer:
    def __init__(self, key_path: str, requester_key: str | None, ask, clock=None, findings_log: str | None = None,
                 require_findings_log: bool = False, audit_cert: str | None = None, audit_sig: str | None = None,
                 founder_key: str | None = None, nonce_store: str | None = None,
                 audit_recovery: str | None = None):
        self.key_path, self.requester_key, self.ask = Path(key_path), requester_key, ask
        self.audit = (audit_cert, audit_sig, founder_key)
        self.require_findings_log = require_findings_log
        self.provider, self.reviewer_id = REVIEW_PROVIDER, REVIEWER_ID
        self.findings_log = Path(findings_log) if findings_log else None
        self.clock = clock or (lambda: datetime.now(timezone.utc))
        self.nonce_store = Path(nonce_store) if nonce_store else None   # None (tests): nonces live in memory only
        self.nonces: dict[str, float] = {}
        self.nonces_created: float | None = None     # the store's creation stamp: the transition fence
        self.clock_floor: float | None = None
        self.nonces_loaded = self.nonce_store is None
        self.nonce_owner: int | None = None          # held for the process lifetime: one signer per store
        self.findings_blocked = False
        self.audit_failure = False                   # the log holds an answer_not_sealed record no recovery follows
        self.audit_recovery = audit_recovery
        self.reviewing: object | None = None         # the token of the review holding the pending marker, if any
        self.safe_to_clear = True
        self.lock = threading.Lock()
        self.log_lock = threading.RLock()   # one record at a time: a failed write's truncate must not cut another

    def key_ready(self) -> str | None:
        """Why the key must not be used, or None. Only a private regular file owned by this uid counts."""
        try:
            st = os.lstat(self.key_path)
        except OSError:
            return "review signing key is not installed"
        if not stat.S_ISREG(st.st_mode) or st.st_uid != os.getuid() or st.st_mode & 0o077:
            return "review signing key must be a regular file owned by the signer with mode 0600 or 0400"
        if not self.requester_key:
            return "gateway requester key is not installed"
        if self.require_findings_log and self.findings_log is None:
            return "the review findings log is not configured: verdicts would go unrecorded"
        with self.lock:                              # never beside a reservation: a late load would drop it
            if not self.nonces_loaded and not self._load_nonces():
                return "the nonce store cannot be read safely (missing directory, owner, mode, link or corrupt record)"
        if self.findings_log is not None:
            with self.log_lock:
                if self.reviewing is not None:
                    return "another review is in progress; the reviewer was not asked; retry"
                # Only the process holding the nonce store's owner lock (loaded above) is the signer: another
                # instance never resolves a marker the running one may hold for a review in flight.
                self._apply_audit_recovery()
                if not self._findings_ready():
                    return "the review findings log cannot be verified safely"
                if self.audit_failure:
                    return ("an unresolved audit failure blocks reviews: an answer could not be sealed; "
                            "a founder-signed audit recovery statement is required")
            recipient = audit_recipient(*self.audit)
            if recipient is None:
                return "no founder-signed, currently valid audit recipients (founder and operator): answers could not be sealed"
            try:                                     # a valid certificate may still be unusable (an Ed25519 key)
                seal_answer(["ready"], recipient[0])
            except SealFailed:
                return "an audit recipient certificate cannot be used for encryption"
        return None

    def _load_nonces(self) -> bool:
        """Load bounded nonce state, retaining only unexpired records."""
        if self.nonce_owner is None:
            # The index lives in memory, so only one process may use a store. A sibling file is locked because
            # compaction replaces the store's inode. A second signer on the same store refuses every request.
            owner = self._open_log(self.nonce_store.with_name(self.nonce_store.name + ".owner"))
            if owner is None:
                return False
            try:
                fcntl.flock(owner, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except OSError:
                os.close(owner)
                return False
            self.nonce_owner = owner
        fd = self._open_log(self.nonce_store, os.O_RDWR)
        if fd is None:
            return False
        try:
            fcntl.flock(fd, fcntl.LOCK_EX)
            if os.fstat(fd).st_size > MAX_NONCE_STORE_BYTES:
                return False

            now = self.clock().timestamp()
            created = None
            floor = None
            nonces = {}
            total = 0

            with os.fdopen(os.dup(fd), "rb") as stream:
                while True:
                    raw = stream.readline(MAX_NONCE_STORE_BYTES + 1)
                    if not raw:
                        break
                    total += len(raw)
                    if total > MAX_NONCE_STORE_BYTES:
                        return False
                    # An interrupted append and damage to a previously fsynced record can look identical.
                    if not raw.endswith(b"\n"):
                        return False

                    record = json.loads(raw)
                    if created is None:
                        if not (isinstance(record, dict)
                                and set(record) in (
                                    {"created"},
                                    {"created", "clock_floor"},
                                )
                                and _stamp(record["created"])
                                and _stamp(record.get(
                                    "clock_floor", record["created"]
                                ))):
                            return False
                        created = record["created"]
                        floor = record.get("clock_floor", created)
                        if floor < created:
                            return False
                    else:
                        if not (isinstance(record, dict)
                                and set(record) == {"nonce", "at"}
                                and isinstance(record["nonce"], str)
                                and _stamp(record["at"])):
                            return False

                        at = record["at"]
                        floor = max(floor, at)
                        nonce = record["nonce"]
                        nonces[nonce] = max(at, nonces.get(nonce, at))

            if created is None:
                created = now
                floor = now
                _write_all(fd, (json.dumps({"created": created}) + "\n").encode())

            # A previous compaction may have replaced the file
            # without making the directory entry durable.
            os.fsync(fd)
            dfd = os.open(
                self.nonce_store.parent,
                os.O_RDONLY | os.O_DIRECTORY,
            )
            try:
                os.fsync(dfd)
            finally:
                os.close(dfd)

            if now < floor:
                return False

            if self.clock_floor is not None and floor < self.clock_floor:
                return False

            self.clock_floor = floor
            self.nonces = {
                nonce: at for nonce, at in nonces.items()
                if floor - at <= 2 * rg.CLOCK_SKEW_S
            }
            self.nonces_created = created
            self.nonces_loaded = True
            return True
        except (OSError, ValueError, UnicodeDecodeError, OverflowError):
            return False
        finally:
            os.close(fd)

    def _open_log(self, path: Path | None = None, mode: int = os.O_WRONLY) -> int | None:
        """The log (or path) opened for appending, or None. Never follows a link; only a regular file with one name,
        owned by this uid and private to it, is used. A newly created file's directory entry is made durable."""
        path = path or self.findings_log
        try:
            # O_NONBLOCK: a FIFO planted at the path fails at once (ENXIO) instead of blocking the signer forever.
            fd = os.open(path, mode | os.O_APPEND | os.O_CREAT | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600)
        except OSError:
            return None
        info = os.fstat(fd)
        if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_uid != os.getuid()
                or info.st_mode & 0o077):
            os.close(fd)
            return None
        if info.st_size == 0:
            try:
                dfd = os.open(path.parent, os.O_RDONLY)
                try:
                    os.fsync(dfd)
                finally:
                    os.close(dfd)
            except OSError:              # the new file might not survive a crash: nothing may be signed on it
                os.close(fd)
                return None
        return fd

    def _validate_findings(self, fd: int) -> bool:
        """Check JSONL framing without rewriting historical V1 or V2 records, and set audit_failure: an
        answer_not_sealed record that no valid recovery record follows. An invalid recovery record fails."""
        try:
            os.lseek(fd, 0, os.SEEK_SET)
            prefix = hashlib.sha256()
            failure = False
            with os.fdopen(os.dup(fd), "rb") as stream:
                for raw in stream:
                    if not raw.endswith(b"\n"):
                        return False
                    record = json.loads(raw)
                    if not isinstance(record, dict):
                        return False
                    if "audit_recovery" in record:
                        if set(record) != {"audit_recovery"} or not self._recovery_valid(
                                record["audit_recovery"], prefix.hexdigest(), recorded=True):
                            return False
                        failure = False
                    elif isinstance(record.get("findings"), list) and "answer_not_sealed" in record["findings"]:
                        failure = True
                    prefix.update(raw)
            self.audit_failure = failure
            os.fsync(fd)
            dfd = os.open(
                self.findings_log.parent,
                os.O_RDONLY | os.O_DIRECTORY,
            )
            try:
                os.fsync(dfd)
            finally:
                os.close(dfd)
            return True
        except (OSError, ValueError, RecursionError):
            return False

    def _recovery_valid(self, recovery, log_sha256: str, marker_sha256: str | None = None, *,
                        recorded: bool = False) -> bool:
        """A founder-signed statement resolving the audit failures in exactly the log whose sha256 is given, and in
        exactly the pending marker whose sha256 is given (None: no marker). Each marker holds a fresh random value,
        so a statement signed for one state never clears a later crash the founder has not seen. A statement already
        in the log (recorded) is checked against the bytes before it; the marker it named is gone, so only its form
        is checked."""
        if not (isinstance(recovery, dict) and set(recovery) == {"statement", "signature"}
                and isinstance(recovery["statement"], str) and isinstance(recovery["signature"], str)
                and self.audit[2]):
            return False
        try:
            statement = json.loads(recovery["statement"])
        except ValueError:
            return False
        if not (isinstance(statement, dict)
                and set(statement) == {"action", "findings_log_sha256", "pending_marker_sha256"}
                and statement["action"] == AUDIT_RECOVERY_ACTION and statement["findings_log_sha256"] == log_sha256):
            return False
        named = statement["pending_marker_sha256"]
        if recorded:
            if not (named is None or (isinstance(named, str) and len(named) == 64
                                      and all(c in "0123456789abcdef" for c in named))):
                return False
        elif named != marker_sha256:
            return False
        return (rg.verify(recovery["statement"].encode(), recovery["signature"], self.audit[2],
                              NS_AUDIT_RECOVERY))

    def _apply_audit_recovery(self) -> None:
        """Called under log_lock. If the log is blocked (an audit failure, the pending marker or an unproven
        rollback) and the installed founder statement names the sha256 of the log exactly as it is now, append it
        to the log and clear the block. A stale statement, a torn log or any error changes nothing."""
        if self.audit_recovery is None or self.findings_log is None:
            return
        try:
            recovery = {"statement": Path(self.audit_recovery).read_bytes().decode(),
                        "signature": Path(self.audit_recovery + ".sig").read_bytes().decode()}
        except (OSError, UnicodeDecodeError):
            return
        fd = self._open_log(self.findings_log, os.O_RDWR)
        if fd is None:
            return
        try:
            fcntl.flock(fd, fcntl.LOCK_EX)
            pending = self._findings_pending_exists()
            if not self._validate_findings(fd) or not (self.audit_failure or pending or self.findings_blocked):
                return
            os.lseek(fd, 0, os.SEEK_SET)
            with os.fdopen(os.dup(fd), "rb") as stream:
                current = _stream_sha256(stream)
            marker = self._findings_pending_sha256() if pending else None
            if pending and marker is None:
                return
            if not self._recovery_valid(recovery, current, marker):
                return
            if not pending:
                self._begin_findings_transaction()
            _write_all(fd, (json.dumps({"audit_recovery": recovery}, sort_keys=True) + "\n").encode())
            self._finish_findings_transaction()
            self.findings_blocked = self.audit_failure = False
            print("review-signer: audit failure resolved by a founder-signed recovery statement", file=sys.stderr,
                  flush=True)
        except OSError:
            return
        finally:
            os.close(fd)

    def _begin_review(self, token: object) -> str | None:
        """Called under log_lock. One review at a time: create the pending marker durably, or say why not."""
        if self.findings_log is None:
            return None
        if self.reviewing is not None:
            return "another review is in progress; the reviewer was not asked; retry"
        if self.findings_blocked or self._findings_pending_exists():
            return "the review findings log cannot be verified safely"
        try:
            self._begin_findings_transaction()
        except OSError:
            return "the audit marker could not be recorded durably; the reviewer was not asked"
        self.reviewing = token
        return None

    def _end_review(self, token: object, clear: bool) -> None:
        """Called under log_lock, by the review that holds the marker (its token) only. Remove the marker only if
        nothing the reviewer said can have been lost."""
        if self.findings_log is None or self.reviewing is not token:
            return
        self.reviewing = None
        if not clear:
            return                                   # the marker stays: every later load refuses until recovery
        try:
            self._finish_findings_transaction()
        except OSError:
            self.findings_blocked = True

    def _findings_pending(self) -> Path:
        return self.findings_log.with_name(
            self.findings_log.name + ".pending"
        )

    def _findings_pending_sha256(self) -> str | None:
        """The pending marker's sha256 (bounded read, never through a link), or None if it cannot be read safely:
        only a regular file owned by this uid, private to it, with one link (as _open_log); O_NONBLOCK so a FIFO
        planted at the path fails at once instead of blocking the signer."""
        try:
            fd = os.open(self._findings_pending(), os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        except OSError:
            return None
        try:
            info = os.fstat(fd)
            if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_uid != os.getuid()
                    or info.st_mode & 0o077):
                return None
            data = os.read(fd, 4097)
        except OSError:
            return None
        finally:
            os.close(fd)
        return hashlib.sha256(data).hexdigest() if len(data) <= 4096 else None

    def _findings_pending_exists(self) -> bool:
        try:
            self._findings_pending().lstat()
        except FileNotFoundError:
            return False
        except OSError:
            return True
        return True

    def _sync_findings_directory(self) -> None:
        fd = os.open(
            self.findings_log.parent,
            os.O_RDONLY | os.O_DIRECTORY,
        )
        try:
            os.fsync(fd)
        finally:
            os.close(fd)

    def _begin_findings_transaction(self) -> None:
        fd = os.open(
            self._findings_pending(),
            os.O_WRONLY | os.O_CREAT | os.O_EXCL
            | os.O_NOFOLLOW,
            0o600,
        )
        try:
            # A fresh random value: the founder's recovery statement names this marker's sha256, so it resolves
            # exactly this crash and no later one.
            _write_all(fd, f"audit transaction pending {secrets.token_hex(32)}\n".encode())
            os.fsync(fd)                     # the founder's statement names these bytes: they must survive a crash
        finally:
            os.close(fd)
        self._sync_findings_directory()

    def _finish_findings_transaction(self) -> None:
        self._findings_pending().unlink()
        self._sync_findings_directory()

    def _findings_ready(self) -> bool:
        """Called under log_lock; never repair or discard audit evidence."""
        if self.findings_blocked:
            return False
        fd = self._open_log(self.findings_log, os.O_RDWR)
        if fd is None:
            return False
        try:
            fcntl.flock(fd, fcntl.LOCK_EX)
            if self._findings_pending_exists():
                return False
            return self._validate_findings(fd)
        except OSError:
            return False
        finally:
            os.close(fd)

    def handle(self, body) -> tuple[int, dict]:
        problem = self.key_ready()
        if problem:
            return 503, {"error": problem}
        if not isinstance(body, dict) or set(body) != REQUEST_FIELDS or not rg.valid_packet(body["packet"]):
            return 400, {"error": "a review request is exactly {packet, issued_at, request_signature}, well-formed",
                         "packet_formats": rg.PACKET_FORMATS}
        size = rg.reasoner_request_size(body["packet"], self.provider, REVIEW_TIMEOUT_S)
        if size > rg.MAX_REASONER_BODY:        # before the nonce is used and before the reasoner is asked
            return 400, {"error": "the review request for this packet exceeds the reviewer's request limit",
                         "reasoner_request_bytes": size, "max_reasoner_request_bytes": rg.MAX_REASONER_BODY,
                         "packet_formats": rg.PACKET_FORMATS}
        packet, asked_at, now = body["packet"], body["issued_at"], self.clock()
        try:
            age = (now - datetime.fromisoformat(asked_at)).total_seconds()
        except (TypeError, ValueError):
            age = None
        if (age is None or not -rg.CLOCK_SKEW_S <= age <= rg.CLOCK_SKEW_S
                or not rg.verify(rg.review_request(packet, asked_at), body["request_signature"], self.requester_key,
                                 rg.NS_REVIEW_REQUEST)):
            return 403, {"error": "review requests must be signed by the gateway and recent"}
        # The audit marker is durable before the nonce is used and the reviewer asked; it is removed only once nothing
        # the reviewer said can be lost. A crash, or a failed write, in between leaves it: every later load refuses.
        token = object()                                   # this request's claim on the marker
        with self.log_lock:
            problem = self._begin_review(token)
            if problem:
                return 503, {"error": problem}
            self.safe_to_clear = True                      # until the reviewer is asked, nothing can be lost
        try:
            return self._review(packet, asked_at, token)
        finally:
            with self.log_lock:
                self._end_review(token, self.safe_to_clear and not self.findings_blocked)

    def _review(self, packet: dict, asked_at: str, token: object) -> tuple[int, dict]:
        with self.lock:                                    # check-and-set atomically under ThreadingMixIn
            if not self.nonces_loaded:
                return 503, {
                    "error": "nonce state durability is unverified; "
                             "the reviewer was not asked"
                }

            now = self.clock()
            stamp = now.timestamp()

            if self.clock_floor is not None and stamp < self.clock_floor:
                return 503, {
                    "error": "clock rollback detected; reviewer was not asked"
                }

            age = (now - datetime.fromisoformat(asked_at)).total_seconds()
            if not -rg.CLOCK_SKEW_S <= age <= rg.CLOCK_SKEW_S:
                return 403, {"error": "review request is no longer recent"}

            if self.nonces_created is not None and stamp - self.nonces_created <= rg.SIGNER_NOT_READY_MAX_S:
                return 503, {"error": "the nonce store is new: requests a previous signer may have accepted are "
                                      "still fresh; retry later", "reason": rg.SIGNER_NOT_READY, "retry_after_s": int(
                                          rg.SIGNER_NOT_READY_MAX_S - (stamp - self.nonces_created)) + 1}
            previous = self.nonces.get(packet["nonce"])
            if previous is not None and stamp - previous <= 2 * rg.CLOCK_SKEW_S:
                return 409, {"error": "nonce already used"}
            # Durable before the reviewer is asked. ponytail: append-only, expired lines are skipped on load;
            # compact the store if reviews ever become frequent enough for its size to matter.
            if self.nonce_store is not None and not self._append({"nonce": packet["nonce"], "at": stamp},
                                                                 self.nonce_store):
                return 503, {"error": "the nonce could not be recorded durably; the reviewer was not asked"}
            self.clock_floor = stamp
            for old in [
                n for n, at in self.nonces.items()
                if stamp - at > 2 * rg.CLOCK_SKEW_S
            ]:
                del self.nonces[old]
            self.nonces[packet["nonce"]] = stamp
        self.safe_to_clear = False
        try:
            result = self.ask(rg.reasoner_request(packet, self.provider, REVIEW_TIMEOUT_S))
        except AnswerTooLarge as error:   # an answer, though not a usable one: recorded (its prefix sealed), never signed
            kept = self.record(packet, {"issued_at": self.clock().isoformat(), "reviewer": self.reviewer_id,
                                        "verdict": "INVALID", "packet_sha256": None},
                               raw_answer(error.prefix, "response_too_large_prefix"), None)
            self.safe_to_clear = False               # only its prefix was read: the rest of the answer is lost
            return 502, {"error": "the reviewer's answer is too large; nothing signed"
                                  + ("" if kept else "; the answer could not be recorded") + LOST_ANSWER}
        except MalformedAnswer as error:
            kept = self.record(
                packet,
                {"issued_at": self.clock().isoformat(),
                 "reviewer": self.reviewer_id,
                 "verdict": "INVALID", "packet_sha256": None},
                raw_answer(error.raw, error.reason),
                None,
            )
            incomplete = error.reason in INCOMPLETE_ANSWERS
            if incomplete:
                self.safe_to_clear = False           # the prefix is recorded; the rest of the answer is lost
            return 502, {
                "error": "malformed reviewer response; nothing signed"
                + ("" if kept else "; the invalid answer could not be recorded")
                + (LOST_ANSWER if incomplete else "")
            }
        except Exception as error:   # no verdict received, nothing signed
            # The marker clears only when the whole answer is durably recorded or the request provably never left (no
            # connection). Any later failure (a timeout or reset while waiting) may follow a finished review.
            self.safe_to_clear = not_delivered(error)
            return 502, {"error": f"reviewer unreachable: {type(error).__name__}"
                                  + ("" if self.safe_to_clear else "; the reviewer may have answered: reviews are blocked "
                                                                   "until a founder audit recovery")}
        # company-reasoner /run returns asdict(ProviderResult) + health, which has no "ok" key (ok is a property);
        # derive it exactly as ProviderResult.ok does (app/providers.py, keep in step): AVAILABLE and output present.
        ok = (isinstance(result, dict) and result.get("health") == "AVAILABLE" and result.get("output") is not None
              and result.get("provider") == self.provider         # the answer comes from the reviewer's own CLI
              # run with the model and effort this file fixes (the reasoner echoes the flags it gave the CLI)
              and result.get("model") == rg.REVIEW_MODEL and result.get("effort") == rg.REVIEW_EFFORT)
        # Kept, sealed, even when not accepted. An envelope that fails validation is kept whole (its provider, health,
        # model, effort and any diagnostic text), not only its output.
        answer = result.get("output") if ok else {"invalid_response_envelope": result}
        output = answer if ok else None
        if not rg.valid_review_output(output, packet):
            kept = self.record(packet, {"issued_at": self.clock().isoformat(), "reviewer": self.reviewer_id,
                                        "verdict": "INVALID", "packet_sha256": None}, answer, None)
            return 502, {"error": "reviewer gave no valid verdict for this packet; nothing signed"
                                  + ("" if kept else "; the invalid answer could not be recorded")}
        att = rg.attestation(self.reviewer_id, packet, output, self.clock().isoformat())
        with self.log_lock:
            if not self.record(packet, att, output, result.get("model")):   # marker stays: a verdict went unrecorded
                return 502, {"error": "the review record could not be written; nothing signed"}
            self._end_review(token, True)            # the audit transaction completes before anything is signed
            if self.findings_blocked:
                return 502, {"error": "the review record could not be written; nothing signed"}
            return 200, {"attestation": att, "signature": rg.sign(rg.canonical(att), self.key_path, rg.NS_REVIEW)}

    def record(self, packet: dict, att: dict, output: dict, model=None) -> bool:
        """Persist the audit record before signing: metadata in plaintext (for an approval, its whole answer), any
        other exact answer only sealed to the founder-authorized recipients (the record names their file's sha256). No
        recipients: an approval is not recorded and so not signed. A failed seal is marked answer_not_sealed.
        A rejection with a failed seal is never signed. Safe metadata, digest and size are retained where possible.
        Invalid answers remain unsigned."""
        if self.findings_log is None:
            return True

        locations = []
        lines = []
        reasons = []
        count = 0
        recipient = audit_recipient(*self.audit)    # read again: the record binds the file actually used
        invalid = att["verdict"] == "INVALID"
        if recipient is None and att["verdict"] == "APPROVE":
            return False

        if invalid:
            findings = ["invalid_review_output"]
            model = None
        else:
            count = len(output["findings"])
            selected = output["findings"][:MAX_FINDINGS]

            # Index into the sorted changed paths: resolvable from base and sha, without logging a path string.
            paths = {
                path: index
                for index, path in enumerate(
                    sorted(rg.diff_paths(packet["diff"]))
                )
            }

            findings = [f["kind"] for f in selected]
            for f in selected:
                # valid_review_output already resolved every location and reason; checked again, because only an
                # allowlisted code and a resolved location may reach the log, and unrecorded means unsigned.
                index = paths.get(f["path"])
                if f["reason_code"] not in rg.REASON_CODES.get(f["kind"], ()) or (index is None) != (f["path"] == ""):
                    return False
                locations.append(index)
                lines.append(f["line"] if index is not None else None)
                reasons.append(f["reason_code"])

            model = rg.REVIEW_MODEL

        entry = {
            "finding_locations": locations,
            "finding_lines": lines,
            "finding_reasons": reasons,
            # The exact answer, sealed, never in plaintext; None for no answer, or for an approval, whose
            # whole answer (verdict, fingerprint, no finding) is already in this entry. Invalid answers too (often a
            # line just outside a hunk): the operator can still read why, but nothing is signed.
            "finding_claims_cms": None,
            "audit_recipient_sha256": recipient[1] if recipient else None,
            "finding_count": count,
            "findings_truncated": count > MAX_FINDINGS,
            "at": att["issued_at"],
            "reviewer": att["reviewer"],
            "verdict": att["verdict"],
            "base": packet["base"],
            "sha": packet["sha"],
            "nonce": packet["nonce"],
            "fingerprint": packet["fingerprint"],
            "packet_sha256": att["packet_sha256"],
            "findings": findings,
            "model": model,
        }

        seal_failed = False
        if count or (invalid and output is not None):
            try:
                if recipient is None:
                    raise SealFailed("no recipients")
                entry["finding_claims_cms"] = seal_answer(output, recipient[0])
            except SealFailed:
                # Retain safe failure metadata, never plaintext claims.
                # A digest identifies the lost answer but cannot replace it.
                seal_failed = True
                findings.append("answer_not_sealed")
                if output is not None:
                    plain = json.dumps(output).encode()
                    entry["answer_sha256"] = hashlib.sha256(plain).hexdigest()
                    entry["answer_bytes"] = len(plain)
                    if invalid:
                        entry["answer_verdict"], entry["answer_reasons"] = _allowlisted(output)
        with self.log_lock:
            recorded = self._append(entry)
            # The record (sealed, or marked answer_not_sealed) now carries the answer or its loss; the marker may go.
            self.safe_to_clear = recorded
        return recorded and (invalid or not seal_failed)

    def _append(self, entry: dict, path: Path | None = None) -> bool:
        is_findings = path is None
        if is_findings and self.findings_blocked:
            return False
        fd = self._open_log(
            path, os.O_RDWR if is_findings else os.O_WRONLY
        )
        if fd is None:
            return False
        try:
            fcntl.flock(fd, fcntl.LOCK_EX)
            owned = is_findings and self.reviewing is not None   # the review's marker already covers this write
            if is_findings:
                if not owned and self._findings_pending_exists():
                    return False
                if not self._validate_findings(fd) or self.audit_failure:
                    return False
            start = os.fstat(fd).st_size
            data = (json.dumps(entry, sort_keys=True) + "\n").encode()

            if path is not None and path == self.nonce_store:
                if start == 0:
                    return False
                if start + len(data) > MAX_NONCE_STORE_BYTES:
                    return self._compact_nonces(entry)

            if is_findings and not owned:
                try:
                    self._begin_findings_transaction()
                except OSError:
                    self.findings_blocked = True
                    return False

            try:
                _write_all(fd, data)
            except OSError:
                try:
                    os.ftruncate(fd, start)
                    os.fsync(fd)
                    if is_findings and not owned:
                        self._finish_findings_transaction()
                except OSError:
                    if path is not None and path == self.nonce_store:
                        # The rollback is unproven: reload the store before its next use. A partial line left behind
                        # makes the load, and so every later request, refuse (503) until an operator repairs it.
                        self.nonces_loaded = False
                    elif is_findings:
                        # An unproven rollback must never authorize
                        # another verdict in this signer process.
                        self.findings_blocked = True
                raise

            if is_findings and not owned:
                try:
                    self._finish_findings_transaction()
                except OSError:
                    self.findings_blocked = True
                    return False

            return True
        except OSError:
            return False
        finally:
            os.close(fd)

    def _compact_nonces(self, entry: dict) -> bool:
        """Atomically replace nonce state under the signer lock."""
        import tempfile

        if self.nonces_created is None:
            return False

        payload = bytearray(
            (json.dumps({
                "created": self.nonces_created,
                "clock_floor": entry["at"],
            }) + "\n").encode()
        )

        for nonce, at in self.nonces.items():
            if entry["at"] - at > 2 * rg.CLOCK_SKEW_S:
                continue
            payload.extend(
                (json.dumps({"nonce": nonce, "at": at}, sort_keys=True)
                 + "\n").encode()
            )
            if len(payload) > MAX_NONCE_STORE_BYTES:
                return False

        payload.extend((json.dumps(entry, sort_keys=True) + "\n").encode())
        if len(payload) > MAX_NONCE_STORE_BYTES:
            return False

        parent = self.nonce_store.parent
        fd, temp = tempfile.mkstemp(prefix=".nonces-", dir=parent)
        try:
            try:
                os.fchmod(fd, 0o600)
                _write_all(fd, bytes(payload))
            finally:
                os.close(fd)

            # Until replacement and directory fsync succeed,
            # the cached nonce index must not authorize reservations.
            self.nonces_loaded = False
            os.replace(temp, self.nonce_store)
            dfd = os.open(parent, os.O_RDONLY | os.O_DIRECTORY)
            try:
                os.fsync(dfd)
            finally:
                os.close(dfd)
            self.nonces_loaded = True
            return True
        finally:
            try:
                os.unlink(temp)
            except FileNotFoundError:
                pass


MAX_NONCE_STORE_BYTES = 1 << 20


def _write_all(fd: int, data: bytes) -> None:
    while data:                                               # a short write is retried until all of it is written
        written = os.write(fd, data)
        if written <= 0:
            raise OSError("write made no progress")
        data = data[written:]
    os.fsync(fd)


def _stamp(value) -> bool:
    import math

    if not isinstance(value, (int, float)) or isinstance(value, bool):
        return False
    try:
        return math.isfinite(value)
    except (OverflowError, ValueError):
        return False


class NoReviewRedirect(urllib.request.HTTPRedirectHandler):
    """A review request must never be forwarded to another endpoint."""

    def redirect_request(
        self, req, fp, code, msg, headers, newurl
    ):
        return None


def not_delivered(error: BaseException) -> bool:
    """The request never reached the reasoner: the connection was refused or the name did not resolve."""
    reason = error.reason if isinstance(error, urllib.error.URLError) else error
    return isinstance(reason, (ConnectionRefusedError, socket.gaierror, FileNotFoundError))


class AnswerDeadline:
    """Shuts the reviewer connection down when the whole exchange's deadline passes. The clock enforces the deadline,
    not read progress: a trickle of bytes or headers cannot hold the single review slot open past it."""

    def __init__(self, seconds: float):
        self.end, self.expired, self._timers = time.monotonic() + seconds, threading.Event(), []

    def remaining(self) -> float:
        return max(0.001, self.end - time.monotonic())

    def watch(self, sock) -> None:
        def expire():
            self.expired.set()
            try:
                sock.shutdown(socket.SHUT_RDWR)       # a blocked recv returns at once
            except OSError:
                pass
        timer = threading.Timer(self.remaining(), expire)
        timer.daemon = True
        self._timers.append(timer)
        timer.start()

    def cancel(self) -> None:
        for timer in self._timers:
            timer.cancel()


def open_reasoner_response(request, timeout, deadline=None):
    handlers = [urllib.request.ProxyHandler({}), NoReviewRedirect()]
    if deadline is not None:
        class Connection(http.client.HTTPConnection):
            def connect(self):
                self.timeout = deadline.remaining()     # connecting spends the same deadline
                super().connect()
                deadline.watch(self.sock)

        class Handler(urllib.request.HTTPHandler):
            def http_open(self, req):
                return self.do_open(Connection, req)
        handlers.append(Handler())
    return urllib.request.build_opener(*handlers).open(request, timeout=timeout)


def reasoner_ask(url: str):
    def ask(body: dict) -> dict:
        req = urllib.request.Request(url.rstrip("/") + "/run", data=rg.encode_reasoner_request(body), method="POST",
                                     headers={"content-type": "application/json"})
        deadline = AnswerDeadline(ANSWER_DEADLINE_S)
        try:
            return read_answer(req, deadline)
        except MalformedAnswer as error:          # keep what arrived: it is sealed with the incomplete answer
            if deadline.expired.is_set():
                raise MalformedAnswer(error.raw, "response_deadline_exceeded") from None
            raise
        except Exception:
            if deadline.expired.is_set():
                raise MalformedAnswer(b"", "response_deadline_exceeded") from None
            raise
        finally:
            deadline.cancel()
    return ask


def read_answer(req, deadline: AnswerDeadline) -> dict:
    try:
        response = open_reasoner_response(
            req, timeout=ANSWER_DEADLINE_S, deadline=deadline
        )
    except urllib.error.HTTPError as error:
        response = error

    with response as resp:
        status = getattr(resp, "status", 200)
        headers = getattr(resp, "headers", {})
        data = bytearray()

        try:
            while len(data) <= MAX_ANSWER:
                chunk = resp.read(
                    min(65536, MAX_ANSWER + 1 - len(data))
                )
                if not chunk:
                    break
                data.extend(chunk)
        except http.client.IncompleteRead as error:
            data.extend(
                error.partial[:MAX_ANSWER + 1 - len(data)]
            )
            raise MalformedAnswer(
                bytes(data[:MAX_ANSWER]),
                "incomplete_http_response",
            ) from None
        except (OSError, http.client.HTTPException):
            raise MalformedAnswer(
                bytes(data[:MAX_ANSWER]),
                "interrupted_http_response",
            ) from None

        if len(data) > MAX_ANSWER:
            raise AnswerTooLarge(bytes(data[:MAX_ANSWER]))

        raw = bytes(data)

        # Framing first, for every status: only a body matching its single Content-Length is known to be whole.
        lengths = headers.get_all("Content-Length", [])
        transfers = headers.get_all("Transfer-Encoding", [])
        encodings = headers.get_all("Content-Encoding", [])

        if transfers or encodings or len(lengths) != 1:
            raise MalformedAnswer(
                raw, "invalid_http_framing"
            )

        length = lengths[0]

        if not length.isascii() or not length.isdecimal():
            raise MalformedAnswer(
                raw, "invalid_content_length"
            )

        try:
            expected = int(length)
        except ValueError:
            raise MalformedAnswer(
                raw, "invalid_content_length"
            ) from None

        if expected != len(raw):
            raise MalformedAnswer(
                raw, "incomplete_http_response"
            )

        if status != 200:
            raise MalformedAnswer(
                raw, "http_error_response"
            )

        try:
            return strict_response_json(raw)
        except (ValueError, RecursionError):
            raise MalformedAnswer(raw) from None


def handler(signer: Signer):
    class Handler(BaseHTTPRequestHandler):
        def address_string(self):           # Unix socket peers have no host/port
            return "unix"

        def _send(self, status: int, payload: dict) -> None:
            data = json.dumps(payload).encode()
            self.send_response(status)
            self.send_header("content-type", "application/json")
            self.send_header("content-length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def do_POST(self):
            if self.path != "/review":
                return self._send(404, {"error": "not found"})
            length = int(self.headers.get("content-length") or 0)
            if not 0 < length <= MAX_BODY:
                return self._send(413, {"error": "body missing or too large"})
            try:
                body = json.loads(self.rfile.read(length))
            except (ValueError, UnicodeError):
                return self._send(400, {"error": "body is not JSON", "packet_formats": rg.PACKET_FORMATS})
            self._send(*signer.handle(body))

        def log_message(self, fmt, *args):   # never the packet, never a key path
            print(f"review-signer {self.command} {self.path} {args[1] if len(args) > 1 else ''}", flush=True)

    return Handler


class UnixHTTPServer(socketserver.ThreadingMixIn, socketserver.UnixStreamServer):
    daemon_threads = True


def serve(socket_path: str, signer: Signer) -> UnixHTTPServer:
    path = Path(socket_path)
    if path.exists() or path.is_symlink():
        path.unlink()
    server = UnixHTTPServer(str(path), handler(signer))
    os.chmod(path, 0o660)            # the gateway user reaches it through the shared group; others cannot
    return server


def main() -> int:
    key, requester = os.environ.get("REVIEW_SIGNING_KEY", ""), os.environ.get("REVIEW_REQUESTER_KEY", "")
    requester_key = Path(requester).read_text().strip() if requester and Path(requester).is_file() else None
    founder = os.environ.get("REVIEW_FOUNDER_KEY", "")
    founder_key = Path(founder).read_text().strip() if founder and Path(founder).is_file() else None
    signer = Signer(key, requester_key, reasoner_ask(os.environ["REASONER_URL"]),
                    findings_log=FINDINGS_LOG, require_findings_log=True,
                    audit_cert=os.environ.get("REVIEW_AUDIT_RECIPIENT"),
                    audit_sig=os.environ.get("REVIEW_AUDIT_RECIPIENT_SIG"), founder_key=founder_key,
                    nonce_store=NONCE_STORE, audit_recovery=AUDIT_RECOVERY)
    if signer.key_ready():
        print(f"review-signer: {signer.key_ready()}; requests will be refused", file=sys.stderr)
    serve(os.environ["REVIEW_SIGNER_SOCKET"], signer).serve_forever()
    return 0


if __name__ == "__main__":
    sys.exit(main())
