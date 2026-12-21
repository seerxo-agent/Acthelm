#!/usr/bin/env python3
"""Disposable-VM activation drill for the current candidate. Runs the candidate's real activate-review-signer.py (its
real check-signer-cutover.py preflight, verify-signer-provenance.py and audit_boundary.py) against production paths in
a throwaway VM, then the activated signer against a stub reasoner, then the candidate's offline reader against the
resulting log (V1 prefix + V2 records). Disposable keys only; nothing here touches production.
Usage (root, in the VM): drill.py WORK BASE SHA OLD_IMAGE NEW_IMAGE EVIDENCE_DIR
WORK holds fixture.pack (base and candidate objects), expired.crt, old-image.tar."""
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from types import SimpleNamespace

work, base, sha, old_image, new_image, evidence_src = sys.argv[1:7]
work = Path(work)


def run(*a, **kw):
    kw.setdefault("check", True)
    return subprocess.run([str(x) for x in a], **kw)


def out(*a):
    return subprocess.check_output([str(x) for x in a], text=True).strip()


def root_file(path, data, mode=0o644):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data if isinstance(data, bytes) else data.encode())
    os.chown(path, 0, 0)
    path.chmod(mode)


def git(*a):
    return subprocess.check_output(["git", "--no-replace-objects", "-C", str(clone), *a])


def signer_state():
    return {c: json.loads(out("docker", "container", "inspect", c))[0] for c in
            out("docker", "ps", "-a", "--format", "{{.Names}}").split() if c.startswith("company-review-signer")}


os.umask(0o022)
keys = Path(tempfile.mkdtemp(prefix="drill-keys-"))            # disposable private keys, never installed
for n in ("founder", "reviewer", "gateway"):
    run("ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", n, "-f", keys / n)
pub = {n: (keys / f"{n}.pub").read_text().strip() for n in ("founder", "reviewer", "gateway")}

# ---- release host as it stands after the approved release is applied -----------------------------------------
clone = Path("/srv/acthelm/clone")
clone.mkdir(parents=True)
run("git", "init", "-q", clone)
with open(work / "fixture.pack", "rb") as s:
    run("git", "-C", clone, "index-pack", "--stdin", stdin=s, stdout=subprocess.DEVNULL)
assert git("rev-parse", "--verify", sha + "^{commit}").decode().strip() == sha

app_dir = Path(tempfile.mkdtemp(prefix="drill-app-"))
for name in ("app/__init__.py", "app/release_gateway.py", "app/release_gateway_service.py", "app/redact.py"):
    (app_dir / name).parent.mkdir(exist_ok=True)
    (app_dir / name).write_bytes(git("show", f"{sha}:{name}"))
sys.path.insert(0, str(app_dir))
from datetime import datetime, timezone  # noqa: E402
from app import release_gateway as rg, release_gateway_service as svc  # noqa: E402

run("groupadd", "-f", "release-gateway")
if subprocess.run(["id", "release-gateway"], capture_output=True).returncode:
    run("useradd", "--system", "-g", "release-gateway", "-M", "-s", "/usr/sbin/nologin", "release-gateway")

policy = {"version": 6, "repository": "seerxo/os", "branch": "main", "coders": ["claude"], "low_risk_paths": [],
          "high_risk_paths": ["*"], "max_changed_paths": 9, "require_trusted_checks": True,
          "require_independent_review": True, "auto_release": False, "gateway_key": pub["gateway"],
          "reviewer_keys": {"codex": pub["reviewer"]}}
policy_bytes = json.dumps(policy).encode()
root_file(Path("/etc/release-host/founder.pub"), pub["founder"] + "\n")
root_file(Path("/etc/release-host/policy.json"), policy_bytes)
root_file(Path("/etc/release-host/policy.json.sig"), rg.sign(policy_bytes, keys / "founder", rg.NS_POLICY))
root_file(Path("/etc/release-host/config.json"), json.dumps({
    "clone": str(clone), "ledger": "/var/lib/release-host/ledger/ledger.json",
    "founder_key": "/etc/release-host/founder.pub",
    "policy": "/etc/release-host/policy.json", "policy_sig": "/etc/release-host/policy.json.sig"}))
ledger_dir = Path("/var/lib/release-host/ledger")
ledger_dir.mkdir(parents=True)
os.chown(ledger_dir, 0, int(out("getent", "group", "release-gateway").split(":")[2]))
ledger_dir.chmod(0o750)
root_file(ledger_dir / "ledger.json", json.dumps({"last_sequence": 16, "last_sha": sha, "pending": None,
                                                  "min_policy_version": 6}), 0o640)
ledger_bytes = (ledger_dir / "ledger.json").read_bytes()
root_file(Path("/var/lib/release-host/install.lock"), b"", 0o600)

fence = Path("/var/lib/release-host/review-v2-cutover")
for unit, body in (
        ("release-host.service", "[Service]\nType=oneshot\nExecStart=/usr/bin/true\n"),
        ("release-gateway.service", "[Service]\nType=oneshot\nExecStart=/usr/bin/true\n"),
        ("release-host.timer", "[Timer]\nOnActiveSec=1h\nUnit=release-host.service\n"),
        ("release-gateway.timer", "[Timer]\nOnActiveSec=1h\nUnit=release-gateway.service\n")):
    root_file(Path("/etc/systemd/system") / unit, "[Unit]\nDescription=Disposable drill\n" + body)
    root_file(Path("/etc/systemd/system") / (unit + ".d") / "fence.conf", f"[Unit]\nConditionPathExists=!{fence}\n")
run("systemctl", "daemon-reload")

scripts = Path("/usr/local/lib/acthelm-cutover")
for name in ("install-release-bundle.py", "check-signer-cutover.py", "activate-review-signer.py",
             "verify-signer-provenance.py", "verify-review-signer.py", "audit_boundary.py"):
    root_file(scripts / name, git("show", f"{sha}:scripts/{name}"))
run("python3", "-I", "-B", scripts / "install-release-bundle.py", "install", sha)
root_file(fence, "")                                           # persistent maintenance fence
run("systemctl", "daemon-reload")
print("RELEASE HOST FIXTURE (APPLIED, BUNDLES INSTALLED, FENCED): PASS", flush=True)

# ---- the running previous signer, its network, its volumes and a V1-era findings log ---------------------------
run("docker", "load", "-q", "-i", Path(evidence_src) / "review-signer.tar")
assert out("docker", "image", "inspect", "-f", "{{.Id}}", new_image) == new_image
run("docker", "load", "-q", "-i", work / "old-image.tar")
assert out("docker", "image", "inspect", "-f", "{{.Id}}", old_image) == old_image
run("docker", "network", "create", "--internal", "company-review-net", stdout=subprocess.DEVNULL)
conf = Path("/etc/review-signer")
root_file(conf / "gateway.pub", pub["gateway"] + "\n")
root_file(conf / "founder.pub", pub["founder"] + "\n")
shutil.copy(keys / "reviewer", conf / "key")
os.chown(conf / "key", 10002, 10002)
(conf / "key").chmod(0o400)
for d in (Path("/run/review-signer-socket"), Path("/var/lib/review-signer")):
    d.mkdir(parents=True)
    os.chown(d, 10002, 10002)
    d.chmod(0o700)
v1 = [{"at": "2026-12-10T10:00:00+00:00", "reviewer": "codex", "verdict": v, "base": "1" * 40, "sha": "2" * 40,
       "nonce": n * 16, "fingerprint": "3" * 64, "packet_sha256": "4" * 64, "findings": f, "model": None}
      for v, n, f in (("REJECT", "a1", ["DEFECT"]), ("APPROVE", "a2", []))]
audit_log = Path("/var/lib/review-signer/findings.jsonl")
audit_log.write_text("".join(json.dumps(e, sort_keys=True) + "\n" for e in v1))
os.chown(audit_log, 10002, 10002)
audit_log.chmod(0o600)
v1_bytes = audit_log.read_bytes()
run("docker", "create", "--name", "company-review-signer", "--restart", "unless-stopped", "--network",
    "company-review-net", "--user", "10002:10002", "--read-only", "--mount",
    "type=bind,src=/etc/review-signer,dst=/run/review-signer,readonly", "--mount",
    "type=bind,src=/run/review-signer-socket,dst=/run/review-signer-socket", "-e",
    "REASONER_URL=http://company-reasoner:8100", "-e", "REVIEW_SIGNING_KEY=/run/review-signer/key", "-e",
    "REVIEW_REQUESTER_KEY=/run/review-signer/gateway.pub", "-e",
    "REVIEW_SIGNER_SOCKET=/run/review-signer-socket/signer.sock", old_image, stdout=subprocess.DEVNULL)
run("docker", "start", "company-review-signer", stdout=subprocess.DEVNULL)

# ---- founder-side, offline in production: provenance statement and audit recipients ------------------------------
evidence = Path("/var/lib/acthelm-evidence/signer")
evidence.mkdir(parents=True, mode=0o700)
provenance = {}
exec(compile(git("show", f"{sha}:scripts/verify-signer-provenance.py"), "vsp", "exec"), provenance)
for name in provenance["ARTIFACTS"]:                          # exactly the provenance evidence set
    root_file(evidence / name, (Path(evidence_src) / name).read_bytes(), 0o600)
describe = subprocess.run(["python3", "-I", "-B", scripts / "verify-signer-provenance.py", "describe", "--clone",
                           clone, "--sha", sha, "--image", new_image, "--evidence", evidence],
                          check=True, capture_output=True).stdout
statement = Path("/var/lib/acthelm-evidence/statement.json")
root_file(statement, describe, 0o600)
run("ssh-keygen", "-q", "-Y", "sign", "-f", keys / "founder", "-n", "acthelm-signer-provenance-v1", statement)
signature = Path(str(statement) + ".sig")
signature.chmod(0o600)
for who in ("audit", "operator"):
    run("openssl", "genpkey", "-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-256", "-out", keys / f"{who}.key",
        capture_output=True)
    run("openssl", "req", "-new", "-x509", "-key", keys / f"{who}.key", "-subj", f"/CN=drill-{who}", "-days", "2",
        "-out", keys / f"{who}.crt", capture_output=True)
recipients = keys / "recipients.pem"
recipients.write_bytes((keys / "audit.crt").read_bytes() + (keys / "operator.crt").read_bytes())
cert = conf / "audit-recipient.pem"


def install_audit(path):
    root_file(cert, path.read_bytes())
    sig = Path(str(path) + ".sig")
    sig.unlink(missing_ok=True)
    run("ssh-keygen", "-q", "-Y", "sign", "-f", keys / "founder", "-n", "acthelm-review-audit-recipient-v1", path)
    root_file(conf / "audit-recipient.pem.sig", sig.read_bytes())


def activate():
    return subprocess.run(["/usr/bin/python3", "-I", "-B", scripts / "activate-review-signer.py", "--sha", sha,
                           "--image", new_image, "--evidence", evidence, "--statement", statement,
                           "--signature", signature], capture_output=True, text=True)


# ---- negative: no audit recipient installed. The preflight refuses; the old signer keeps running.
before = signer_state()
r = activate()
assert r.returncode != 0, (r.stdout, r.stderr)
assert signer_state().keys() == before.keys() and signer_state()["company-review-signer"]["State"]["Running"]
print("ACTIVATION WITHOUT AUDIT RECIPIENT REFUSED, OLD SIGNER UNTOUCHED: PASS", flush=True)
print("  refusal:", (r.stderr.strip().splitlines() or ["?"])[-1][:200], flush=True)

# ---- negative: a founder-signed but expired recipient (plus a valid operator). The candidate image refuses it.
shutil.copy(work / "expired.crt", keys / "expired.crt")
(keys / "expired-set.pem").write_bytes((keys / "expired.crt").read_bytes() + (keys / "operator.crt").read_bytes())
install_audit(keys / "expired-set.pem")
r = activate()
assert r.returncode != 0, (r.stdout, r.stderr)
assert signer_state().keys() == before.keys() and signer_state()["company-review-signer"]["State"]["Running"]
print("ACTIVATION WITH A SIGNED BUT EXPIRED RECIPIENT REFUSED, OLD SIGNER UNTOUCHED: PASS", flush=True)
print("  refusal:", (r.stderr.strip().splitlines() or ["?"])[-1][:200], flush=True)

install_audit(recipients)
started = time.time()
r = activate()
print(r.stdout, end="", flush=True)
assert r.returncode == 0, r.stderr
assert "SIGNER CUTOVER PREFLIGHT: PASS" in r.stdout and "HISTORICAL AUDIT BOUNDARY: CAPTURED" in r.stdout
assert time.time() - started > 600                             # the legacy nonce fence was waited out
print("REAL ACTIVATION WRAPPER WITH REAL PREFLIGHT AND LEGACY FENCE: PASS", flush=True)

state = signer_state()
new = state["company-review-signer"]
olds = [c for n, c in state.items() if n.startswith("company-review-signer-pre-v2-")]
assert new["Image"] == new_image and new["State"]["Running"]
assert len(olds) == 1 and not olds[0]["State"]["Running"] and olds[0]["HostConfig"]["RestartPolicy"]["Name"] == "no"
assert fence.exists() and (ledger_dir / "ledger.json").read_bytes() == ledger_bytes
assert all(out("systemctl", "show", u, "-p", "ActiveState", "--value") == "inactive"
           for u in ("release-host.timer", "release-gateway.timer"))
assert audit_log.read_bytes() == v1_bytes
print("NEW SIGNER RUNNING, OLD RETAINED STOPPED, FENCE, LEDGER AND V1 LOG UNCHANGED: PASS", flush=True)

# ---- the activated signer serves gateway-signed reviews with a stub reasoner on the internal network -----------
stub = r'''
import json
from http.server import BaseHTTPRequestHandler, HTTPServer
from app import release_gateway as rg
class H(BaseHTTPRequestHandler):
    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        p = json.loads(body["prompt"][body["prompt"].index('{"kind": "release"'):])
        f = [] if p["nonce"].startswith("aa") else [{"kind": "DEFECT", "reason_code": "INCORRECT_BEHAVIOUR",
             "path": "docs/a.md", "line": 1, "claim": "drill claim"}]
        out = {"verdict": "REJECT" if f else "APPROVE", "fingerprint": p["fingerprint"], "findings": f}
        data = json.dumps({"provider": "codex", "health": "AVAILABLE", "model": body.get("model"),
                           "effort": body.get("effort"), "output": out}).encode()
        self.send_response(200); self.send_header("Content-Length", str(len(data))); self.end_headers()
        self.wfile.write(data)
HTTPServer(("0.0.0.0", 8100), H).serve_forever()
'''
run("docker", "run", "-d", "--name", "company-reasoner", "--network", "company-review-net", "--read-only",
    "--user", "10002:10002", "--entrypoint", "python", new_image, "-c", stub, stdout=subprocess.DEVNULL)

cfg = SimpleNamespace(gateway_key=str(keys / "gateway"), review_signer_socket="/run/review-signer-socket/signer.sock")
diff = "diff --git a/docs/a.md b/docs/a.md\n@@ -0,0 +1 @@\n+x\n"
not_ready = 0
answers = {}
for nonce, verdict in (("aa" * 16, "APPROVE"), ("bb" * 16, "REJECT")):
    packet = rg.review_packet("seerxo/os", base, sha, diff, nonce, payload_digest="cd" * 32)
    for _ in range(90):                                        # the new nonce store refuses for its first 600 s
        try:
            answer = svc.default_review(cfg, packet)
            break
        except svc.ReviewNotAsked as e:
            not_ready += isinstance(e, svc.SignerNotReady)
            time.sleep(10)
    else:
        raise AssertionError("the activated signer never answered")
    att = answer["attestation"]
    assert att["verdict"] == verdict
    assert rg.verify(rg.canonical(att), answer["signature"], pub["reviewer"], rg.NS_REVIEW)
    review = {"attestation": att, "signature": answer["signature"]}
    if verdict == "APPROVE":
        assert rg.verify_review(review, packet, policy, datetime.now(timezone.utc))
    else:
        try:
            rg.verify_review(review, packet, policy, datetime.now(timezone.utc))
            raise AssertionError("a signed REJECT was accepted")
        except rg.Refused:
            pass
assert not_ready > 0
print("NEW NONCE STORE FENCE OBSERVED, THEN SIGNED APPROVE AND REJECT VERIFIED: PASS", flush=True)

# ---- audit compatibility: V1 prefix preserved, V2 records sealed, offline reader with the founder boundary ------
data = audit_log.read_bytes()
assert data.startswith(v1_bytes)
entries = [json.loads(x) for x in data[len(v1_bytes):].splitlines()]
assert [e["verdict"] for e in entries] == ["APPROVE", "REJECT"]
assert "drill claim" not in data.decode() and entries[1]["finding_claims_cms"].startswith("-----BEGIN CMS-----")
boundary = Path("/var/lib/release-host/audit-v1-prefix.json")
run("ssh-keygen", "-q", "-Y", "sign", "-f", keys / "founder", "-n", "acthelm-v1-audit-boundary", boundary)
transition = json.loads(boundary.read_text())
reader = scripts.parent / "acthelm-reader"
reader.mkdir()
for name in ("read-review-findings.py", "audit_boundary.py"):
    (reader / name).write_bytes(git("show", f"{sha}:scripts/{name}"))
for who in ("audit", "operator"):
    r = run("python3", "-I", "-B", reader / "read-review-findings.py", audit_log, keys / f"{who}.key",
            "--boundary", boundary, "--boundary-signature", str(boundary) + ".sig",
            "--founder-key", "/etc/release-host/founder.pub", "--release-sha", sha, "--image-id", new_image,
            "--previous-container", transition["previous_container"], capture_output=True, text=True, check=False)
    assert r.returncode == 0, r.stderr
    printed = [json.loads(chunk) for chunk in r.stdout.replace("}\n{", "}\x00{").split("\x00")]
    assert [p.get("audit_format") for p in printed[:2]] == ["V1_LEGACY_UNSEALED"] * 2
    assert printed[3]["answer"]["findings"][0]["claim"] == "drill claim"
print("V1 BOUNDARY CAPTURED; READER: V1 PREFIX LABELLED V1_LEGACY_UNSEALED (PLAINTEXT AS V1 WROTE IT) + V2 SEALED ANSWER, FOUNDER AND OPERATOR: PASS", flush=True)

# ---- restart persistence of the running container (no state lost; nonce store reused, no new fence) ----------
run("docker", "restart", "company-review-signer", stdout=subprocess.DEVNULL)
packet = rg.review_packet("seerxo/os", base, sha, diff, "aa" + "cc" * 15, payload_digest="cd" * 32)
for _ in range(30):
    try:
        answer = svc.default_review(cfg, packet)
        break
    except svc.SignerNotReady:
        raise AssertionError("a restart must not recreate the nonce store")
    except svc.ReviewNotAsked:
        time.sleep(2)
else:
    raise AssertionError("the restarted signer never answered")
assert answer["attestation"]["verdict"] == "APPROVE"
print("SIGNER CONTAINER RESTART KEEPS DURABLE STATE: PASS", flush=True)
print("ACTIVATION DRILL: PASS", flush=True)
