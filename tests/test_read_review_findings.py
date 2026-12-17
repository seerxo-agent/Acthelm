"""Offline audit reader must report missing evidence."""
import json
import runpy
import subprocess
from pathlib import Path

import pytest


ROOT = Path(__file__).resolve().parents[1]
READER = ROOT / "scripts/read-review-findings.py"


@pytest.fixture
def reader(monkeypatch):
    ns = runpy.run_path(str(READER))
    main = ns["main"]

    def version(*args, **kwargs):
        return subprocess.CompletedProcess(
            args, 0, stdout="OpenSSL 3.5.0", stderr=""
        )

    monkeypatch.setattr(subprocess, "run", version)
    return main


def record(verdict="REJECT", cms=None, **extra):
    entry = {
        "verdict": verdict,
        "finding_claims_cms": cms,
        "findings": ["SECURITY"],
        "finding_count": 1,
    }
    entry.update(extra)
    return entry


@pytest.mark.parametrize("entry", [
    record(),
    record(cms=""),
    record(cms="   "),
    record(cms=False),
    record(cms=0),
    record(cms=[]),
    record(cms={}),
    record(cms=123),
    record(findings=["SECURITY", "answer_not_sealed"]),
    record(answer_sha256="a" * 64, answer_bytes=123),
    record(verdict="UNKNOWN"),
    record(findings="SECURITY"),
    record(verdict="APPROVE"),
    record(verdict="INVALID"),
    record(
        verdict="INVALID",
        findings=["invalid_review_output", "answer_not_sealed"],
        finding_count=0,
    ),
])
def test_incomplete_evidence_fails(reader, tmp_path, capsys, entry):
    log = tmp_path / "findings.jsonl"
    log.write_text(json.dumps(entry) + "\n")

    assert reader(str(log), "unused") == 1

    result = capsys.readouterr()
    assert "record 1:" in result.err
    assert json.loads(result.out)["answer"] is None


@pytest.mark.parametrize("verdict,findings", [
    ("APPROVE", []),
    ("REJECT", ["SECURITY"]),
    ("INVALID", ["invalid_review_output"]),
])
def test_removed_cms_field_fails(
    reader, tmp_path, capsys, verdict, findings
):
    entry = record(
        verdict=verdict,
        findings=findings,
        finding_count=int(verdict == "REJECT"),
    )
    del entry["finding_claims_cms"]

    log = tmp_path / "findings.jsonl"
    log.write_text(json.dumps(entry) + "\n")

    assert reader(str(log), "unused") == 1
    assert "missing sealed-answer field" in capsys.readouterr().err


@pytest.mark.parametrize("verdict,findings", [
    ("APPROVE", []),
    ("INVALID", ["invalid_review_output"]),
])
def test_legitimate_absent_answer(
    reader, tmp_path, capsys, verdict, findings
):
    log = tmp_path / "findings.jsonl"
    entry = record(
        verdict=verdict, findings=findings, finding_count=0
    )
    log.write_text(json.dumps(entry) + "\n")

    assert reader(str(log), "unused") == 0
    result = capsys.readouterr()
    assert result.err == ""
    assert json.loads(result.out)["answer"] is None


@pytest.mark.parametrize("value", [None, [], 1, "text", False])
def test_non_object_record_fails(reader, tmp_path, capsys, value):
    log = tmp_path / "findings.jsonl"
    log.write_text(json.dumps(value) + "\n")

    assert reader(str(log), "unused") == 1
    assert "not a JSON object" in capsys.readouterr().err


def test_reader_continues_after_missing_evidence(
    reader, tmp_path, capsys
):
    log = tmp_path / "findings.jsonl"
    entries = [
        record(),
        record(verdict="APPROVE", findings=[], finding_count=0),
    ]
    log.write_text(
        "".join(json.dumps(entry) + "\n" for entry in entries)
    )

    assert reader(str(log), "unused") == 1
    result = capsys.readouterr()
    assert "record 1:" in result.err
    assert '"verdict": "APPROVE"' in result.out


@pytest.mark.parametrize("error", [
    ValueError("altered CMS"),
    OSError("openssl unavailable"),
    subprocess.TimeoutExpired("openssl", 60),
])
def test_decryption_failure_is_reported(
    reader, tmp_path, capsys, monkeypatch, error
):
    def fail(*args):
        raise error

    monkeypatch.setitem(reader.__globals__, "open_answer", fail)

    log = tmp_path / "findings.jsonl"
    log.write_text(json.dumps(record(cms="sealed")) + "\n")

    assert reader(str(log), "unused") == 1
    result = capsys.readouterr()
    assert "record 1:" in result.err
    assert json.loads(result.out)["answer"] is None
