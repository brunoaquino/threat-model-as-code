from __future__ import annotations

from pathlib import Path

from threat_model_as_code.check import check_file, check_model
from threat_model_as_code.load import parse_document
from threat_model_as_code.model import FindingKind

ROOT = Path(__file__).resolve().parents[1]


def _kinds(path: Path) -> set[FindingKind]:
    return {item.kind for item in check_file(path, root=ROOT)}


def test_high_without_mitigation_fails() -> None:
    assert "high-unmitigated" in _kinds(ROOT / "fixtures/fail/high-unmitigated.yaml")


def test_high_planned_only_fails() -> None:
    assert "high-unmitigated" in _kinds(ROOT / "fixtures/fail/high-planned-only.yaml")


def test_accepted_without_rationale_fails() -> None:
    assert "accepted-without-rationale" in _kinds(
        ROOT / "fixtures/fail/accepted-without-rationale.yaml"
    )


def test_implemented_without_evidence_fails() -> None:
    assert "implemented-without-evidence" in _kinds(
        ROOT / "fixtures/fail/implemented-without-evidence.yaml"
    )


def test_missing_evidence_file_fails() -> None:
    assert "missing-evidence-file" in _kinds(
        ROOT / "fixtures/fail/missing-evidence-file.yaml"
    )


def test_unknown_stride_is_schema_failure() -> None:
    _, findings = parse_document(
        {
            "version": 1,
            "system": {"name": "x", "summary": "y"},
            "threats": [
                {
                    "id": "T-X",
                    "title": "bad stride",
                    "stride": "confusion",
                    "severity": "high",
                    "target": "bff",
                    "description": "not STRIDE",
                    "mitigations": [],
                }
            ],
        }
    )
    assert any(item.kind == "unknown-stride" for item in findings)


def test_duplicate_threat_id_fails() -> None:
    _, findings = parse_document(
        {
            "version": 1,
            "system": {"name": "x", "summary": "y"},
            "threats": [
                {
                    "id": "T-X",
                    "title": "one",
                    "stride": "spoofing",
                    "severity": "low",
                    "target": "bff",
                    "description": "a",
                    "mitigations": [],
                },
                {
                    "id": "T-X",
                    "title": "two",
                    "stride": "tampering",
                    "severity": "low",
                    "target": "bff",
                    "description": "b",
                    "mitigations": [],
                },
            ],
        }
    )
    assert any(item.kind == "duplicate-id" for item in findings)


def test_medium_unmitigated_does_not_fail_the_high_gate() -> None:
    model, load_findings = parse_document(
        {
            "version": 1,
            "system": {"name": "x", "summary": "y"},
            "threats": [
                {
                    "id": "T-M",
                    "title": "slow log review",
                    "stride": "repudiation",
                    "severity": "medium",
                    "target": "bff",
                    "description": "No SIEM.",
                    "mitigations": [],
                }
            ],
        }
    )
    assert load_findings == []
    assert model is not None
    findings = check_model(model, root=ROOT)
    assert findings == []
