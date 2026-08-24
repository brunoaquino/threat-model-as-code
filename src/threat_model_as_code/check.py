"""Fail a threat model when a high threat has no named response."""

from __future__ import annotations

from pathlib import Path

from threat_model_as_code.load import load_model
from threat_model_as_code.model import (
    Finding,
    Threat,
    ThreatModel,
    high_responses,
    is_path_like,
)


def _check_mitigations(threat: Threat, root: Path, check_paths: bool) -> list[Finding]:
    findings: list[Finding] = []
    for mitigation in threat.mitigations:
        status = mitigation.status
        match status:
            case "implemented":
                if not mitigation.evidence:
                    findings.append(
                        Finding(
                            kind="implemented-without-evidence",
                            threat_id=threat.id,
                            message=(
                                f"{threat.id}.{mitigation.id}: implemented "
                                "mitigation needs evidence"
                            ),
                        )
                    )
                elif check_paths and is_path_like(mitigation.evidence):
                    evidence_path = root / mitigation.evidence
                    if not evidence_path.is_file():
                        findings.append(
                            Finding(
                                kind="missing-evidence-file",
                                threat_id=threat.id,
                                message=(
                                    f"{threat.id}.{mitigation.id}: evidence "
                                    f"{mitigation.evidence} is not a file under {root}"
                                ),
                            )
                        )
            case "accepted":
                if not mitigation.rationale:
                    findings.append(
                        Finding(
                            kind="accepted-without-rationale",
                            threat_id=threat.id,
                            message=(
                                f"{threat.id}.{mitigation.id}: accepted "
                                "mitigation needs a rationale"
                            ),
                        )
                    )
            case "planned":
                pass
            case _ as unreachable:
                _assert_never(unreachable)
    return findings


def _assert_never(value: object) -> None:
    raise AssertionError(f"unhandled mitigation status: {value!r}")


def _check_high(threat: Threat) -> list[Finding]:
    if threat.severity != "high":
        return []
    if high_responses(threat):
        return []
    return [
        Finding(
            kind="high-unmitigated",
            threat_id=threat.id,
            message=(
                f"{threat.id}: high {threat.stride} threat has no implemented "
                "or accepted mitigation"
            ),
        )
    ]


def check_model(
    model: ThreatModel,
    *,
    root: Path,
    check_paths: bool = True,
) -> list[Finding]:
    findings: list[Finding] = []
    seen_mitigations: set[str] = set()
    for threat in model.threats:
        findings.extend(_check_high(threat))
        findings.extend(_check_mitigations(threat, root, check_paths))
        for mitigation in threat.mitigations:
            if mitigation.id in seen_mitigations:
                findings.append(
                    Finding(
                        kind="duplicate-id",
                        threat_id=threat.id,
                        message=f"{mitigation.id}: duplicate mitigation id",
                    )
                )
            seen_mitigations.add(mitigation.id)
    return findings


def check_file(
    path: Path | str,
    *,
    root: Path | None = None,
    check_paths: bool = True,
) -> list[Finding]:
    source = Path(path)
    model, load_findings = load_model(source)
    if model is None:
        return load_findings
    return check_model(
        model,
        root=root if root is not None else Path.cwd(),
        check_paths=check_paths,
    )


def violations(findings: list[Finding]) -> list[Finding]:
    return [item for item in findings if item.blocks]
