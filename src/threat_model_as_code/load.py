"""Load a threat-model YAML into typed records. Schema errors become findings."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import yaml

from threat_model_as_code.model import (
    MITIGATION_STATUS_VALUES,
    SEVERITY_VALUES,
    STRIDE_VALUES,
    Component,
    Finding,
    Mitigation,
    Threat,
    ThreatModel,
)


class LoadError(ValueError):
    def __init__(self, findings: list[Finding]) -> None:
        self.findings = findings
        super().__init__(findings[0].message if findings else "invalid threat model")


def _as_mapping(raw: Any, label: str, findings: list[Finding]) -> dict[str, Any]:
    if not isinstance(raw, dict):
        findings.append(Finding(kind="schema", message=f"{label} must be an object"))
        return {}
    return raw


def _require_str(raw: dict[str, Any], key: str, label: str, findings: list[Finding]) -> str:
    value = raw.get(key)
    if not isinstance(value, str) or not value.strip():
        findings.append(
            Finding(kind="schema", message=f"{label}.{key} must be a non-empty string")
        )
        return ""
    return value.strip()


def _load_mitigation(raw: Any, threat_id: str, findings: list[Finding]) -> Mitigation | None:
    item = _as_mapping(raw, f"{threat_id}.mitigations[]", findings)
    if not item:
        return None
    mid = _require_str(item, "id", f"{threat_id}.mitigation", findings)
    status_raw = _require_str(item, "status", f"{threat_id}.{mid or 'mitigation'}", findings)
    summary = _require_str(item, "summary", f"{threat_id}.{mid or 'mitigation'}", findings)
    if status_raw and status_raw not in MITIGATION_STATUS_VALUES:
        findings.append(
            Finding(
                kind="unknown-status",
                threat_id=threat_id,
                message=(
                    f"{threat_id}.{mid}: status {status_raw!r} is not "
                    "implemented, accepted, or planned"
                ),
            )
        )
        return None
    if not mid or not status_raw or not summary:
        return None
    evidence = item.get("evidence", "")
    rationale = item.get("rationale", "")
    if evidence is None:
        evidence = ""
    if rationale is None:
        rationale = ""
    if not isinstance(evidence, str) or not isinstance(rationale, str):
        findings.append(
            Finding(
                kind="schema",
                threat_id=threat_id,
                message=f"{threat_id}.{mid}: evidence and rationale must be strings",
            )
        )
        return None
    return Mitigation(
        id=mid,
        status=status_raw,  # type: ignore[arg-type]
        summary=summary,
        evidence=evidence.strip(),
        rationale=rationale.strip(),
    )


def _load_threat(raw: Any, findings: list[Finding]) -> Threat | None:
    item = _as_mapping(raw, "threats[]", findings)
    if not item:
        return None
    tid = _require_str(item, "id", "threat", findings)
    title = _require_str(item, "title", tid or "threat", findings)
    stride_raw = _require_str(item, "stride", tid or "threat", findings)
    severity_raw = _require_str(item, "severity", tid or "threat", findings)
    target = _require_str(item, "target", tid or "threat", findings)
    description = _require_str(item, "description", tid or "threat", findings)
    if stride_raw and stride_raw not in STRIDE_VALUES:
        findings.append(
            Finding(
                kind="unknown-stride",
                threat_id=tid,
                message=f"{tid}: stride {stride_raw!r} is not a STRIDE category",
            )
        )
    if severity_raw and severity_raw not in SEVERITY_VALUES:
        findings.append(
            Finding(
                kind="unknown-severity",
                threat_id=tid,
                message=f"{tid}: severity {severity_raw!r} is not low, medium, or high",
            )
        )
    raw_mits = item.get("mitigations", [])
    if raw_mits is None:
        raw_mits = []
    if not isinstance(raw_mits, list):
        findings.append(
            Finding(
                kind="schema",
                threat_id=tid,
                message=f"{tid}.mitigations must be a list",
            )
        )
        raw_mits = []
    mitigations: list[Mitigation] = []
    for raw_mit in raw_mits:
        loaded = _load_mitigation(raw_mit, tid or "threat", findings)
        if loaded is not None:
            mitigations.append(loaded)
    if not tid or not title or not stride_raw or not severity_raw or not target or not description:
        return None
    if stride_raw not in STRIDE_VALUES or severity_raw not in SEVERITY_VALUES:
        return None
    return Threat(
        id=tid,
        title=title,
        stride=stride_raw,  # type: ignore[arg-type]
        severity=severity_raw,  # type: ignore[arg-type]
        target=target,
        description=description,
        mitigations=tuple(mitigations),
    )


def parse_document(payload: Any) -> tuple[ThreatModel | None, list[Finding]]:
    findings: list[Finding] = []
    root = _as_mapping(payload, "document", findings)
    if not root:
        return None, findings
    version = root.get("version")
    if version != 1:
        findings.append(
            Finding(kind="schema", message="version must be 1")
        )
    system = _as_mapping(root.get("system"), "system", findings)
    name = _require_str(system, "name", "system", findings)
    summary = _require_str(system, "summary", "system", findings)
    raw_components = root.get("components") or []
    if not isinstance(raw_components, list):
        findings.append(Finding(kind="schema", message="components must be a list"))
        raw_components = []
    components: list[Component] = []
    for raw in raw_components:
        item = _as_mapping(raw, "components[]", findings)
        if not item:
            continue
        cid = _require_str(item, "id", "component", findings)
        path = item.get("path", "")
        if path is None:
            path = ""
        if not isinstance(path, str):
            findings.append(
                Finding(kind="schema", message=f"component {cid}: path must be a string")
            )
            continue
        if cid:
            components.append(Component(id=cid, path=path.strip()))
    raw_threats = root.get("threats")
    if raw_threats is None:
        findings.append(Finding(kind="schema", message="threats must be a list"))
        raw_threats = []
    if not isinstance(raw_threats, list):
        findings.append(Finding(kind="schema", message="threats must be a list"))
        raw_threats = []
    if isinstance(raw_threats, list) and not raw_threats:
        findings.append(Finding(kind="schema", message="threats must not be empty"))
    threats: list[Threat] = []
    seen: set[str] = set()
    for raw in raw_threats:
        threat = _load_threat(raw, findings)
        if threat is None:
            continue
        if threat.id in seen:
            findings.append(
                Finding(
                    kind="duplicate-id",
                    threat_id=threat.id,
                    message=f"{threat.id}: duplicate threat id",
                )
            )
            continue
        seen.add(threat.id)
        threats.append(threat)
    if findings:
        return None, findings
    return (
        ThreatModel(
            version=1,
            system_name=name,
            system_summary=summary,
            components=tuple(components),
            threats=tuple(threats),
        ),
        [],
    )


def load_model(path: Path | str) -> tuple[ThreatModel | None, list[Finding]]:
    source = Path(path)
    try:
        text = source.read_text(encoding="utf-8")
    except OSError as exc:
        return None, [Finding(kind="schema", message=f"cannot read {source}: {exc}")]
    try:
        payload = yaml.safe_load(text)
    except yaml.YAMLError as exc:
        return None, [Finding(kind="schema", message=f"{source.name}: invalid YAML: {exc}")]
    return parse_document(payload)


def require_model(path: Path | str) -> ThreatModel:
    model, findings = load_model(path)
    if model is None:
        raise LoadError(findings)
    return model
