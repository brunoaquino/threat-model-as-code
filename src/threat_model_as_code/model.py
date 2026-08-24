"""STRIDE contract: what a threat is, what counts as a response, what fails CI."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Literal

Stride = Literal[
    "spoofing",
    "tampering",
    "repudiation",
    "information-disclosure",
    "denial-of-service",
    "elevation-of-privilege",
]

STRIDE_VALUES: frozenset[str] = frozenset(
    {
        "spoofing",
        "tampering",
        "repudiation",
        "information-disclosure",
        "denial-of-service",
        "elevation-of-privilege",
    }
)

Severity = Literal["low", "medium", "high"]
SEVERITY_VALUES: frozenset[str] = frozenset({"low", "medium", "high"})

MitigationStatus = Literal["implemented", "accepted", "planned"]
MITIGATION_STATUS_VALUES: frozenset[str] = frozenset(
    {"implemented", "accepted", "planned"}
)

# A high threat needs a named response. "We will get to it" is not a response.
HIGH_QUALIFYING_STATUSES: frozenset[str] = frozenset({"implemented", "accepted"})

FindingKind = Literal[
    "schema",
    "duplicate-id",
    "unknown-stride",
    "unknown-severity",
    "unknown-status",
    "high-unmitigated",
    "accepted-without-rationale",
    "implemented-without-evidence",
    "missing-evidence-file",
]


@dataclass(frozen=True)
class Mitigation:
    id: str
    status: MitigationStatus
    summary: str
    evidence: str = ""
    rationale: str = ""


@dataclass(frozen=True)
class Threat:
    id: str
    title: str
    stride: Stride
    severity: Severity
    target: str
    description: str
    mitigations: tuple[Mitigation, ...]


@dataclass(frozen=True)
class Component:
    id: str
    path: str = ""


@dataclass(frozen=True)
class ThreatModel:
    version: int
    system_name: str
    system_summary: str
    components: tuple[Component, ...]
    threats: tuple[Threat, ...]


@dataclass(frozen=True)
class Finding:
    kind: FindingKind
    message: str
    threat_id: str = ""

    @property
    def blocks(self) -> bool:
        return True


def is_path_like(evidence: str) -> bool:
    value = evidence.strip()
    if not value:
        return False
    suffixes = (".py", ".ts", ".js", ".go", ".md", ".yml", ".yaml", ".json")
    return "/" in value or value.endswith(suffixes)


def high_responses(threat: Threat) -> tuple[Mitigation, ...]:
    return tuple(
        item for item in threat.mitigations if item.status in HIGH_QUALIFYING_STATUSES
    )
