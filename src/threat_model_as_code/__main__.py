from __future__ import annotations

import argparse
import sys
from pathlib import Path

from threat_model_as_code.check import check_file, violations
from threat_model_as_code.load import load_model
from threat_model_as_code.model import Finding, Threat, high_responses


def _response_label(threat: Threat) -> str:
    statuses = {item.status for item in high_responses(threat)}
    if "implemented" in statuses:
        return "implemented"
    if "accepted" in statuses:
        return "accepted"
    planned = any(item.status == "planned" for item in threat.mitigations)
    if planned:
        return "planned"
    return "none"


def _status_line(threat: Threat, findings: list[Finding]) -> str:
    related = [item for item in findings if item.threat_id == threat.id]
    if related:
        return f"FAIL {related[0].message}"
    return f"ok   {threat.id} {threat.stride} {threat.severity} ({_response_label(threat)})"


def _print_findings(findings: list[Finding], model_threats: tuple[Threat, ...] | None) -> None:
    leftover = list(findings)
    if model_threats:
        for threat in model_threats:
            related = [item for item in leftover if item.threat_id == threat.id]
            print(_status_line(threat, related))
            leftover = [item for item in leftover if item.threat_id != threat.id]
    for finding in leftover:
        print(f"FAIL {finding.message}")


def check_path(model_path: Path, root: Path, check_paths: bool) -> int:
    model, load_findings = load_model(model_path)
    if model is None:
        _print_findings(load_findings, None)
        print("invalid threat model. The gate did not run.", file=sys.stderr)
        return 2

    findings = check_file(model_path, root=root, check_paths=check_paths)
    _print_findings(findings, model.threats)
    failed = violations(findings)
    if failed:
        print(
            f"{len(failed)} finding(s). High threats need a named response, "
            "not a green badge.",
            file=sys.stderr,
        )
        return 1

    print(
        f"ok: {len(model.threats)} threat(s) recorded. High threats have a "
        "named response. This is not a security certification."
    )
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="threat-model-as-code",
        description=(
            "Fail a STRIDE catalog when a high threat has no implemented "
            "or accepted mitigation."
        ),
    )
    parser.add_argument("model", type=Path, help="threat-model YAML")
    parser.add_argument(
        "--root",
        type=Path,
        default=None,
        help="Repository root for evidence paths. Defaults to the current directory.",
    )
    parser.add_argument(
        "--no-path-check",
        action="store_true",
        help="Do not require implemented evidence paths to exist on disk.",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    root = args.root if args.root is not None else Path.cwd()
    return check_path(args.model, root=root, check_paths=not args.no_path_check)


if __name__ == "__main__":
    sys.exit(main())
