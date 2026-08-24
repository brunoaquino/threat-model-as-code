"""Anti-theatre: every fail fixture must stay red. Every pass fixture must stay green."""

from __future__ import annotations

from pathlib import Path

from threat_model_as_code.check import check_file, violations

ROOT = Path(__file__).resolve().parents[1]
PASS_DIR = ROOT / "fixtures" / "pass"
FAIL_DIR = ROOT / "fixtures" / "fail"
CATALOG = ROOT / "threat-model" / "catalog.yaml"


def test_there_are_pass_and_fail_fixtures() -> None:
    assert list(PASS_DIR.glob("*.yaml"))
    assert list(FAIL_DIR.glob("*.yaml"))


def test_each_fail_fixture_has_at_least_one_violation() -> None:
    leaked: list[str] = []
    for path in sorted(FAIL_DIR.glob("*.yaml")):
        if not violations(check_file(path, root=ROOT)):
            leaked.append(path.name)
    assert leaked == [], f"fail fixtures went green: {leaked}"


def test_each_pass_fixture_has_zero_violations() -> None:
    dirty: list[str] = []
    for path in sorted(PASS_DIR.glob("*.yaml")):
        failed = violations(check_file(path, root=ROOT))
        if failed:
            dirty.append(f"{path.name}:{[item.message for item in failed]}")
    assert dirty == [], f"pass fixtures went red: {dirty}"


def test_live_catalog_passes() -> None:
    failed = violations(check_file(CATALOG, root=ROOT))
    assert failed == [], [item.message for item in failed]
