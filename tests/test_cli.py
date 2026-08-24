from __future__ import annotations

from pathlib import Path

from threat_model_as_code.__main__ import main

ROOT = Path(__file__).resolve().parents[1]


def test_cli_catalog_exits_zero() -> None:
    assert main([str(ROOT / "threat-model" / "catalog.yaml"), "--root", str(ROOT)]) == 0


def test_cli_fail_fixture_exits_one() -> None:
    assert (
        main(
            [
                str(ROOT / "fixtures" / "fail" / "high-unmitigated.yaml"),
                "--root",
                str(ROOT),
            ]
        )
        == 1
    )


def test_cli_missing_file_exits_two() -> None:
    assert main([str(ROOT / "does-not-exist.yaml"), "--root", str(ROOT)]) == 2
