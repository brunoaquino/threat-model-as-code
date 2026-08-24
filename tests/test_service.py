from __future__ import annotations

from typing import Any, Mapping

from sample_bff.app import HttpRequest, handle
from sample_bff.redact import redact


def _fetch_ok(url: str, timeout_s: float) -> Mapping[str, Any]:
    if "/accounts/" in url:
        return {"id": "acct-alice", "email": "alice@example.test"}
    return {"id": "acct-alice", "balance": 10}


def _fetch_hang(url: str, timeout_s: float) -> Mapping[str, Any]:
    raise TimeoutError("downstream silent")


def test_health_is_open() -> None:
    response = handle(HttpRequest(method="GET", path="/health"))
    assert response.status == 200
    assert response.body["status"] == "ok"


def test_missing_token_is_401() -> None:
    response = handle(
        HttpRequest(method="POST", path="/v1/composite", body={"account_id": "acct-alice"})
    )
    assert response.status == 401
    assert response.body["error"] == "missing_token"


def test_unknown_token_is_401() -> None:
    response = handle(
        HttpRequest(
            method="POST",
            path="/v1/composite",
            headers={"authorization": "Bearer forged"},
            body={"account_id": "acct-alice"},
        )
    )
    assert response.status == 401
    assert response.body["error"] == "unknown_token"


def test_account_mismatch_is_403() -> None:
    response = handle(
        HttpRequest(
            method="POST",
            path="/v1/composite",
            headers={"authorization": "Bearer lab-alice"},
            body={"account_id": "acct-bob"},
        ),
        fetch_fn=_fetch_ok,
    )
    assert response.status == 403
    assert response.body["error"] == "account_mismatch"


def test_subject_match_composes() -> None:
    response = handle(
        HttpRequest(
            method="POST",
            path="/v1/composite",
            headers={"authorization": "Bearer lab-alice"},
            body={"account_id": "acct-alice"},
        ),
        fetch_fn=_fetch_ok,
    )
    assert response.status == 200
    assert response.body["account"]["id"] == "acct-alice"


def test_downstream_timeout_is_504() -> None:
    response = handle(
        HttpRequest(
            method="POST",
            path="/v1/composite",
            headers={"authorization": "Bearer lab-alice"},
            body={"account_id": "acct-alice"},
        ),
        fetch_fn=_fetch_hang,
    )
    assert response.status == 504


def test_unknown_path_is_404() -> None:
    response = handle(
        HttpRequest(
            method="GET",
            path="/admin",
            headers={"authorization": "Bearer lab-alice"},
        )
    )
    assert response.status == 404


def test_logs_carry_request_id_and_subject_without_token() -> None:
    lines: list[str] = []
    handle(
        HttpRequest(
            method="POST",
            path="/v1/composite",
            headers={
                "authorization": "Bearer lab-alice",
                "x-request-id": "req-1",
            },
            body={"account_id": "acct-alice"},
        ),
        fetch_fn=_fetch_ok,
        log=lines.append,
    )
    assert lines
    assert "request_id=req-1" in lines[0]
    assert "subject=acct-alice" in lines[0]
    assert "lab-alice" not in lines[0]


def test_redact_strips_bearer_and_email() -> None:
    raw = "Authorization: Bearer lab-alice emailed alice@example.test"
    cleaned = redact(raw, secrets=["lab-alice"])
    assert "lab-alice" not in cleaned
    assert "alice@example.test" not in cleaned
    assert "[REDACTED]" in cleaned
