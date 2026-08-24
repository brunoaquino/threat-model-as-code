"""Lab BFF used as the STRIDE target. Not a production gateway."""

from __future__ import annotations

import json
import uuid
from dataclasses import dataclass, field
from typing import Any, Callable, Mapping
from urllib.parse import urlparse

from sample_bff.auth import authenticate
from sample_bff.compose import FetchFn, compose
from sample_bff.redact import redact

DEFAULT_TOKENS: dict[str, str] = {
    "lab-alice": "acct-alice",
    "lab-bob": "acct-bob",
}

DEFAULT_BASES: dict[str, str] = {
    "account": "http://127.0.0.1:3001",
    "billing": "http://127.0.0.1:3002",
}


@dataclass(frozen=True)
class HttpRequest:
    method: str
    path: str
    headers: Mapping[str, str] = field(default_factory=dict)
    body: Mapping[str, Any] | None = None


@dataclass(frozen=True)
class HttpResponse:
    status: int
    body: dict[str, Any]


LogFn = Callable[[str], None]


def handle(
    request: HttpRequest,
    *,
    tokens: Mapping[str, str] = DEFAULT_TOKENS,
    bases: Mapping[str, str] = DEFAULT_BASES,
    timeout_s: float = 0.2,
    fetch_fn: FetchFn | None = None,
    log: LogFn | None = None,
) -> HttpResponse:
    request_id = request.headers.get("x-request-id") or str(uuid.uuid4())
    method = request.method.upper()
    path = urlparse(request.path).path

    if method == "GET" and path == "/health":
        return HttpResponse(status=200, body={"status": "ok", "service": "sample-bff"})

    if method == "POST" and path == "/v1/composite":
        auth = authenticate(request.headers.get("authorization"), tokens)
        if not auth.ok:
            _write_log(log, request_id, subject="", message=f"deny {auth.error}")
            return HttpResponse(status=auth.status, body={"error": auth.error})
        payload = request.body or {}
        account_id = str(payload.get("account_id") or "")
        result = compose(
            account_id,
            auth.subject,
            bases=bases,
            timeout_s=timeout_s,
            fetch_fn=fetch_fn or _missing_fetch,
        )
        _write_log(
            log,
            request_id,
            subject=auth.subject,
            message=f"composite account_id={account_id} status={result.status}",
            secrets=list(tokens.keys()),
        )
        return HttpResponse(status=result.status, body=result.body)

    _write_log(log, request_id, subject="", message=f"not_found {method} {path}")
    return HttpResponse(status=404, body={"error": "NOT_FOUND"})


def _missing_fetch(url: str, timeout_s: float) -> Mapping[str, Any]:
    raise TimeoutError("no fetch_fn configured")


def _write_log(
    log: LogFn | None,
    request_id: str,
    *,
    subject: str,
    message: str,
    secrets: list[str] | None = None,
) -> None:
    if log is None:
        return
    line = f"request_id={request_id} subject={subject or '-'} {message}"
    log(redact(line, secrets or ()))
