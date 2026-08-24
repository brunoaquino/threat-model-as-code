"""Bind the token subject to the requested account. Time out the downstream."""

from __future__ import annotations

import json
from dataclasses import dataclass
from typing import Any, Callable, Mapping
from urllib.error import URLError
from urllib.request import Request, urlopen

FetchFn = Callable[[str, float], Mapping[str, Any]]


@dataclass(frozen=True)
class ComposeResult:
    status: int
    body: dict[str, Any]


def default_fetch(url: str, timeout_s: float) -> Mapping[str, Any]:
    request = Request(url, method="GET")
    with urlopen(request, timeout=timeout_s) as response:  # noqa: S310 — lab stub URL
        return json.loads(response.read().decode("utf-8"))


def compose(
    account_id: str,
    subject: str,
    *,
    bases: Mapping[str, str],
    timeout_s: float,
    fetch_fn: FetchFn = default_fetch,
) -> ComposeResult:
    if not account_id:
        return ComposeResult(status=400, body={"error": "missing_account_id"})
    if account_id != subject:
        return ComposeResult(status=403, body={"error": "account_mismatch"})

    try:
        account = fetch_fn(f"{bases['account'].rstrip('/')}/accounts/{account_id}", timeout_s)
        billing = fetch_fn(f"{bases['billing'].rstrip('/')}/bills/{account_id}", timeout_s)
    except TimeoutError:
        return ComposeResult(status=504, body={"error": "downstream_timeout"})
    except URLError as exc:
        reason = getattr(exc, "reason", exc)
        if isinstance(reason, TimeoutError):
            return ComposeResult(status=504, body={"error": "downstream_timeout"})
        return ComposeResult(status=502, body={"error": "downstream_error"})

    return ComposeResult(
        status=200,
        body={
            "account": dict(account),
            "billing": dict(billing),
            "partial": False,
        },
    )
