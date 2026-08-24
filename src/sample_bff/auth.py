"""Bearer token check. Missing or unknown token is 401, not a guess."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Mapping


@dataclass(frozen=True)
class AuthResult:
    ok: bool
    subject: str = ""
    status: int = 200
    error: str = ""


def authenticate(
    authorization: str | None,
    tokens: Mapping[str, str],
) -> AuthResult:
    if authorization is None or not authorization.strip():
        return AuthResult(ok=False, status=401, error="missing_token")
    scheme, _, remainder = authorization.partition(" ")
    if scheme.lower() != "bearer" or not remainder.strip():
        return AuthResult(ok=False, status=401, error="malformed_token")
    token = remainder.strip()
    subject = tokens.get(token)
    if subject is None:
        return AuthResult(ok=False, status=401, error="unknown_token")
    return AuthResult(ok=True, subject=subject)
