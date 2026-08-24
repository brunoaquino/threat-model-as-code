"""Strip secrets and obvious PII from log lines. Not a DLP product."""

from __future__ import annotations

import re
from collections.abc import Sequence

_EMAIL = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
_BEARER = re.compile(r"(?i)\bbearer\s+[A-Za-z0-9._\-+=/]+")


def redact(message: str, secrets: Sequence[str] = ()) -> str:
    redacted = _BEARER.sub("Bearer [REDACTED]", message)
    redacted = _EMAIL.sub("[REDACTED_EMAIL]", redacted)
    for secret in secrets:
        if secret:
            redacted = redacted.replace(secret, "[REDACTED]")
    return redacted
