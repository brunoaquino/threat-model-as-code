# STRIDE vocabulary used by this gate

Short form. The machine-readable contract is
[`schema/threat-model.schema.json`](../schema/threat-model.schema.json).

| Category | Question the row must answer |
|---|---|
| `spoofing` | Who is the caller, and what happens if they lie? |
| `tampering` | What input can change meaning after auth? |
| `repudiation` | Can we show who asked for what? |
| `information-disclosure` | What secret or personal data leaves the intended path? |
| `denial-of-service` | What bound keeps one caller from pinning the process? |
| `elevation-of-privilege` | Which routes raise privilege above the contract? |

## Severity

| Severity | Gate |
|---|---|
| `high` | Must have `implemented` or `accepted`. `planned` is a fail. |
| `medium` | Recorded. Empty mitigations do not fail CI. |
| `low` | Recorded. Empty mitigations do not fail CI. |

## Mitigation status

| Status | Required fields | Satisfies high? |
|---|---|---|
| `implemented` | `evidence` (path checked when it looks like a file) | yes |
| `accepted` | `rationale` | yes — named residual, not a close |
| `planned` | `summary` | no |

Acceptance is not mitigation in the engineering sense. It is a
written decision to ship the residual. The gate treats it as a
response so the row cannot stay blank.

## What a green catalog does not mean

- It does not mean every STRIDE category is absent.
- It does not mean the evidence still matches the running code
  beyond "the file exists".
- It does not replace `policy-as-code` on the Terraform plan.
- It is not a certification, a pentest, or a claim that we are
  secure.
