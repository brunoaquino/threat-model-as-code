# ADR 0001 — Fail the PR when a high STRIDE threat has no response

- Status: Accepted
- Date: 2026-08-24
- Decider: Bruno Carvalho de Aquino

## Context

A threat model that lives in a wiki, or in a slide from last quarter,
is not a control. Reviewers read the handler. They do not read the
STRIDE table. A high spoofing row with an empty mitigations list is
the same as never having the conversation.

`policy-as-code` already fails a Terraform plan that opens S3 or SSH
to the world. That gate sees infrastructure. It does not see a BFF
that trusts `account_id` in the body after a valid token. Those are
different documents. They should fail for the same reason: the pull
request shipped a known hole with no named response.

## Options considered

1. **Trust the review** — cheapest. Fails the first Friday a new
   route is added without a row.
2. **Microsoft Threat Modeling Tool / a drawing** — useful in a
   workshop. Not machine-readable. CI cannot fail a PNG.
3. **YAML catalog in the same repo, checked on the PR** — the
   handler and the threat share a commit. High without
   `implemented` or `accepted` is a failed job.

## Decision

STRIDE threats live in `threat-model/catalog.yaml` next to the sample
BFF. Every pull request runs the checker.

- `high` requires at least one mitigation with status `implemented`
  or `accepted`.
- `implemented` needs `evidence`. If the evidence looks like a path,
  the file must exist.
- `accepted` needs a `rationale`. Silence is not acceptance.
- `planned` does not satisfy `high`. That is a backlog item wearing
  a severity.

Pass fixtures must stay green. Fail fixtures must stay red. If a
fail fixture ever passes, CI fails on purpose — the gate is not a
gate.

A green job means the high rows have a named response. It does not
mean the system is secure.

## Consequences

- Medium and low threats can stay `planned` or empty. The gate is
  not a complete STRIDE score.
- An accepted high is visible. It is not closed.
- Evidence paths are relative to the repository root. A moved file
  turns an `implemented` row red until the catalog moves with it.
- This catalog does not replace SAST, DAST, pentest, or
  `policy-as-code`. Those see different artifacts.
