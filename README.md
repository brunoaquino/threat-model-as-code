# threat-model-as-code

STRIDE threat model as code. **High threats without a named
mitigation fail CI.**

This repository keeps the catalog in the same tree as a sample BFF.
Threats and mitigations are YAML. A GitHub Action fails the pull
request when a `high` row has no `implemented` or `accepted`
response. Fail fixtures are part of the product: if they go green,
CI is red on purpose.

Author: **Bruno Carvalho de Aquino** — Solutions Architect & Head of Architecture.

This is the application-layer sister of
[`policy-as-code`](https://github.com/brunoaquino/policy-as-code).
That gate denies public S3 and SSH-to-the-world on a Terraform plan.
This gate denies a high STRIDE row with an empty mitigations list.
They are complementary. Neither one is a claim that we are secure.

## Problem

A STRIDE workshop that lives in a slide is not a control. The
handler changes on Thursday. The drawing does not. Reviewers read
the new route. They do not read last quarter's table.

A high spoofing threat with no mitigation is the same as never
having the conversation. The control has to sit on the pull
request, next to the code it describes, before merge.

## Constraints

- The catalog is YAML. Schema:
  [`schema/threat-model.schema.json`](schema/threat-model.schema.json).
- The sample service is in this repository. The model is not a
  link to another repo.
- `high` needs `implemented` (with `evidence`) or `accepted` (with
  `rationale`). `planned` does not satisfy high.
- If `evidence` looks like a path, the file must exist.
- Fail fixtures must stay red. If they pass, the gate is broken.
- A green job means high rows have a named response. It does not
  mean the system is safe.

## How the gate works

```mermaid
flowchart LR
  PR[Pull request] --> YAML[catalog.yaml]
  YAML --> Gate[STRIDE checker]
  Gate -->|high with no response| Fail[CI fails]
  Gate -->|high implemented or accepted| Merge[Merge]
  FailFx[Fail fixtures] -.->|must stay red| Gate
  PassFx[Pass fixtures] -.->|must stay green| Gate
```

| Job | Command | Question it answers |
|---|---|---|
| `unit` | `pytest` | Do the checker and the sample BFF still hold? |
| `pass-fixtures` | checker on `fixtures/pass` | Is a named response still allowed? |
| `fail-fixtures` | checker on each `fixtures/fail`, expect exit 1 | Does an empty high still fail? |
| `catalog` | checker on `threat-model/catalog.yaml` | Does the live model still have a response on every high? |

`fail-fixtures` is the anti-theatre check. Each file under
`fixtures/fail/` must produce at least one deny. If any of them
goes green, the job fails.

Locally:

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"
./scripts/check-threats.sh          # unit + pass + fail + catalog
./scripts/check-threats.sh unit
./scripts/check-threats.sh pass
./scripts/check-threats.sh fail
./scripts/check-threats.sh catalog
```

In another service repo:

```bash
python -m threat_model_as_code threat-model/catalog.yaml --root .
```

## Allow and deny

Short form. The vocabulary lives in [`docs/stride.md`](docs/stride.md).

**Denied (CI red)**

- `high` with an empty `mitigations` list
- `high` whose only status is `planned`
- `accepted` without a `rationale`
- `implemented` without `evidence`
- `implemented` evidence that looks like a path and is not a file
- Unknown STRIDE category, unknown severity, duplicate ids

**Allowed (CI green)**

- `high` + `implemented` with evidence that exists
- `high` + `accepted` with a written rationale
- `medium` / `low` left `planned` or empty

Decision record:
[`docs/adr/0001-fail-pr-on-unmitigated-high.md`](docs/adr/0001-fail-pr-on-unmitigated-high.md).

## The sample service

`src/sample_bff/` is a lab composite handler, not a product.

| Route | Rule |
|---|---|
| `GET /health` | Open. No token. |
| `POST /v1/composite` | Bearer token. `account_id` must equal the token subject. Downstream wait is bounded. |
| anything else | `404` — there is no `/admin`. |

The live catalog maps one row to each STRIDE category against that
handler. `T-007` (no in-process rate limit) is `high` and
**accepted**: the limiter belongs at the edge. The row is there so
the gap stays visible.

The handler tests in `tests/test_service.py` are the evidence that
`implemented` is not a slogan.

## What this gate does not catch

I will not pretend a green badge means the service is safe.

- **Code that does not match the evidence.** The checker confirms
  the file exists. It does not prove the function still does what
  the summary says.
- **Infrastructure.** Public S3 and SSH-to-the-world are
  `policy-as-code`.
- **Runtime abuse the catalog never named.** A new route without a
  row is a review problem until someone adds the row.
- **Pentest, SAST, DAST, dependency scan.** Different artifacts.
- **A complete STRIDE score.** Medium and low can stay open.

The gate is the cheap, early control. It is not the last one.

## What I would not do

- I would not keep the threat model in a Confluence page and link
  it from the README. The handler and the row have to share a
  commit.
- I would not let `planned` satisfy `high`. That trains people to
  write "later" and merge.
- I would not treat `accepted` as closed. It is a named residual.
- I would not claim "we are secure" because CI is green.
- I would not drop forty generic STRIDE rows into the catalog so
  the first real PR trains people to skip the check.

## Layout

```
threat-model/catalog.yaml          live STRIDE catalog
schema/threat-model.schema.json    machine-readable contract
src/sample_bff/                    lab BFF under the catalog
src/threat_model_as_code/          checker
fixtures/pass/                     must stay green
fixtures/fail/                     must stay red
.github/workflows/threat-gate.yml
scripts/check-threats.sh
docs/stride.md
docs/adr/0001-fail-pr-on-unmitigated-high.md
```

## License

Apache License 2.0. See [LICENSE](LICENSE).
