# Contributing

This repository is a working PR gate, not a comment thread.

## Add a threat

1. Add a row to `threat-model/catalog.yaml` with a STRIDE category and
   a severity.
2. If the severity is `high`, add an `implemented` mitigation with
   `evidence` that points at a file, or an `accepted` mitigation with
   a `rationale`. `planned` does not satisfy high.
3. If you change a gate rule, add a **pass** fixture under
   `fixtures/pass/` and a **fail** fixture under `fixtures/fail/`.
4. Run the same command CI runs:

```bash
./scripts/check-threats.sh
```

`fixtures/pass/` must stay green. `fixtures/fail/` must stay red. If a
fail fixture goes green, the script fails on purpose.

## Review looks for

- A threat a reviewer would miss in a one-line handler change.
- Evidence that is a file in this repo, not a slogan.
- No "we are secure" claim. A green catalog is a named response, not
  a certification.
- English. Short sentences.

## What this repo is not

Do not turn this into a pentest report, a CIS catalogue, or a second
`policy-as-code`. That thesis already has a repository. New families
of application risk get a row and a fixture — or they stay out.
