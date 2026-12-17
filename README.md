# Agent Evidence Bundle (AEB)

A single file (`.aeb`, `application/vnd.aeb+zip`) that holds verifiable evidence of what AI agents did, under whose authority, who approved it, and who has held the record since.

Status: **draft 3 of version 1.0**, a public draft for comment. Not stable: expect changes before 1.0. Comments and proposals go to GitHub Discussions and issues (see `Contributing.md`).

| File | What it is |
|---|---|
| `SPEC.md` | The specification (normative). Section 14 lists its limits; sections 17 and 18 are the optional human sign-off and sample review profiles. |
| `schemas/` | JSON Schemas for the manifest, the seven record types, disclosures and seals |
| `conformance/` | Valid and invalid example bundles with expected results |
| `verifier/` | Reference verifier in Python (stdlib + `cryptography`), its tests, and the generator for the examples |
| `COMPATIBILITY.md` | Versioning and deprecation promises |
| `Governance.md` | How the spec is run, mapping maintainers, path to a foundation |
| `Licenses.md`, `Notices.md`, `Scope.md`, `Contributing.md` | Community Specification process files |
| `mappings/` | Draft regulation mappings in OSCAL, unreviewed (outside the core) |

## Try it

    pip install cryptography
    python3 verifier/aeb_verify.py conformance/valid/03-redacted-resealed-i2-c3.aeb --trust conformance/trust.json --test-vectors --mappings
    python3 -m unittest discover -s verifier

## Licenses

Spec, schemas, mappings and examples: Community Specification License 1.0 (`LICENSE.md`, verbatim). Verifier: Apache-2.0 (`verifier/LICENSE`). Summary in `Licenses.md`.

The conformance bundles are signed with published test keys. The verifier refuses them unless `--test-vectors` is given, and then labels them TEST KEY.
