# Regulation and framework mappings

Mappings live here, outside the core spec, so they can follow changes in law and guidance without a new AEB version. Nothing in this folder is normative for AEB.

One file per framework, in OSCAL JSON (control mapping model), each versioned on its own:

| File | Framework | First topics |
|---|---|---|
| `eu-ai-act.oscal.json` | Regulation (EU) 2024/1689 | Art. 12 record-keeping, Art. 14 human oversight, Art. 19 automatically generated logs |
| `iso-iec-42001.oscal.json` | ISO/IEC 42001:2023 | AI management system controls on logging and monitoring |
| `nist-ai-rmf.oscal.json` | NIST AI RMF 1.0 | Govern, Map, Measure, Manage functions |
| `soc2.oscal.json` | AICPA Trust Services Criteria | change and monitoring criteria |
| `owasp-agentic.oscal.json` | OWASP guidance on agentic AI threats | threats addressed by grants, approvals and custody |

Each mapping states, per requirement, which AEB records and which levels provide evidence, and what is left to the operator.

**Status of every file: version 0.1.0-draft, "unreviewed draft, not legal advice", reviewer empty.** The structure has not been validated against the official OSCAL schema, and several control references (ISO/IEC 42001 Annex A, SOC 2 criteria wording, EU AI Act article wording) could not be checked against the source texts while drafting; each file's remarks say which. A named reviewer signs a version later (see `Governance.md`, Mapping maintainers). Show the status with:

    python3 verifier/aeb_verify.py BUNDLE --mappings

A mapping is evidence for an assessor. It never says that a bundle makes a system compliant.
