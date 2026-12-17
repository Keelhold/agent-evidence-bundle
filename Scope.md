# Scope

This Working Group develops the Agent Evidence Bundle (AEB) specification: a portable, verifiable file format for evidence of what AI agents did, under whose authority, who approved it, and who has held the record since. This Scope sets the bounds of each contributor's and licensee's patent commitment under the Community Specification License 1.0.

The Scope includes:

- The container (a ZIP profile and its unzipped directory form), the manifest, and the rules for parts and their criticality.
- The record types (agent, grant, delegation, action, approval, checkpoint, custody), the tombstone form for erased records, their identifiers and their schemas.
- Integrity: hashing, Merkle trees, checkpoints, seals, signatures, timestamps and transparency receipts, including how existing formats (in-toto, DSSE, Sigstore bundles, RFC 3161, RFC 9162, SCITT receipts) are profiled for this use.
- Privacy: selective disclosure of fields, erasure of whole records, and the rules for what can never be removed.
- Embedding of audit records defined by other specifications.
- Conformance levels, verification rules, error codes, the conformance suite and the reference verifier.
- Compatibility, versioning and deprecation rules.

The Scope excludes:

- How agents work, how they are authorized at run time, and live logging or transport protocols.
- Policy languages and query languages.
- Legal requirements, including retention periods. Mappings to laws and frameworks are kept in `mappings/` as non-normative documents outside the specification.

Any changes of Scope are not retroactive.
