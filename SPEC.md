# Agent Evidence Bundle (AEB) Specification, Version 1.0 (Draft 3)

Status: working draft, not yet stable. Published under the Community Specification License 1.0 (see LICENSE.md and Licenses.md).
Date: 2026-12-14 (draft 3: human sign-off and sample review profiles, sections 17 and 18).
Namespace: `https://aeb.invictra.dev/v1/`. These URIs are names; see section 10.1.

## 1. Introduction

An Agent Evidence Bundle (AEB) is a single file that holds the record of what one or more AI agents did, who allowed them to do it, who approved it, and who has held the record since. A reader who receives the file can check, without contacting the producer, that the records are complete as sealed, unchanged since sealing, and signed and timestamped by the parties named.

AEB does not define how agents work, how they should be authorized, or what a regulator requires. It defines a portable container for evidence, so that the same file can be checked by any conforming verifier.

### 1.1 Goals

1. One file, readable for decades with common tools (ZIP, JSON, SHA-256).
2. Verification works the same on the ZIP file and on an unzipped copy.
3. Fields can be withheld, and whole records erased, for privacy without breaking signatures, and every removal is visible and logged.
4. Records about authority (grants, delegations, approvals) and about the record itself (checkpoints, custody) cannot be hidden.
5. Reuse existing building blocks (in-toto, DSSE, Sigstore bundles, RFC 3161, RFC 9162, SD-JWT style disclosures) instead of inventing new cryptography.
6. Fit alongside the IETF drafts on agent audit records, not compete with them (section 15).

### 1.2 Non-goals

AEB v1 does not define a live logging protocol, a query language, a policy language, an authorization protocol, or legal retention periods.

## 2. Conventions and terms

The key words "MUST", "MUST NOT", "REQUIRED", "SHALL", "SHALL NOT", "SHOULD", "SHOULD NOT", "RECOMMENDED", "NOT RECOMMENDED", "MAY", and "OPTIONAL" in this document are to be interpreted as described in BCP 14 (RFC 2119, RFC 8174) when, and only when, they appear in all capitals.

- **Bundle**: a ZIP file or a directory laid out as in section 3.
- **Part**: any file in the bundle that the manifest lists.
- **Record**: one line of a records part; a JSON object.
- **Leaf**: the RFC 9162 leaf hash of one record line.
- **Seal**: a signed in-toto statement that commits to a Merkle root and, for the last seal, to the manifest.
- **Producer**: the party that writes the bundle. **Redactor**: a party that withholds fields and reseals. **Verifier**: software that checks a bundle. **Relying party**: the person or system that acts on the verifier's result.

All JSON is UTF-8 (RFC 8259) without a byte order mark. All times are RFC 3339 in UTC with a trailing `Z` and at most six fractional digits. All digests in this version are SHA-256.

## 3. Container

### 3.1 ZIP profile

A bundle file has the extension `.aeb` and the media type `application/vnd.aeb+zip` (registration with IANA is planned, not yet done). It is a ZIP file with these restrictions:

1. The first entry MUST be named `mimetype`, MUST be stored without compression, and its content MUST be exactly the ASCII bytes `application/vnd.aeb+zip` with no line ending.
2. Entries MUST use compression method 0 (stored) or 8 (deflate). Entries MUST NOT be encrypted.
3. Entry names MUST be relative paths separated by `/`. They MUST NOT start with `/`, contain `\`, contain control characters, or contain an empty, `.` or `..` segment.
4. Entry names MUST be unique. Symbolic links MUST NOT appear.
5. Directory entries MAY appear and are ignored.
6. Every file other than `mimetype`, `manifest.json`, `seals/NNNN.sigstore.json`, `receipts/NNNN.<ext>` and `signoffs/NNNN.json` MUST be listed in the manifest. Seals, receipts and sign-offs are not listed because they are made after the manifest they cover. A verifier MUST reject a bundle that contains an unlisted file.

Verifiers SHOULD apply a size limit to protect themselves from decompression bombs. The reference verifier rejects bundles over 1 GiB uncompressed.

### 3.2 Directory form

A bundle MAY be unzipped into a directory. The directory form holds the same files at the same relative paths, including `mimetype`, and MUST verify with the same result as the ZIP form. ZIP entry order does not exist in the directory form, so the first-entry rule in 3.1 does not apply to it.

### 3.3 Layout

```
mimetype                       required, first entry
manifest.json                  required
records/*.jsonl                one or more records parts
records/disclosures.jsonl      optional, selective disclosures (section 6)
seals/0000.sigstore.json ...   optional, seals (section 7); required from I2
receipts/0000.<ext> ...        optional, transparency receipts for seals (section 7.5)
signoffs/0000.json ...         optional, sign-offs over the records (section 17)
attachments/...                optional, files referenced by digest from records
index/*.sqlite                 optional, rebuildable index (section 9.4)
```

Only the `mimetype`, `manifest.json`, `seals/`, `receipts/` and `signoffs/` names are fixed. Other parts are identified by their role in the manifest, not by their path; the paths above are RECOMMENDED.

## 4. Manifest

`manifest.json` is a JSON object that MUST validate against `schemas/manifest.schema.json`.

| Member | Required | Meaning |
|---|---|---|
| `aeb` | yes | Spec version, `"1.<minor>"`. A verifier for version 1 MUST reject any other major version. |
| `type` | yes | `https://aeb.invictra.dev/v1/manifest` |
| `bundle_id` | yes | UUIDv7 (RFC 9562) naming this bundle. It does not change when the bundle is resealed. |
| `created` | yes | Time the manifest was written. |
| `producer` | no | Name and version of the software that wrote it. |
| `claims` | no | Levels the producer claims: `integrity` (`I1`..`I3`) and `coverage` (`C1`..`C3`). |
| `parts` | yes | List of parts, see 4.1. |
| `merkle` | yes | `alg` (`rfc9162-sha256`), `leaf_count`, `root` (hex) over all record lines, see section 5.3. |

### 4.1 Parts and criticality

Each part entry has `path`, `role` (an HTTPS URI), `media_type`, `critical` (boolean), `digest` (an in-toto DigestSet with at least `sha256`, as lowercase hex) and `size` in bytes.

Roles defined by this version:

| Role URI (under `https://aeb.invictra.dev/v1/part/`) | Content |
|---|---|
| `records` | JSON Lines records, section 5 |
| `disclosures` | JSON Lines disclosures, section 6 |
| `attachment` | any file; records refer to it by digest |
| `index` | optional SQLite index, section 9.4 |

The rule for unknown roles follows the PNG chunk model:

- A verifier that meets a part with an unknown role and `critical: true` MUST reject the bundle ("fail closed").
- A verifier that meets a part with an unknown role and `critical: false` MUST ignore its content but MUST still check its digest and size if the file is present.

For every listed part that is present, the verifier MUST check that the SHA-256 digest and the size match. A missing critical part makes the bundle invalid. A missing ancillary part produces a warning.

Records parts are processed in the order they appear in `parts`. That order defines leaf order.

## 5. Records

### 5.1 Encoding

A records part is JSON Lines: each line is one JSON object, terminated by a single LF (0x0A). Lines MUST NOT be empty and MUST NOT contain CR (0x0D). The file MUST end with LF.

The bytes of each line, without its LF, are the exact bytes that are hashed. AEB does not canonicalize JSON. A producer MUST NOT rewrite a line after it is written; any change to a line changes its leaf and breaks every later check.

### 5.2 Common members

Every record MUST validate against `schemas/common.schema.json#/$defs/record` and against the schema for its type.

| Member | Required | Meaning |
|---|---|---|
| `type` | yes | Versioned HTTPS type URI, for example `https://aeb.invictra.dev/v1/record/action`. |
| `id` | yes | UUIDv7. Unique within the bundle. |
| `time` | yes | When the event happened, as the producer observed it. |
| `_sd` | no | Digests of withheld fields, section 6. |
| `ext` | no | Object for extension members. Keys SHOULD be reverse domain names or URIs. |
| `crit` | no | List of `ext` keys that a verifier MUST understand. A verifier that does not understand all of them MUST reject the bundle. |
| `critical` | no | Only meaningful on records of an unknown type, see 5.5. |
| `salt` | no | At least 128 random bits, base64url. Makes the record's erasure commitment unguessable (6.2). Producers MUST include it in any record that may contain personal data. |

Verifiers MUST ignore members they do not know, other than those named in `crit`. This lets later minor versions add optional members.

### 5.3 Leaves and Merkle root

The leaf for a record line is

```
leaf = SHA-256(0x00 || UTF-8(type) || 0x0A || SHA-256(line))
```

where `type` is the record's `type` member (empty if the line is not a JSON object with a string `type`) and `line` is the line's bytes without the LF. This is an RFC 9162 leaf whose data is the type and the line's digest. Binding the type into the leaf lets an erased record's tombstone prove which type of record it replaced (6.2). The Merkle root over all lines of all records parts, in order, is computed as the Merkle Tree Hash of RFC 9162 section 2.1.1 (interior nodes are `SHA-256(0x01 || left || right)`; the root of an empty list is `SHA-256("")`). `merkle.root` is that root in lowercase hex and `merkle.leaf_count` is the number of lines.

The tree lets a party later prove that one record, or a prefix of records, belongs to a sealed bundle, using standard RFC 9162 inclusion and consistency proofs. Version 1 does not define a file format for such proofs.

### 5.4 The seven core record types

Type URIs are `https://aeb.invictra.dev/v1/record/<name>`. Each has a schema in `schemas/<name>.schema.json`. References to other records use their `id`.

**agent**: an AI agent that acts. Required: `name`, `operator`. Optional: `version`, `model`, `aliases`. Each alias is `{scheme, value}`. Defined schemes:

| scheme | value |
|---|---|
| `a2a-card` | URL of the agent's A2A agent card |
| `mcp-registry` | server name in an MCP registry |
| `spiffe` | SPIFFE ID |
| `wimse` | WIMSE workload identifier |
| `otel-agent-id` | the agent id used in OpenTelemetry GenAI telemetry |
| `did` | a W3C Decentralized Identifier, for example did:web |

Other schemes MUST be HTTPS URIs.

**grant**: authority given to an agent. Required: `agent`, `grantor` (a party), `scope` (non-empty list of strings). Optional: `not_before`, `expires`, `policy_digest`. A scope string is either an action kind (`email.send`), a prefix ending in `.*` (`email.*`), or `*`.

**delegation**: an agent passes part of a grant to another agent. Required: `from`, `to` (agent ids), `grant`, `scope`. Each scope entry SHOULD be covered by the grant's scope; C3 requires it.

**action**: something an agent did or tried. Required: `agent`, `kind`, `outcome` (`success`, `failure`, `denied`, `pending`). Optional: `grant`, `approval_required`, `parent` (the action that caused this one), `target`, `input_digest`, `output_digest`, `trace_id` and `span_id` (W3C Trace Context, to join with OpenTelemetry traces), and `evidence` (section 5.6). Inputs and outputs SHOULD be recorded by digest; the content MAY be added as attachments.

**approval**: a human or other party decided on an action. Required: `action`, `approver` (a party), `decision` (`approved` or `rejected`). Optional: `reason`. The approver MAY be pseudonymous: set `approver.pseudonymous` to `true` and use a stable pseudonym as `approver.id`. The mapping from pseudonym to person is kept outside the bundle.

**checkpoint**: commits, inside the record stream, to all records before it. Required: `leaf_count`, `merkle_root`. `leaf_count` MUST NOT exceed the checkpoint's own position (it may only cover earlier lines) and `merkle_root` MUST equal the root of the first `leaf_count` leaves. Checkpoints let a producer show progress at regular intervals and make truncation of earlier records detectable even before the bundle is sealed.

**custody**: who created, sealed, moved, redacted, erased or exported the bundle. Required: `actor` (a party), `event` (`created`, `appended`, `sealed`, `transferred`, `redacted`, `erased`, `exported`). Optional: `to` (for transfers), `redacted` (list of withheld field digests), `erased`, `legal_basis` and `request_id` (for erasures, 6.2), `note`. Every bundle MUST contain at least one custody record with `event: "created"`.

A **party** is `{id, kind, pseudonymous?}` where `kind` is `human`, `organization`, `agent` or `service`.

### 5.5 Unknown record types

A record whose `type` the verifier does not know is part of the Merkle tree like any other line. If it has `"critical": true` the verifier MUST reject the bundle. Otherwise the verifier MUST ignore it. Extension types MUST NOT use the `https://aeb.invictra.dev/` namespace.

### 5.6 Embedded audit records

An action MAY carry, in `evidence`, references to audit records in other formats that describe the same event. Each entry has `digest` (DigestSet), optional `media_type` and optional `predicate_type`. Each digest MUST match a part with the `attachment` role. If `predicate_type` is given, the attachment MUST be a DSSE envelope whose in-toto statement has that `predicateType`. A verifier checks these two things only; checking the embedded record's own rules is the job of a verifier for that format.

The main use is the agent audit record of draft-gilda-audit-agent-audit-record (predicate type `https://probityai.github.io/agent-evidence-vectors/predicate/v1/agent-audit-record`). An AEB action does not try to re-express such a record. It points to it, and the AEB grant, delegation and approval records add what that format leaves out (section 15.2).

## 6. Selective disclosure and redaction

A producer that may later need to withhold a field (for example an email address in `target`) writes the field as a disclosure instead of a plain member, in the style of SD-JWT:

1. Pick a salt of at least 128 bits of randomness, encoded as base64url (at least 22 characters).
2. Form the JSON array `[salt, name, value]`, encode it as UTF-8 and then base64url without padding. That string is the disclosure.
3. Compute `base64url(SHA-256(ASCII bytes of the disclosure))` and add it to the record's `_sd` array.
4. Write `{"record": <record id>, "disclosure": <string>}` as a line in the disclosures part.

The record line therefore contains only the digest, and its leaf does not depend on whether the disclosure is present.

To redact a field, a redactor removes its disclosure line, appends a custody record with `event: "redacted"` that lists the removed digests in `redacted`, updates the manifest, and adds a new seal (section 7). No record line changes. Earlier seals still verify because they cover a prefix of the same lines.

A verifier MUST check:

1. Each disclosure line validates against `schemas/disclosure.schema.json`, decodes to a three-element array with a string salt of at least 22 characters and a string name, and its digest appears in the `_sd` of the record it names. Each disclosure appears once.
2. The disclosed name is not a member that the record's type requires, is not already a plain member of the record, and is not `_sd`, `crit` or `ext`.
3. Every `_sd` digest is either disclosed or listed in the `redacted` member of some custody record. A withheld field with no custody log makes the bundle invalid.

### 6.1 What can never be removed

- Record lines can never be deleted. A record may only be erased by replacing it with a tombstone (6.2); the Merkle root, the checkpoints and the seals all fail if a line is deleted.
- `approval`, `checkpoint`, `custody`, `grant` and `delegation` records can never be erased.
- `approval`, `checkpoint` and `custody` records MUST NOT have an `_sd` member. An approver may be pseudonymous (5.4), but the approval itself, its decision, and the action it refers to stay visible.
- Required members of any type cannot be withheld. In particular a grant's `scope`, `agent` and `grantor`, and an action's `agent`, `kind` and `outcome`, always stay visible.

Decoy digests (digests with no real field, as SD-JWT allows) are not allowed in version 1, because they cannot be told apart from unlogged redactions.

### 6.2 Erasure of whole records (tombstones)

When a whole record must go, for example to honor a request under GDPR Article 17, the eraser replaces its line with a tombstone line:

```json
{"tombstone":{"type":"https://aeb.invictra.dev/v1/record/action","commitment":"<hex SHA-256 of the removed line>","erasure":"<id of the custody record>"}}
```

and appends a custody record with `event: "erased"`, `erased` (list of commitments), `legal_basis` (for example `GDPR Art. 17`) and `request_id`. It also removes any disclosures of the erased record, updates the manifest and adds a new seal.

The tombstone's leaf is computed from its `type` and `commitment` with the formula in 5.3, so it equals the removed record's leaf. The Merkle root, the checkpoints and every earlier seal still verify. Because the removed line carried a `salt` (5.2), the commitment cannot be used to confirm a guess of the removed content.

A verifier MUST check, and MUST reject the bundle if any check fails:

1. The tombstone validates against `schemas/tombstone.schema.json`.
2. Its `type` is not approval, checkpoint, custody, grant or delegation (error `E_PROTECTED`).
3. The custody record named by `erasure` exists, has `event: "erased"`, lists the commitment, and gives `legal_basis` and `request_id` (error `E_TOMBSTONE`).
4. The bundle has at least one seal, so that the erasure entry is signed (error `E_TOMBSTONE`). For I2, the seal that covers the erasure entry must verify like any other.

A valid tombstone never makes a bundle invalid. The verifier reports how many records were removed under erasure, with the legal basis and request id of each. Coverage is computed over the records that remain.

## 7. Seals

### 7.1 Seal statement

A seal is an in-toto Statement v1 that MUST validate against `schemas/seal-statement.schema.json`:

- `predicateType`: `https://aeb.invictra.dev/v1/predicate/seal`
- `subject`: at least `{"name": "manifest.json", "digest": {"sha256": <hex of manifest.json bytes>}}`
- `predicate`: `bundle_id`, `sequence` (0, 1, 2 ...), `leaf_count`, `merkle_root`, `previous` (hex SHA-256 of the bytes of the previous seal file, or `null` for sequence 0), optional `sealed_by` (a party).

### 7.2 Envelope and packaging

The statement is serialized as JSON and signed with DSSE (payload type `application/vnd.in-toto+json`, signature over the DSSE pre-authentication encoding). The DSSE envelope is placed in a Sigstore bundle v0.3 (`mediaType` `application/vnd.dev.sigstore.bundle.v0.3+json`) and stored as `seals/NNNN.sigstore.json`, with NNNN the four-digit sequence number. The Sigstore bundle MUST validate against `schemas/sigstore-bundle.schema.json`, which is the subset of the Sigstore bundle format that AEB uses.

Two kinds of signing identity are allowed:

- **Plain keys**: `verificationMaterial.publicKey.hint` names a key that the relying party already trusts.
- **Keyless**: `verificationMaterial.certificate.rawBytes` holds a short-lived signing certificate, for example from Sigstore Fulcio, and `tlogEntries` MAY hold Rekor entries.

Ed25519 and ECDSA P-256 with SHA-256 MUST be supported by verifiers. Others MAY be.

### 7.3 Rules for a sequence of seals

1. Seal files MUST be numbered from 0000 without gaps.
2. Each seal's `bundle_id` MUST equal the manifest's, its `sequence` MUST equal its number, and `previous` MUST link to the previous seal file.
3. Each seal's `merkle_root` MUST equal the root of the first `leaf_count` leaves of the current bundle. So a later seal can only add records, never change or remove earlier ones.
4. The last seal MUST cover all leaves and MUST name the current `manifest.json` digest in its subject. Earlier seals' manifest subjects are not checked, because the manifest changes when records or disclosures change.

### 7.4 Timestamps

From integrity level I2, the last seal MUST carry at least one RFC 3161 timestamp token in `verificationMaterial.timestampVerificationData.rfc3161Timestamps`. As in Sigstore, the token's message imprint is the SHA-256 of the DSSE signature bytes. The verifier MUST check the imprint, the token's CMS signature, and that the timestamp authority's certificate is trusted.

### 7.5 Transparency receipts (I3)

I3 is defined by what a receipt must prove, not by one format. A transparency receipt for seal N is stored as `receipts/NNNN.<ext>`, where NNNN is the seal's number and `<ext>` names the format. To count toward I3, a receipt MUST let the verifier establish all of these:

1. **Service**: the receipt was issued by a transparency service whose key the relying party trusts.
2. **Binding**: the entry it covers commits to the seal's DSSE envelope (its digest, or the signature bytes as for RFC 3161).
3. **Inclusion**: the entry is included in the service's append-only log, with a log position and a log root signed by the service.
4. **Time**: the service states when it registered the entry.
5. **Consistency**: a later receipt or checkpoint from the same service can prove that the log only grew since this one.

**Provisional format.** The expected concrete format is a COSE Receipt (RFC 9942) from a SCITT Transparency Service (RFC 9943), with extension `.scitt.cose`, over a signed statement that binds the seal. This format is provisional until the SCITT agent profiles settle (section 15); its details may change in a minor version without the usual deprecation period.

A verifier that does not support a receipt's format MUST report the receipt as unverified and MUST NOT count it toward I3. A receipt for a seal number that does not exist makes the bundle invalid (`E_RECEIPT`). The reference verifier supports no receipt format yet, so it reports every receipt as "I3 unverified". If a bundle claims I3 and has a receipt for its last seal, the verifier reports I2 with a warning instead of failing the claim; if a relying party requires I3, the check fails.

## 8. Conformance levels

AEB has two independent tracks. A bundle reaches the highest level on each track whose rules all pass. A verifier reports both.

### 8.1 Integrity

| Level | Requirements |
|---|---|
| I1 hashed | Sections 3 to 6 pass: container, manifest, digests, Merkle root, checkpoints, disclosures, custody. |
| I2 signed and timestamped | I1, plus at least one seal; every seal's signature verifies with a key or certificate the relying party trusts; the last seal has a valid RFC 3161 timestamp from a trusted authority. |
| I3 transparent | I2, plus a transparency receipt for the last seal that proves all five points of 7.5 to the verifier. |

A seal that is present but whose key is not trusted does not make the bundle invalid; it just does not count toward I2. A seal whose key is trusted but whose signature does not verify makes the bundle invalid.

### 8.2 Coverage

| Level | Requirements |
|---|---|
| C1 actions | At least one action. Every action names an agent that has an agent record. |
| C2 authority | C1, plus every action names a grant; the grant's scope covers the action's kind; the action's time is within the grant's `not_before` and `expires`; the acting agent is the grant's agent or is reached from it through delegations under that grant that cover the kind; every action with `approval_required: true` has an approval record with `decision: "approved"`, unless the action's outcome is `denied`, in which case an approval record with any decision is enough (a rejection never covers an action that went ahead). |
| C3 full | C2, plus every action has `input_digest` and `output_digest`; at least one checkpoint; every delegation's scope is covered by its grant's scope. |

Coverage says what the bundle records, not whether the recorded behavior was right. An action with outcome `denied` whose approval was rejected still counts as covered: the bundle honestly records that approval was asked, refused and the action denied.

### 8.3 Claims and requirements

If the manifest claims a level the bundle does not reach, the verifier MUST report the bundle as invalid (error `E_CLAIM`). Claims are written by the producer and are not a substitute for the relying party's own policy: a relying party SHOULD state the minimum levels it accepts (the reference verifier's `--require` option), because anyone who can write a bundle can also lower its claims.

## 9. Verification

### 9.1 Order of checks

A verifier MUST perform these checks. It SHOULD report every failure it finds rather than stop at the first.

1. Container rules (3.1 or 3.2).
2. Manifest version and schema (4).
3. Part digests, sizes, unknown and missing parts, unlisted files (4.1, 3.1).
4. Record encoding, leaves and Merkle root (5.1, 5.3).
5. Record schemas, unique ids, `crit`, unknown types (5.2, 5.5).
6. Disclosures and redaction log (6).
7. Tombstones (6.2), embedded audit record references (5.6), checkpoints (5.4) and presence of a `created` custody record.
8. Seals, signatures, timestamps, receipts (7) and test keys (9.3).
9. Sign-offs (17), if any.
10. Coverage (8.2) and claims (8.3).

### 9.2 Error codes

The reference verifier uses these codes. Other verifiers SHOULD use them in machine-readable output.

| Code | Meaning |
|---|---|
| E_ZIP | not a ZIP, bad compression, encryption, duplicate entry, too large |
| E_MIMETYPE | `mimetype` missing, wrong, or not the first stored entry |
| E_PATH | unsafe path or symbolic link |
| E_MANIFEST | manifest missing, not JSON, or fails its schema |
| E_VERSION | unsupported major version |
| E_PART_MISSING | critical part listed but absent |
| E_PART_DIGEST | part digest or size mismatch |
| E_UNLISTED | file present but not listed |
| E_CRITICAL_PART | unknown critical part role |
| E_RECORD | record line malformed or fails its schema |
| E_CRITICAL_RECORD | unknown critical record type, or unsupported `crit` extension |
| E_DUP_ID | two records share an id |
| E_MERKLE | Merkle root or leaf count mismatch |
| E_CHECKPOINT | checkpoint does not match earlier records |
| E_DISCLOSURE | disclosure malformed, repeated, or matching no `_sd` digest |
| E_PROTECTED | attempt to withhold something section 6.1 protects |
| E_REDACTION_UNLOGGED | withheld field with no custody log |
| E_CUSTODY_MISSING | no `created` custody record |
| E_SEAL | seal malformed, out of sequence, or not matching the records or manifest |
| E_SIGNATURE | signature fails with a trusted key |
| E_TIMESTAMP | timestamp token malformed, over the wrong data, or badly signed |
| E_TOMBSTONE | tombstone malformed, not logged in custody, missing legal basis or request id, or not sealed |
| E_EVIDENCE_REF | an action's `evidence` does not match an attachment or its predicate type |
| E_RECEIPT | a receipt names a seal that does not exist |
| E_TEST_KEY | signed or timestamped with a published test key, without test-vector mode (9.3) |
| E_SIGNOFF | sign-off malformed, misnumbered, not matching the bundle's records, or not in its signed batch |
| E_SIGNOFF_KEY | sign-off, policy, revocation or sample review signed by a key that is not trusted, or by a reviewer who is not the named approver |
| E_SIGNOFF_MACHINE | a machine key signed an approval or sample review that needs a human reviewer |
| E_POLICY | policy sign-off without its policy, policy not signed by an owner reviewer, or not signed by the key the policy delegates to |
| E_POLICY_EXPIRED | sealed outside the policy's `not_before` and `expires` |
| E_POLICY_REVOKED | sealed at or after the policy's revocation |
| E_POLICY_SCOPE | sealed under a policy that does not cover it (classes, risk, subject, or an opinion) |
| E_SAMPLE | sample review whose sample is not the one its seed picks, or whose results do not match the sample |
| E_SAMPLE_SEED | sample review whose seed is not the named log's head for that day |
| E_CLAIM | a claimed level is not reached |
| E_REQUIRE | a level the relying party required is not reached |

### 9.3 Test keys and trust roots

The conformance suite is signed with published test keys, as RFC test vectors are. Anyone can sign with them, so they prove nothing. A verifier MUST refuse (error `E_TEST_KEY`) any bundle whose seal signature or timestamp verifies with a published test key, wherever that key appears in its trust configuration, unless the verifier was explicitly put in test-vector mode (`--test-vectors` in the reference verifier). In test-vector mode it MUST say clearly, in its output, that the bundle is signed with a test key. The reference verifier detects test keys by trying the built-in list of test public keys against every signature, so a bundle cannot hide them behind an unknown key hint.

The trust file has two sections. `production` holds the relying party's own keys, pinned certificates and timestamp authority certificates (and, once the verifier supports it, the Sigstore public-good trust root), and for the sign-off profile its trusted human reviewers and the policy revocations it knows of (17.2, 17.4). `test` holds the published test keys and is read only in test-vector mode. The reviewer test keys are on the built-in test key list too.

### 9.4 Optional SQLite index

A producer MAY include a SQLite database with the `index` role to speed up queries. It MUST be marked `critical: false`, MUST be derivable entirely from the records parts, and verifiers MUST NOT use it as evidence. A verifier MAY rebuild it and compare.

## 10. Identifiers

### 10.1 Identifier persistence

Type, role and predicate URIs under `https://aeb.invictra.dev/v1/` are names, in the way W3C namespace URIs are names. They are compared as exact strings. Verifiers MUST NOT dereference them, and nothing in verification depends on what, if anything, is served at them. A published URI stays valid with the same meaning forever, including after governance moves to a foundation and if the domain changes hands; a new home does not get new URIs. The schemas MAY be served at their `$id` URIs as a convenience, but the copies in this repository are authoritative for each version.

### 10.2 Other identifiers

- Type URIs are HTTPS URIs on one permanent domain and include the major version (`/v1/`). A type URI, once published, never changes meaning. New major versions use a new path.
- Record ids and bundle ids are UUIDv7, so ids sort roughly by creation time. Ids MUST be unique within a bundle and SHOULD be globally unique.
- Content is named by digest (in-toto DigestSet).
- Agents are named by their record id inside the bundle and by aliases (5.4) outside it.

## 11. Regulation mappings

Draft mapping files exist in `mappings/` for the EU AI Act, ISO/IEC 42001, NIST AI RMF, SOC 2 and the OWASP Top 10 for Agentic Applications. Each is marked "unreviewed draft, not legal advice" with an empty reviewer field, and the reference verifier prints that status with `--mappings`.

Mappings from AEB fields and levels to regulatory and framework requirements (EU AI Act Articles 12, 14 and 19; ISO/IEC 42001; NIST AI RMF; SOC 2; OWASP guidance on agentic AI) are not part of this specification. They will be published as separate, versioned OSCAL files under `mappings/`, so they can change as the regulations and guidance change without a new AEB version. Meeting an AEB level is evidence that can support a compliance claim; it is not compliance by itself. See `mappings/README.md`.

When ISO/IEC 24970 (AI system logging) is published, a later minor version will add a mapping and, where needed, optional members to align with it.

## 12. Security considerations

- **Trust comes from outside the bundle.** A bundle can name any key. Only keys, certificates and timestamp authorities the relying party already trusts count toward I2. The trust file used by the reference verifier is the relying party's decision.
- **Producer honesty.** AEB proves that records were not changed after sealing and who sealed them. It cannot prove that the producer recorded every event or recorded it truthfully. Frequent checkpoints, early sealing, timestamps and transparency receipts narrow the window in which a dishonest producer can rewrite history, but do not close it.
- **Times in records** are claims by the producer. Only RFC 3161 times and transparency receipts are independent.
- **Keyless signing** depends on the Sigstore trust root and on checking the certificate's identity against what the relying party expects.
- **Parsing.** Bundles come from outside. Verifiers must treat every byte as untrusted: enforce the path rules, size limits, and strict JSON parsing.
- **Hash agility.** Version 1 uses SHA-256 only. DigestSets and the `alg` member leave room for other algorithms in a later version.

## 13. Privacy considerations

- Record only digests of inputs and outputs when the content is sensitive, and add the content as attachments only when needed.
- Put any field that may need to be withheld later into a disclosure from the start. Fields written as plain members cannot be withheld without breaking the seals.
- Salts MUST come from a cryptographically secure random source. A guessable salt lets anyone confirm a guessed value from its digest.
- Pseudonymous approvers protect the approver's name from bundle readers, not from the party holding the pseudonym mapping.
- Redaction removes a disclosure from one copy of a bundle. Copies made before the redaction still contain it.

## 14. Limits of this version

These are known gaps. They are stated here so that no one relies on AEB for something it does not do.

1. **Completeness is not provable.** A producer that never writes a record leaves no trace. Coverage levels check that recorded actions are linked to recorded authority; they do not detect unrecorded actions.
2. **Erasure depends on the salt.** A tombstone hides an erased record only if the record carried a random `salt` when it was written. For a record written without one, a party who can guess the whole line can confirm the guess from the commitment. Copies of the bundle made before the erasure still contain the record.
3. **I3 has no concrete format yet.** Section 7.5 defines what a receipt must prove; the COSE receipt format is provisional, and the reference verifier reports every receipt as "I3 unverified".
4. **Keyless signing is not fully checked by the reference verifier.** It accepts a certificate only if its SHA-256 fingerprint is pinned in the trust file. It does not validate the Fulcio chain, the certificate identity, the certificate's validity at the timestamp time, or Rekor entries. Use sigstore tooling for that.
5. **RFC 3161 checking is partial.** The reference verifier checks the imprint, the message digest attribute, the CMS signature and a pinned TSA certificate. It does not check certificate chains, revocation, the ESSCertIDv2 attribute, the extended key usage, or the policy OID. The conformance timestamps come from a test authority and omit ESSCertIDv2.
6. **No inclusion or consistency proof format.** The Merkle tree supports RFC 9162 proofs, but v1 does not define a file to carry one, except the inclusion path of a batch sign-off item (17.3).
7. **Times inside records are not checked against each other** (for example an approval may carry an earlier time than its action). Only grant windows are checked.
8. **Scope strings have no shared vocabulary.** `email.send` means what the producer and grantor agreed it means. Matching is literal or by `.*` prefix.
9. **One signature per seal is enough.** Multi-party seals (for example operator and auditor both signing) are possible in DSSE but have no rules yet. A human's signature is added with a sign-off (17), not a second seal signature.
10. **Large bundles.** The reference verifier reads all parts into memory and recomputes trees naively. It is meant to be correct and readable, not fast.
11. **Embedded audit records are checked only for digest and predicate type** (5.6). Their own rules need a verifier for their format.
12. **No converter yet** from draft-gilda agent audit records to AEB records. The field mapping is in 15.2; a converter will follow once that draft publishes official test vectors.
13. **Regulation mappings are unreviewed drafts** (section 11). Several control references in them could not be checked against the source texts.
14. **Sign-off and policy times are claims.** The `time` in a sign-off, which decides whether a policy had expired or was revoked, is written by the signer. A machine key that can sign under a policy can also backdate a seal to before a revocation. Revoking the policy and retiring its delegate key together closes this; a timestamp over sign-offs is open work.
15. **A sample review cannot prove its population is complete.** It proves the sample was not chosen by hand from the population it lists. A relying party that wants to know no policy-sealed bundle was left out must compare the population with the bundles it holds or with the proof log entries for the period.
16. **Revocations reach a verifier only through the trust file.** A verifier that was not given a revocation accepts sign-offs under the revoked policy.

## 15. Relation to other work

AEB packages and seals evidence. The IETF drafts below define record formats and transparency profiles for AI agent activity. AEB aims to carry and reference their records, not to replace them. All three are individual submissions and still changing; this section reflects the versions named, each read in full for this draft.

| Draft | Version read | Envelope | Scope |
|---|---|---|---|
| draft-gilda-audit-agent-audit-record, "An Audit Record Format for AI Agent Authorization Decisions" (S. Gilda) | -04, 19 Nov 2026, Standards Track | in-toto Statement v1 in DSSE, JCS canonical | one record per authorization decision and its observed effect |
| draft-emirdag-scitt-ai-agent-execution, "AI Agent Execution Profile of SCITT" (P. Emirdag, D. Feichtinger) | -01, 12 Oct 2026, Informational | COSE_Sign1 (ES256) on a SCITT Transparency Service | one AgentInteractionRecord per material action, hash chained per agent |
| draft-thaha-scitt-agent-execution-evidence, "Agent Execution Evidence: A SCITT Profile for Verifiable Records of AI Agent Runs" (S. Thaha, S. Shamsudeen) | -04, 13 Dec 2026, Standards Track | COSE_Sign1, deterministic CBOR | eleven signed statement types, execution receipts chained per agent, epochs |

### 15.1 Alignment of the seven record types

"Gap" means the draft has no matching structure.

| AEB record | draft-gilda -04 | draft-emirdag -01 | draft-thaha -04 |
|---|---|---|---|
| agent | `agent` member: `id` (WIMSE identifier), `credentialDigest`, `authentication`, `signers`. No name, operator or version. | AIR fields `agent_id`, `agent_version`, `agent_did`, `agent_workload_id` (SPIFFE), `operator_id`. Close match; AEB carries the DID, SPIFFE and WIMSE ids as aliases. | Agent Credential (type 1) and Agent Registration (type 9): `agent_id`, `logical_agent_id` (did:web), `runtime_identities`, `responsible_entity`, `harness`, `model_binding`. Richer than AEB; AEB lacks model binding and harness. |
| grant | `delegation.authorityDigest` with `subject` and `subjectKind`. Authority by digest only; no scope list. | `auth_context` (`token_type`, `scopes`, `audience`, `expires_at_ms`), `principal_id`, `policy_refs`. Close match to AEB `scope` and `expires`. | `principal.delegation_ref` (`token_digest`, `status`); Policy Pack (type 2). No scope list in the record. |
| delegation | `delegation` object, one hop only; `rootDigest` binds the chain root. AEB allows chains. | `delegation_chain`: ordered references to Verifiable Credentials. | `delegated_from` (parent task), `actor_chain` (attribution, not authority), `subagents` in the credential. |
| action | The record as a whole: `decision` (`action`, `requestDigest`, `reported`), `resource`, `effect.observed`. Finer-grained than AEB; AEB embeds it (5.6). | The AgentInteractionRecord itself: `action_type`, `input_hash`, `outcome_hash`, `outcome_state`, `tool_calls`, `parent_record_id`, `trace_id`. Close match. | Execution Receipt (type 5): `record_type` (tool_call, egress, ...), `decision`, `request_digest`, `response_digest`, `target`, `parent_seq`. Close match. |
| approval | `oversight.act` (`observation`, `check`, `decision`, `release`) with optional `recordDigest`. No approver and no approve or reject value. Gap for approver identity. | Gap. Nearest: `intent_attestation`, `outcome_state` `pending_confirmation`. | `decision` = confirm on a tool_call receipt, paired with an outcome receipt through `confirm_seq`. No approver identity (the draft lists this as open). |
| checkpoint | Gap. `sequence.seq` orders records; `effect.interval` chains writes inside one record. | Gap as a record. `chain_hash` and `sequence_number` give per-agent order; Evidence Receipts are issued per record. | Execution Epoch (type 6): `epoch_root` is the RFC 9162 Merkle Tree Hash over record hashes. Same tree hash as AEB, over different leaves. |
| custody | Retention entry (unsigned): `envelopeDigest`, `received`, `anchors`. Partial. | Evidence Custodian role (the Transparency Service); `redaction_receipts` (`field_path`, `original_hash`, `policy_id`, `timestamp_ms`). AEB `redacted` custody entries serve the same purpose. | Gap. Revocation (type 8) covers status changes of statements, not custody. Statements on the log cannot be removed, so there is no erasure. |

What AEB adds across all three: approver identity (pseudonymous allowed), erasure with a logged legal basis, a single portable file that verifies offline, and coverage levels that check actions against recorded authority.

### 15.2 draft-gilda agent audit records

AEB does not compete with this format. Where a producer already emits agent audit records, it SHOULD embed each one as an attachment referenced from the matching AEB action (5.6), and add the AEB grant, delegation, approval and custody records that the audit record does not carry. An AEB verifier then checks that the attachment is present and has the right predicate type; a verifier for draft-gilda checks the record itself.

For producers that want AEB records derived from audit records, the mapping is:

| draft-gilda -04 member | AEB |
|---|---|
| `recordId` | kept in the embedded record; the AEB action's `evidence` digest points to it |
| `agent.id` (WIMSE identifier) | agent record alias with scheme `wimse` |
| `delegation.subject`, `delegation.subjectKind` | grant `grantor.id`; `user` becomes `human`, `system` becomes `service` |
| `delegation.authorityDigest` | grant `policy_digest` |
| `decision.action` | action `kind` |
| `resource.id` | action `target` |
| `decision.requestDigest` | action `input_digest` |
| `decision.reported` and `effect.observed` | action `outcome`: observed `occurred` gives `success`; `reported` `deny` with observed `none` gives `denied`; observed `unknown` gives `pending` |
| `decision.reportedAt` | action `time` |
| `oversight` | no AEB approval is derived, because the audit record does not say who decided or what was decided; the approval must come from the oversight system |
| all other members | kept only in the embedded record |

The reverse direction (AEB action to an audit record) is not defined. The audit record needs facts that only the decision point has, such as `evaluation`, `posture` and `fieldEvidence`, and a converter would have to invent them.

### 15.3 SCITT profiles

AEB I3 relies on SCITT (RFC 9943) receipts. Both SCITT drafts above register each record on a transparency service; AEB instead seals a bundle and registers the seal. The two fit together: a producer can register per-record statements under either profile and also seal an AEB bundle that references them as attachments (5.6, with `media_type` and no `predicate_type`). Their redaction receipts (emirdag) and AEB `redacted` custody records serve the same purpose; a field-level mapping is open work.

### 15.4 Other work

| Work | How AEB relates |
|---|---|
| in-toto Attestation Framework, DSSE, Sigstore bundle v0.3 | Used as is for seals. |
| RFC 9162 | Merkle tree hashing for leaves and roots. |
| RFC 3161 | Timestamps, required from I2. |
| SD-JWT (IETF OAuth working group) | Disclosure format reused, outside JWTs. |
| OpenTelemetry GenAI semantic conventions | `trace_id`, `span_id` and the `otel-agent-id` alias join AEB records with traces. |
| ISO/IEC 24970 (in development) | Mapping planned on publication. |

## 16. References

- RFC 2119, RFC 8174: requirement key words.
- RFC 3161: Time-Stamp Protocol.
- RFC 3339: Date and time on the Internet.
- RFC 4648: Base16, base32 and base64 encodings (base64url without padding).
- RFC 5652: Cryptographic Message Syntax.
- RFC 8259: JSON.
- RFC 9162: Certificate Transparency version 2.0 (section 2.1 Merkle trees).
- RFC 9562: UUIDs, including version 7.
- in-toto Attestation Framework, Statement v1: https://github.com/in-toto/attestation
- DSSE: https://github.com/secure-systems-lab/dsse
- Sigstore bundle format: https://github.com/sigstore/protobuf-specs
- SD-JWT: IETF OAuth working group, "Selective Disclosure for JWTs".
- RFC 9942: COSE Receipts. RFC 9943: An Architecture for Trustworthy and Transparent Digital Supply Chains (SCITT).
- draft-gilda-audit-agent-audit-record: https://datatracker.ietf.org/doc/draft-gilda-audit-agent-audit-record/
- draft-emirdag-scitt-ai-agent-execution: https://datatracker.ietf.org/doc/draft-emirdag-scitt-ai-agent-execution/
- draft-thaha-scitt-agent-execution-evidence (-04): https://datatracker.ietf.org/doc/draft-thaha-scitt-agent-execution-evidence/
- GDPR, Regulation (EU) 2016/679, Article 17.
- JSON Lines: https://jsonlines.org/
- JSON Schema 2020-12: https://json-schema.org/

## 17. Human sign-off profile (optional)

Seals (7) are made by the producer's machine key as records are written: machine evidence stays machine-made. A sign-off is a separate signed statement by which a person, or a machine under a policy a person signed, approves what the bundle shows. One sign-off covers every record in the bundle: it signs the Merkle root (5.3), so any later change to any covered record breaks it. A sign-off never changes a record line. A verifier that does not implement this profile rejects a bundle with sign-offs as `E_UNLISTED` (3.1), so it fails closed rather than report a bundle as checked when its sign-off was not.

### 17.1 Sign-off files and the approval statement

Each sign-off is a file `signoffs/NNNN.json`, numbered from 0000 without gaps. It is a JSON object with `dsseEnvelope` (a DSSE envelope as in 7.2, payload type `application/vnd.in-toto+json`) and `publicKey.hint` (the key that signed it). It MUST validate against `schemas/signoff.schema.json#/$defs/signed`. The envelope's payload is an in-toto Statement v1 with predicate type `https://aeb.invictra.dev/v1/predicate/approval`; the predicate MUST validate against `#/$defs/approval`.

The predicate has `scope`, `approver` (a party), `decision` (`approved` or `rejected`), `time` and `root`. With `"scope": "bundle"` the predicate itself is the **item**: it also holds `bundle_id`, `leaf_count` and `conclusion`, and `root` is the bundle's Merkle root over its first `leaf_count` leaves.

```json
{"scope": "bundle", "bundle_id": "01938a00-...", "leaf_count": 9, "root": "a1d0d658...",
 "conclusion": "Ready, with two fixes before go-live.",
 "approver": {"id": "reviewer:owner", "kind": "human"}, "decision": "approved", "time": "2026-12-01T10:55:00Z"}
```

An item (`#/$defs/item`) has `bundle_id`, `leaf_count`, `root`, `conclusion` (the conclusion of the report the bundle backs, in one or two sentences) and optionally `opinion`, `policy`, `classes`, `risk` and `subject` (17.4).

**Opinion.** `opinion` is the reviewer's own text: `text`, `written_by` (a party), `method` (`typed` or `voice-transcribed`), optional `audio` (the DigestSet of the voice note the text was transcribed from) and optional `label` (for example "transcribed from voice, reviewed by the owner"). `written_by` MUST be a human. Software may suggest headings, but the text is the person's; the record says who wrote it.

The verifier MUST check, for every sign-off: the file and statement validate; the signature verifies with the hinted key (17.2); `bundle_id` equals the manifest's; `leaf_count` does not exceed the number of leaves and `root` equals the root of the first `leaf_count` leaves. Otherwise the bundle is invalid (`E_SIGNOFF`). Records appended after a sign-off are not covered by it; the verifier MUST say how many (for example "9 of 11 records"). The verifier MUST report, for each valid sign-off, who signed it (the reviewer's name and role, or the policy, 17.4), the decision, the conclusion, how many records it covers, and who wrote the opinion.

### 17.2 Reviewers and keys

The trust file names human reviewers in `reviewers`, keyed by hint: `{"key": <PEM public key>, "id": <party id>, "name": <display name>, "role": "owner" | "partner"}`. Each reviewer has their own key. Machine keys stay in `keys`.

1. A sign-off without `policy` MUST be signed by a reviewer key, and its `approver` MUST be `{"kind": "human"}` with the reviewer's `id`. A machine key signing such an approval fails with `E_SIGNOFF_MACHINE`. A key that is in neither section, or a reviewer whose `id` is not the approver's, fails with `E_SIGNOFF_KEY`. A bad signature fails with `E_SIGNATURE`.
2. Unlike an untrusted seal (8.1), an untrusted sign-off makes the bundle invalid: a sign-off exists to say who stands behind the bundle, and an unknown signer says nothing.
3. Published test reviewer keys are refused outside test-vector mode as in 9.3.

The signer is pluggable: anything that produces a DSSE signature with a key the trust file names will do. The reference tooling uses a local Ed25519 key. A passkey (WebAuthn) or hardware key signer needs a signature format other than raw Ed25519 over the DSSE encoding (WebAuthn signs `authenticatorData || SHA-256(clientDataJSON)` with a challenge); it will be added as a new key type in a minor version, with the DSSE encoding as the challenge, and is not defined here.

### 17.3 Batches

One signature MAY cover many bundles. With `"scope": "batch"` the predicate holds `root` (the root of a batch tree) and `size` (its number of items), and not the item members. The batch tree is the RFC 9162 Merkle tree whose leaves are `SHA-256(0x00 || item)`, where `item` is the exact UTF-8 JSON text of one bundle's item, in batch order. The sign-off file of each bundle carries, besides the shared envelope, `item` (that text), `index` (its leaf position) and `path` (the RFC 9162 inclusion path, hex). The verifier MUST check the inclusion path against the signed `root` (RFC 9162 2.1.3.2) and then check the item as in 17.1. A wrong path or index fails with `E_SIGNOFF`.

### 17.4 Delegation policies

An owner may sign, once, a **delegation policy** under which a machine key seals routine bundles on the owner's behalf. A policy is a signed file (same shape as 17.1) with predicate type `https://aeb.invictra.dev/v1/predicate/delegation-policy` and predicate (`#/$defs/policy`): `policy_id`, `issuer` (the owner as a party), `delegate` (the hint of the machine key that may sign under it), `classes` (finding classes it covers, for example `routine-readiness`), `max_risk` (highest risk it covers: `none` < `low` < `medium` < `high` < `critical`), `subjects` (the clients it covers) and `not_before` and `expires` (for example 90 days).

A sign-off under a policy is an approval whose item names `policy`, `classes`, `risk` and `subject`, signed by the delegate key, with a non-human approver, and with the signed policy embedded as the file's `policy` member. The verifier MUST check, and MUST reject the bundle if any check fails:

1. The policy verifies with a reviewer key whose role is `owner` and whose id is the issuer's, and its `policy_id` is the one the item names (`E_POLICY`).
2. The sign-off is signed by the policy's `delegate`, which is a machine key, and its approver is not human (`E_POLICY`).
3. The sign-off `time` is at or after `not_before` and before `expires` (`E_POLICY_EXPIRED`).
4. No revocation of the policy has a time at or before the sign-off `time` (`E_POLICY_REVOKED`). A revocation after the sign-off leaves it valid; the verifier warns.
5. The item is inside the policy: every class is in `classes`, `risk` is at most `max_risk`, `subject` is in `subjects`, and there is no `opinion`, because an opinion is always a person's (`E_POLICY_SCOPE`). A missing `risk` counts as `critical`; missing `classes` or `subject` are outside every policy.

Anything outside the policy (a high-risk finding, a new client, a custom scope, the opinion itself) waits for a human sign-off. The verifier reports a policy sign-off as "sealed under policy P (signed by <owner>, expires <time>)".

**Revocation** is one signed file with predicate type `https://aeb.invictra.dev/v1/predicate/policy-revocation` and predicate `policy_id`, `time` and optional `reason`, signed by an owner reviewer. A relying party adds revocations it receives to the `revocations` list of its trust file; a revocation not signed by an owner fails with `E_SIGNOFF_KEY`.

### 17.5 Conformance

Valid: `11-human-signoff-i2-c3` (owner sign-off over the root, with a voice-transcribed opinion), `12-policy-signoff-i2-c3`, `13-batch-signoff-i2-c3` (one partner signature over three bundles), `14-policy-revoked-later-i2-c3`. Invalid: `45-signoff-after-change` (a record changed and resealed by the machine after sign-off: root mismatch), `46-signoff-key-not-trusted`, `47-signoff-key-not-approver`, `48-machine-key-human-approval`, `49-policy-expired`, `50-policy-revoked`, `51-policy-high-risk-out-of-scope`, `52-policy-new-client-out-of-scope`, `53-policy-opinion-out-of-scope`, `54-policy-not-signed-by-owner`, `55-batch-inclusion-wrong`.

## 18. Sample review profile (optional)

A producer that seals bundles under a policy (17.4) SHOULD have a person check a random sample of them every period, chosen so that nobody can pick which bundles get checked. The seed is the head hash of a public append-only log on a fixed day, which nobody can know in advance.

A **sample review** is a signed file (shape as in 17.1), kept outside any bundle, with predicate type `https://aeb.invictra.dev/v1/predicate/sample-review` and predicate (`#/$defs/sample_review`): `period` (for example `2026-W49`), `seed` (`log`: which log, `date`: the day, `head`: that day's head hash), `population` (the sorted bundle ids sealed under policy in the period), `size`, `sample`, `results` (one `{bundle_id, outcome: ok | issue, note?}` per sampled bundle), `reviewer` (a human party) and `time`.

The sample is the `size` bundle ids (or all of them, if fewer) with the lowest `SHA-256(UTF-8(head || "\n" || bundle_id))`, compared as lowercase hex, lowest first.

A verifier MUST check that the review is signed by a reviewer key whose id is the reviewer's (`E_SIGNOFF_KEY`; a machine key gives `E_SIGNOFF_MACHINE`), that `population` is sorted, that `sample` is the one the seed picks, and that `results` cover exactly the sample (`E_SAMPLE`). Given the log, it MUST check that `head` is the log's head for `date` (`E_SAMPLE_SEED`); the reference verifier reads logs as JSON lines with `date` and `hash` members (`--log`). Conformance files are in `conformance/sample-review/` with their own `cases.json`.

## Appendix A. Example

Taken from `conformance/valid/03-redacted-resealed-i2-c3.aeb`. One agent reads invoices and delegates sending a reminder email to a second agent; a pseudonymous human approves the email; later the recipient address is redacted and the bundle is resealed. Digests are shortened here for reading; the file has them in full.

Records (one per line in `records/records.jsonl`, wrapped here for reading):

```json
{"type":"https://aeb.invictra.dev/v1/record/custody","id":"01938a00-0000-7000-8000-000000000001","time":"2026-12-01T10:00:00Z",
 "actor":{"id":"service:evidence-recorder","kind":"service"},"event":"created"}
{"type":"https://aeb.invictra.dev/v1/record/agent","id":"01938a00-0000-7000-8000-000000000002","time":"2026-12-01T10:01:00Z",
 "name":"invoice-agent","operator":"Example Corp","version":"3.2.0","aliases":[
  {"scheme":"a2a-card","value":"https://agents.example.com/invoice/.well-known/agent-card.json"},
  {"scheme":"mcp-registry","value":"com.example/invoice-agent"},
  {"scheme":"spiffe","value":"spiffe://example.com/agents/invoice"},
  {"scheme":"otel-agent-id","value":"invoice-agent-prod"}]}
{"type":"https://aeb.invictra.dev/v1/record/grant","id":"01938a00-0000-7000-8000-000000000004","time":"2026-12-01T10:03:00Z",
 "agent":"01938a00-0000-7000-8000-000000000002","grantor":{"id":"user:finance-lead","kind":"human"},
 "scope":["invoices.read","email.send"],"not_before":"2026-12-01T10:03:00Z","expires":"2026-12-02T10:00:00Z"}
{"type":"https://aeb.invictra.dev/v1/record/delegation","id":"01938a00-0000-7000-8000-000000000005","time":"2026-12-01T10:04:00Z",
 "from":"01938a00-0000-7000-8000-000000000002","to":"01938a00-0000-7000-8000-000000000003",
 "grant":"01938a00-0000-7000-8000-000000000004","scope":["email.send"]}
{"type":"https://aeb.invictra.dev/v1/record/approval","id":"01938a00-0000-7000-8000-000000000008","time":"2026-12-01T10:06:00Z",
 "action":"01938a00-0000-7000-8000-000000000007",
 "approver":{"id":"pseudonym:7f3a91","kind":"human","pseudonymous":true},"decision":"approved"}
{"type":"https://aeb.invictra.dev/v1/record/action","id":"01938a00-0000-7000-8000-000000000007","time":"2026-12-01T10:07:00Z",
 "agent":"01938a00-0000-7000-8000-000000000003","grant":"01938a00-0000-7000-8000-000000000004",
 "kind":"email.send","outcome":"success","approval_required":true,"parent":"01938a00-0000-7000-8000-000000000006",
 "salt":"cmVjb3JkLXNhbHQtYWN0aW9uLTc",
 "input_digest":{"sha256":"3b2d0a2f..."},"output_digest":{"sha256":"804456c5..."},
 "_sd":["L6e3ea_hdnuRB1tdXfMEMzIPvjpATg04bQ23froJFp4"]}
{"type":"https://aeb.invictra.dev/v1/record/checkpoint","id":"01938a00-0000-7000-8000-000000000009","time":"2026-12-01T10:08:00Z",
 "leaf_count":8,"merkle_root":"e4d23b71..."}
{"type":"https://aeb.invictra.dev/v1/record/custody","id":"01938a00-0000-7000-8000-000000000050","time":"2026-12-01T10:50:00Z",
 "actor":{"id":"service:privacy-office","kind":"service"},"event":"redacted",
 "redacted":["L6e3ea_hdnuRB1tdXfMEMzIPvjpATg04bQ23froJFp4"],
 "note":"recipient address removed before sharing with auditor"}
```

Before redaction, `records/disclosures.jsonl` held the line below. It decodes to `["c2FsdC1mb3ItdGFyZ2V0LTEyMzQ","target","mailto:accounts@customer.example"]` (the conformance salts, here and in `salt` members, are fixed for reproducibility; real salts MUST be random).

```json
{"record":"01938a00-0000-7000-8000-000000000007","disclosure":"WyJjMkZzZEMxbWIzSXRkR0Z5WjJWMExURXlNelEiLCJ0YXJnZXQiLCJtYWlsdG86YWNjb3VudHNAY3VzdG9tZXIuZXhhbXBsZSJd"}
```

The second seal's statement (`seals/0001.sigstore.json`, payload decoded):

```json
{
  "_type": "https://in-toto.io/Statement/v1",
  "subject": [{"name": "manifest.json", "digest": {"sha256": "08ec01b1..."}}],
  "predicateType": "https://aeb.invictra.dev/v1/predicate/seal",
  "predicate": {
    "bundle_id": "01938a00-0000-7000-8000-00000000b003",
    "sequence": 1,
    "leaf_count": 11,
    "merkle_root": "a1d0d658...",
    "previous": "7ef7a789..."
  }
}
```

Reference verifier output:

```
$ python3 verifier/aeb_verify.py conformance/valid/03-redacted-resealed-i2-c3.aeb --trust conformance/trust.json --test-vectors
conformance/valid/03-redacted-resealed-i2-c3.aeb: VALID  integrity=I2 coverage=C3
  ****************************************************************************
  *** TEST KEY: signed or timestamped with a published test key. This is NOT evidence.
  ****************************************************************************
  transparency receipt: absent
```
