# Compatibility and deprecation promises

These promises apply from the first release marked "1.0 final". Drafts before that may change anything.

## Versions

- The spec version is `MAJOR.MINOR`, written in the manifest as `aeb`.
- Type URIs carry only the major version (`/v1/`).

## What a minor version may do

A minor version (1.1, 1.2, ...) may only:

1. Add optional members to existing records, the manifest or seal predicates.
2. Add new record types, part roles, alias schemes and error codes.
3. Add optional checks that a verifier reports as warnings.
4. Clarify text without changing which bundles are valid.

So: every bundle valid under 1.N stays valid under 1.N+1, at the same integrity and coverage levels. A 1.N verifier reading a 1.N+1 bundle ignores what it does not know, unless the producer marked it critical (`critical: true` on a part or record, or a `crit` list), in which case the verifier fails closed instead of guessing.

## What needs a new major version

Removing or renaming anything, changing a hash or the leaf construction, changing what a level requires, making an optional member required, or changing the meaning of any published URI.

## Promises

1. **URIs never change meaning.** A type, role or predicate URI, once published in a final version, keeps its meaning forever. It may be deprecated, never reused.
2. **Old bundles stay checkable.** Every final major version keeps a maintained reference verifier and its conformance suite for at least 10 years after the next major version is released.
3. **Deprecation takes two minor versions.** A feature is first marked deprecated (verifiers warn), and may be removed only in the next major version, never earlier than two minor versions after the warning.
4. **Levels are stable.** What I1 to I3 and C1 to C3 require does not change within a major version, except to fix a security flaw. Such a fix is announced with an advisory and a new conformance case.
5. **The conformance suite only grows** within a major version. Cases are never changed to make a previously valid bundle invalid, except for security fixes as above.
6. **Security exception.** If an algorithm or rule is found unsafe, a minor version may make verifiers warn about it right away and may stop counting it toward I2 or I3. This is the only change allowed to lower a level.
7. **Provisional parts are exempt.** Anything the spec marks "provisional" (in 1.0, only the concrete transparency receipt format of SPEC 7.5) may change in a minor version. A provisional feature never counts toward a level until it is final, so changing it cannot lower the level of an existing bundle.
