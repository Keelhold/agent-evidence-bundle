# Conformance suite

`cases.json` lists every case with the expected result: valid or not, the integrity and coverage levels, and for invalid cases one error code that must appear.

Verify with the trust file `trust.json` and test-vector mode:

    python3 verifier/aeb_verify.py conformance/valid/02-signed-i2-c2.aeb --trust conformance/trust.json --test-vectors

The `test` section of `trust.json` holds PUBLISHED TEST KEYS, derived from fixed seeds in `verifier/make_conformance.py`. Without `--test-vectors` the verifier refuses every bundle signed with them (`E_TEST_KEY`). The `production` section is empty; a relying party puts its own keys there.

Regenerate (the output is byte-for-byte reproducible):

    python3 verifier/make_conformance.py

An implementation conforms if, with `trust.json` in test-vector mode, it gives the expected `valid`, `integrity` and `coverage` for every case, and reports the expected error code for each invalid case (or an equivalent, documented mapping of codes).

Sign-off profile (SPEC 17): cases 11 to 14 and 45 to 55 carry `signoffs/NNNN.json` files; the reviewer test keys and two test policy revocations are in the `test` section of `trust.json`.

Sample review profile (SPEC 18): `sample-review/` holds signed sample reviews, the small proof log their seed comes from, and its own `cases.json`:

    python3 verifier/aeb_verify.py --sample-review conformance/sample-review/01-valid.json --log conformance/sample-review/prooflog.jsonl --trust conformance/trust.json --test-vectors
