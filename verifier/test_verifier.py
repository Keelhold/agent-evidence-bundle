# SPDX-License-Identifier: Apache-2.0
"""Run with: python3 -m unittest discover -s verifier"""
import contextlib
import filecmp
import zipfile
import io
import json
import os
import tempfile
import unittest

import aeb_verify as v
import make_conformance

HERE = os.path.dirname(os.path.abspath(__file__))
CONF = os.path.join(HERE, "..", "conformance")



def _entries(path):
    """Each zip entry's name, bytes and metadata; plain files compare as raw bytes."""
    if not zipfile.is_zipfile(path):
        with open(path, "rb") as fh:
            return fh.read()
    with zipfile.ZipFile(path) as z:
        return [(i.filename, i.compress_type, i.date_time, i.external_attr, i.create_system, z.read(i)) for i in z.infolist()]

class Conformance(unittest.TestCase):
    def test_cases(self):
        with open(os.path.join(CONF, "trust.json")) as f:
            trust = json.load(f)
        with open(os.path.join(CONF, "cases.json")) as f:
            cases = json.load(f)
        self.assertGreater(len(cases), 0)
        for c in cases:
            with self.subTest(c["bundle"]):
                r = v.verify(os.path.join(CONF, c["bundle"]), trust, test_vectors=True)
                codes = [e["code"] for e in r["errors"]]
                self.assertEqual(r["valid"], c["valid"], r["errors"])
                self.assertEqual(r["integrity"], c["integrity"])
                self.assertEqual(r["coverage"], c["coverage"])
                if c["error"]:
                    self.assertIn(c["error"], codes)

    def trust(self):
        with open(os.path.join(CONF, "trust.json")) as f:
            return json.load(f)

    def test_test_keys_refused_without_flag(self):
        for b in ("valid/02-signed-i2-c2.aeb", "valid/07-untrusted-key-counts-as-i1.aeb", "valid/05-certificate-signed-i2-c3.aeb"):
            with self.subTest(b):
                r = v.verify(os.path.join(CONF, b), self.trust())
                self.assertFalse(r["valid"])
                self.assertIn("E_TEST_KEY", [e["code"] for e in r["errors"]])
                self.assertTrue(r["test_key"])

    def test_test_keys_refused_even_if_listed_as_production(self):
        t = self.trust()
        r = v.verify(os.path.join(CONF, "valid/02-signed-i2-c2.aeb"), {"production": t["test"]})
        self.assertIn("E_TEST_KEY", [e["code"] for e in r["errors"]])

    def test_unsigned_bundle_needs_no_flag(self):
        r = v.verify(os.path.join(CONF, "valid/01-minimal-i1-c1.aeb"), self.trust())
        self.assertTrue(r["valid"])
        self.assertFalse(r["test_key"])

    def test_cli_prints_test_key_banner(self):
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            code = v.main([os.path.join(CONF, "valid/02-signed-i2-c2.aeb"), "--trust",
                           os.path.join(CONF, "trust.json"), "--test-vectors"])
        self.assertEqual(code, 0)
        self.assertIn("TEST KEY", buf.getvalue())

    def test_erasure_reported(self):
        r = v.verify(os.path.join(CONF, "valid/08-erasure-tombstone-i2-c3.aeb"), self.trust(), test_vectors=True)
        self.assertEqual(len(r["erasures"]), 1)
        self.assertEqual(r["erasures"][0]["legal_basis"], "GDPR Art. 17")

    def test_receipt_is_never_a_pass(self):
        path = os.path.join(CONF, "valid/09-receipt-present-i3-unverified.aeb")
        r = v.verify(path, self.trust(), test_vectors=True)
        self.assertEqual((r["integrity"], r["transparency"]), ("I2", "unverified"))
        r = v.verify(path, self.trust(), ["I3"], test_vectors=True)
        self.assertEqual([e["code"] for e in r["errors"]], ["E_REQUIRE"])

    def test_no_trust_means_no_i2(self):
        r = v.verify(os.path.join(CONF, "valid/03-redacted-resealed-i2-c3.aeb"), {}, test_vectors=True)
        self.assertIn("E_CLAIM", [e["code"] for e in r["errors"]])

    def test_require(self):
        r = v.verify(os.path.join(CONF, "valid/02-signed-i2-c2.aeb"), self.trust(), ["C3"], test_vectors=True)
        self.assertEqual([e["code"] for e in r["errors"]], ["E_REQUIRE"])

    def test_mapping_status_shown(self):
        ms = v.mapping_status()
        self.assertGreaterEqual(len(ms), 5)
        for m in ms:
            self.assertEqual(m["status"], "unreviewed draft, not legal advice")
            self.assertEqual(m["reviewer"], "")

    def test_examples_are_reproducible(self):
        with tempfile.TemporaryDirectory() as d:
            make_conformance.build(d)
            for sub in ("valid", "invalid"):
                cmp = filecmp.dircmp(os.path.join(CONF, sub), os.path.join(d, sub))
                self.assertFalse(cmp.left_only or cmp.right_only, sub)
                for f in cmp.common_files:   # compare what is inside: deflate bytes differ between zlib builds
                    self.assertEqual(_entries(os.path.join(CONF, sub, f)), _entries(os.path.join(d, sub, f)), f)
            for f in ("cases.json", "trust.json", "sample-review/cases.json", "sample-review/01-valid.json"):
                self.assertTrue(filecmp.cmp(os.path.join(CONF, f), os.path.join(d, f), shallow=False), f)


class SignoffProfile(unittest.TestCase):
    def trust(self):
        with open(os.path.join(CONF, "trust.json")) as f:
            return json.load(f)

    def test_sample_review_cases(self):
        d = os.path.join(CONF, "sample-review")
        with open(os.path.join(d, "prooflog.jsonl")) as f:
            log = f.read().splitlines()
        with open(os.path.join(d, "cases.json")) as f:
            cases = json.load(f)
        self.assertGreaterEqual(len(cases), 4)
        for c in cases:
            with self.subTest(c["file"]):
                with open(os.path.join(d, c["file"])) as f:
                    r = v.verify_sample_review(json.load(f), self.trust(), log, test_vectors=True)
                self.assertEqual(r["valid"], c["valid"], r["errors"])
                if c["error"]:
                    self.assertIn(c["error"], [e["code"] for e in r["errors"]])

    def test_sample_is_fixed_by_the_seed(self):
        pop = [f"b{i}" for i in range(20)]
        self.assertEqual(v.select_sample("aa" * 32, pop, 3), v.select_sample("aa" * 32, list(reversed(pop)), 3))
        self.assertNotEqual(v.select_sample("aa" * 32, pop, 3), v.select_sample("bb" * 32, pop, 3))

    def test_reviewer_test_keys_refused_without_flag(self):
        r = v.verify(os.path.join(CONF, "valid/11-human-signoff-i2-c3.aeb"), {"production": self.trust()["test"]})
        self.assertIn("E_TEST_KEY", [e["code"] for e in r["errors"]])

    def test_verifier_names_who_signed(self):
        r = v.verify(os.path.join(CONF, "valid/11-human-signoff-i2-c3.aeb"), self.trust(), test_vectors=True)
        so = r["signoffs"][0]
        self.assertEqual((so["kind"], so["by"], so["role"], so["covers"], so["of"]), ("human", "Test Owner", "owner", 9, 9))
        self.assertEqual(so["opinion"]["method"], "voice-transcribed")
        r = v.verify(os.path.join(CONF, "valid/12-policy-signoff-i2-c3.aeb"), self.trust(), test_vectors=True)
        self.assertEqual(r["signoffs"][0]["policy"]["signed_by"], "Test Owner")
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            v.main([os.path.join(CONF, "valid/12-policy-signoff-i2-c3.aeb"), "--trust",
                    os.path.join(CONF, "trust.json"), "--test-vectors"])
        self.assertIn("sealed under policy P-routine-2026 (signed by Test Owner, expires 2027-03-01", buf.getvalue())

    def test_without_reviewers_in_trust_a_signoff_fails(self):
        t = self.trust()
        t["test"]["reviewers"] = {}
        r = v.verify(os.path.join(CONF, "valid/11-human-signoff-i2-c3.aeb"), t, test_vectors=True)
        self.assertIn("E_SIGNOFF_KEY", [e["code"] for e in r["errors"]])

    def test_cli_sample_review(self):
        d = os.path.join(CONF, "sample-review")
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            code = v.main(["--sample-review", os.path.join(d, "01-valid.json"), "--log", os.path.join(d, "prooflog.jsonl"),
                           "--trust", os.path.join(CONF, "trust.json"), "--test-vectors"])
        self.assertEqual(code, 0, buf.getvalue())
        self.assertIn("reviewed by Test Owner", buf.getvalue())

    def test_inclusion_paths(self):
        for n in range(1, 10):
            leaves = [v.batch_leaf(bytes([i])) for i in range(n)]
            root = v.merkle_root(leaves)
            for i in range(n):
                p = make_conformance.inclusion_path(i, leaves)
                self.assertEqual(v.inclusion_root(leaves[i], i, n, p).hex(), root)
                self.assertNotEqual((v.inclusion_root(leaves[i], (i + 1) % n, n, p) or b"").hex(), root if n > 1 else "")


class Units(unittest.TestCase):
    def test_merkle_vectors(self):
        h = v.sha256
        self.assertEqual(v.merkle_root([]), h(b"").hex())
        a, b, c = (v.leaf_hash("https://example.com/t", v.sha256(x)) for x in (b"a", b"b", b"c"))
        self.assertEqual(v.merkle_root([a]), a.hex())
        self.assertEqual(v.merkle_root([a, b, c]), h(b"\x01" + h(b"\x01" + a + b) + c).hex())

    def test_oid(self):
        self.assertEqual(v.oid_bytes("1.2.840.113549.1.7.2").hex(), "2a864886f70d010702")

    def test_scope(self):
        self.assertTrue(v.scope_covers(["email.*"], "email.send"))
        self.assertFalse(v.scope_covers(["email.*"], "emailx.send"))
        self.assertFalse(v.scope_covers(["email.send"], "email.read"))

    def test_rejected_approval_does_not_satisfy_required_approval(self):
        act = {"id": "a1", "agent": "ag", "approval_required": True, "input_digest": "x", "output_digest": "y"}
        known = [(0, "action", act), (1, "approval", {"action": "a1", "decision": "rejected"})]
        rep = v.Report("unit")
        v.compute_coverage(known, {}, rep)
        gap = "action a1: requires approval but no approved decision is recorded"
        self.assertIn(gap, rep.gaps["C2"])
        for decision, outcome in (("approved", "success"), ("rejected", "denied")):  # asked, refused, denied stays covered
            known[0] = (0, "action", dict(act, outcome=outcome))
            known[1] = (1, "approval", {"action": "a1", "decision": decision})
            rep = v.Report("unit")
            v.compute_coverage(known, {}, rep)
            self.assertNotIn(gap, rep.gaps.get("C2", []))

    def test_schemas_use_supported_keywords(self):
        def walk(x):
            if isinstance(x, dict):
                for k, val in x.items():
                    if k not in ("properties", "$defs"):
                        self.assertIn(k, v.SUPPORTED_KEYWORDS)
                    for sub in (val.values() if k in ("properties", "$defs") else [val]):
                        walk(sub)
            elif isinstance(x, list):
                for i in x:
                    walk(i)
        for n in os.listdir(v.SCHEMA_DIR):
            with self.subTest(n):
                with open(os.path.join(v.SCHEMA_DIR, n)) as f:
                    walk(json.load(f))


if __name__ == "__main__":
    unittest.main()
