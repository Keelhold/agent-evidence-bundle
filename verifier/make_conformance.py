#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Build the AEB v1 conformance bundles deterministically.

Usage: python3 make_conformance.py [OUT_DIR]   (default: ../conformance)
All keys here are TEST KEYS derived from fixed seeds. Never use them for real evidence.
"""
import base64
import copy
import datetime as dt
import json
import os
import shutil
import sys
import zipfile

from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519
from cryptography.x509.oid import NameOID

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from aeb_verify import (NS, MIMETYPE, OID_CONTENT_TYPE, OID_MESSAGE_DIGEST, OID_SHA256,  # noqa: E402
                        OID_SIGNED_DATA, OID_TSTINFO, PRED_APPROVAL, PRED_POLICY, PRED_REVOCATION, PRED_SAMPLE,
                        b64u, batch_leaf, der_enc, leaf_hash, line_leaf, merkle_root, oid_bytes, select_sample,
                        sha256, sha256hex)

R = NS + "record/"
P = NS + "part/"
ZIP_TIME = (2026, 12, 1, 0, 0, 0)


def key(seed_byte):
    return ed25519.Ed25519PrivateKey.from_private_bytes(bytes([seed_byte]) * 32)


PRODUCER, REDACTOR, TSA, ATTACKER, CERT_SIGNER, ERASER = key(1), key(2), key(3), key(4), key(5), key(6)
OWNER, PARTNER = key(7), key(8)  # human reviewers (sign-off profile)
OWNER_PARTY = {"id": "reviewer:owner-test", "kind": "human"}
PARTNER_PARTY = {"id": "reviewer:partner-test", "kind": "human"}
SEALER = {"id": "service:report-sealer", "kind": "service"}
OWNER_HINT, PARTNER_HINT = "owner-reviewer-test-key", "partner-reviewer-test-key"
GILDA_PREDICATE = "https://probityai.github.io/agent-evidence-vectors/predicate/v1/agent-audit-record"


def self_signed(k, cn):
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
    return (x509.CertificateBuilder().subject_name(name).issuer_name(name)
            .public_key(k.public_key()).serial_number(1000 + len(cn))
            .not_valid_before(dt.datetime(2026, 1, 1, tzinfo=dt.timezone.utc))
            .not_valid_after(dt.datetime(2028, 1, 1, tzinfo=dt.timezone.utc))
            .sign(k, None))


TSA_CERT = self_signed(TSA, "AEB test timestamp authority")
SIGNER_CERT = self_signed(CERT_SIGNER, "AEB test signer (stands in for a Fulcio certificate)")


def pem(k):
    return k.public_key().public_bytes(serialization.Encoding.PEM,
                                       serialization.PublicFormat.SubjectPublicKeyInfo).decode()


def u7(n):
    return f"01938a00-0000-7000-8000-{n:012x}"


def t(minute):
    return f"2026-12-01T10:{minute:02d}:00Z"


def seq(*xs):
    return der_enc(0x30, b"".join(xs))


def oid(s):
    return der_enc(0x06, oid_bytes(s))


def rfc3161(imprint_of, gen_time="20261201110000Z"):
    """A minimal RFC 3161 TimeStampToken (CMS SignedData, Ed25519 TSA)."""
    alg = seq(oid(OID_SHA256))
    tst = seq(der_enc(0x02, b"\x01"), oid("1.3.6.1.4.1.99999.1"), seq(alg, der_enc(0x04, sha256(imprint_of))),
              der_enc(0x02, b"\x2a"), der_enc(0x18, gen_time.encode()))
    attrs = b"".join(sorted([seq(oid(OID_CONTENT_TYPE), der_enc(0x31, oid(OID_TSTINFO))),
                             seq(oid(OID_MESSAGE_DIGEST), der_enc(0x31, der_enc(0x04, sha256(tst))))]))
    sig = TSA.sign(der_enc(0x31, attrs))
    sid = seq(TSA_CERT.issuer.public_bytes(), der_enc(0x02, TSA_CERT.serial_number.to_bytes(2, "big")))
    signer = seq(der_enc(0x02, b"\x01"), sid, alg, der_enc(0xA0, attrs), seq(oid("1.3.101.112")), der_enc(0x04, sig))
    cert = TSA_CERT.public_bytes(serialization.Encoding.DER)
    sd = seq(der_enc(0x02, b"\x03"), der_enc(0x31, alg), seq(oid(OID_TSTINFO), der_enc(0xA0, der_enc(0x04, tst))),
             der_enc(0xA0, cert), der_enc(0x31, signer))
    return seq(oid(OID_SIGNED_DATA), der_enc(0xA0, sd))


def line(obj):
    return json.dumps(obj, separators=(",", ":"), ensure_ascii=False).encode()


class Bundle:
    def __init__(self, n, claims):
        self.id = u7(0xB000 + n)
        self.claims = claims
        self.lines, self.disc, self.extra, self.seals, self.signoffs = [], [], [], [], []

    def add(self, rec):
        self.lines.append(line(rec))
        return rec

    def hide(self, rec, name, value, salt):
        d = b64u(line([salt, name, value]))
        rec.setdefault("_sd", []).append(b64u(sha256(d.encode())))
        self.disc.append({"record": rec["id"], "disclosure": d})
        return b64u(sha256(d.encode()))

    def leaves(self):
        out = []
        for x in self.lines:
            o = json.loads(x)
            ts = o.get("tombstone")
            out.append(leaf_hash(ts["type"], bytes.fromhex(ts["commitment"])) if ts else line_leaf(x, o))
        return out

    def erase(self, index, custody_id, minute, log=True, alter=False):
        """Replace line `index` with a tombstone and log the erasure in custody."""
        o = json.loads(self.lines[index])
        commitment = sha256hex(self.lines[index])
        if alter:
            commitment = ("0" if commitment[0] != "0" else "1") + commitment[1:]
        self.disc = [d for d in self.disc if d["record"] != o["id"]]
        self.lines[index] = line({"tombstone": {"type": o["type"], "commitment": commitment, "erasure": u7(custody_id)}})
        if log:
            self.add({"type": R + "custody", "id": u7(custody_id), "time": t(minute),
                      "actor": {"id": "service:privacy-office", "kind": "service"}, "event": "erased",
                      "erased": [commitment], "legal_basis": "GDPR Art. 17", "request_id": "DSR-2026-0042"})

    def refresh_checkpoints(self):
        """After editing a line in a test scenario, recompute every checkpoint after it."""
        for i, x in enumerate(self.lines):
            o = json.loads(x)
            if o.get("type") == R + "checkpoint":
                o["merkle_root"] = merkle_root(self.leaves()[:o["leaf_count"]])
                self.lines[i] = line(o)

    def checkpoint(self, rid, minute):
        return self.add({"type": R + "checkpoint", "id": u7(rid), "time": t(minute),
                         "leaf_count": len(self.lines),
                         "merkle_root": merkle_root(self.leaves())})

    def parts(self):
        out = [("records/records.jsonl", P + "records", "application/jsonl", True,
                b"".join(x + b"\n" for x in self.lines))]
        if self.disc:
            out.append(("records/disclosures.jsonl", P + "disclosures", "application/jsonl", True,
                        b"".join(line(d) + b"\n" for d in self.disc)))
        return out + self.extra

    def manifest(self):
        return (json.dumps({
            "aeb": "1.0", "type": NS + "manifest", "bundle_id": self.id, "created": t(59),
            "producer": {"name": "aeb-conformance-generator", "version": "1"}, "claims": self.claims,
            "parts": [{"path": p, "role": r, "media_type": mt, "critical": c,
                       "digest": {"sha256": sha256hex(d)}, "size": len(d)} for p, r, mt, c, d in self.parts()],
            "merkle": {"alg": "rfc9162-sha256", "leaf_count": len(self.lines),
                       "root": merkle_root(self.leaves())},
        }, indent=2) + "\n").encode()

    def seal(self, signer=PRODUCER, hint="producer-test-key", cert=None, timestamp=True, ts_over=None):
        prev = sha256hex(self.seals[-1]) if self.seals else None
        st = {"_type": "https://in-toto.io/Statement/v1",
              "subject": [{"name": "manifest.json", "digest": {"sha256": sha256hex(self.manifest())}}],
              "predicateType": NS + "predicate/seal",
              "predicate": {"bundle_id": self.id, "sequence": len(self.seals), "leaf_count": len(self.lines),
                            "merkle_root": merkle_root(self.leaves()), "previous": prev}}
        payload = json.dumps(st, separators=(",", ":")).encode()
        pt = b"application/vnd.in-toto+json"
        sig = signer.sign(b"DSSEv1 %d %b %d %b" % (len(pt), pt, len(payload), payload))
        vm = ({"certificate": {"rawBytes": base64.b64encode(cert.public_bytes(serialization.Encoding.DER)).decode()}}
              if cert else {"publicKey": {"hint": hint}})
        vm["tlogEntries"] = []
        if timestamp:
            tok = rfc3161(ts_over if ts_over is not None else sig)
            vm["timestampVerificationData"] = {"rfc3161Timestamps": [{"signedTimestamp": base64.b64encode(tok).decode()}]}
        b = {"mediaType": "application/vnd.dev.sigstore.bundle.v0.3+json", "verificationMaterial": vm,
             "dsseEnvelope": {"payload": base64.b64encode(payload).decode(), "payloadType": pt.decode(),
                              "signatures": [{"sig": base64.b64encode(sig).decode(), "keyid": ""}]}}
        self.seals.append((json.dumps(b, indent=2) + "\n").encode())

    def entries(self):
        out = [("mimetype", MIMETYPE), ("manifest.json", self.manifest())]
        out += [(p, d) for p, _, _, _, d in self.parts()]
        out += [(f"seals/{i:04d}.sigstore.json", s) for i, s in enumerate(self.seals)]
        out += [(f"signoffs/{i:04d}.json", (json.dumps(d, indent=2) + "\n").encode()) for i, d in enumerate(self.signoffs)]
        return out

    def item(self, conclusion="Ready, with two fixes before go-live.", **extra):
        """What a sign-off covers: this bundle's id and the root over all its records now."""
        return {"bundle_id": self.id, "leaf_count": len(self.lines), "root": merkle_root(self.leaves()),
                "conclusion": conclusion, **extra}


def gilda_envelope():
    """A DSSE envelope with the draft-gilda predicate type. SHAPE ONLY: the predicate is not a
    conforming agent audit record; it only exercises AEB's embedding rules."""
    st = {"_type": "https://in-toto.io/Statement/v1",
          "subject": [{"name": "corr-123", "digest": {"sha256": sha256hex(b"request")}}],
          "predicateType": GILDA_PREDICATE,
          "predicate": {"recordId": "shape-only-test-vector", "note": "not a conforming agent audit record"}}
    payload = json.dumps(st, separators=(",", ":")).encode()
    pt = b"application/vnd.in-toto+json"
    sig = PRODUCER.sign(b"DSSEv1 %d %b %d %b" % (len(pt), pt, len(payload), payload))
    return (json.dumps({"payload": base64.b64encode(payload).decode(), "payloadType": pt.decode(),
                        "signatures": [{"sig": base64.b64encode(sig).decode(), "keyid": "producer-test-key"}]},
                       indent=2) + "\n").encode()


def signed(pred_type, predicate, signer, hint, subject_name, subject_digest):
    """A sign-off profile file: DSSE envelope over an in-toto statement, plus the signing key's hint."""
    st = {"_type": "https://in-toto.io/Statement/v1",
          "subject": [{"name": subject_name, "digest": {"sha256": subject_digest}}],
          "predicateType": pred_type, "predicate": predicate}
    payload = json.dumps(st, separators=(",", ":")).encode()
    pt = b"application/vnd.in-toto+json"
    sig = signer.sign(b"DSSEv1 %d %b %d %b" % (len(pt), pt, len(payload), payload))
    return {"dsseEnvelope": {"payload": base64.b64encode(payload).decode(), "payloadType": pt.decode(),
                             "signatures": [{"sig": base64.b64encode(sig).decode()}]},
            "publicKey": {"hint": hint}}


def human_signoff(item, signer=OWNER, hint=OWNER_HINT, approver=OWNER_PARTY):
    pred = {"scope": "bundle", "approver": approver, "decision": "approved", "time": t(55), **item}
    return signed(PRED_APPROVAL, pred, signer, hint, item["bundle_id"], item["root"])


def inclusion_path(i, leaves):
    """RFC 9162 2.1.3.1 PATH(i, D[n]) as bytes."""
    if len(leaves) == 1:
        return []
    k = 1
    while k * 2 < len(leaves):
        k *= 2
    if i < k:
        return inclusion_path(i, leaves[:k]) + [bytes.fromhex(merkle_root(leaves[k:]))]
    return inclusion_path(i - k, leaves[k:]) + [bytes.fromhex(merkle_root(leaves[:k]))]


def batch_signoffs(items, signer=PARTNER, hint=PARTNER_HINT, approver=PARTNER_PARTY):
    """One signature over a Merkle tree of items; each bundle gets the envelope plus its item and inclusion path."""
    texts = [line(i) for i in items]
    leaves = [batch_leaf(x) for x in texts]
    root = merkle_root(leaves)
    pred = {"scope": "batch", "approver": approver, "decision": "approved", "time": t(55), "root": root,
            "size": len(items)}
    env = signed(PRED_APPROVAL, pred, signer, hint, "batch", root)
    return [dict(env, item=x.decode(), index=i, path=[h.hex() for h in inclusion_path(i, leaves)])
            for i, x in enumerate(texts)]


def policy(pid, signer=OWNER, hint=OWNER_HINT, issuer=OWNER_PARTY, expires="2027-03-01T00:00:00Z"):
    pred = {"policy_id": pid, "issuer": issuer, "delegate": "producer-test-key", "classes": ["routine-readiness"],
            "max_risk": "medium", "subjects": ["client:example-corp"], "not_before": "2026-12-01T00:00:00Z",
            "expires": expires}
    return signed(PRED_POLICY, pred, signer, hint, pid, sha256hex(pid.encode()))


def policy_signoff(b, pid, pol=None, **over):
    item = b.item(policy=pid, classes=["routine-readiness"], risk="low", subject="client:example-corp")
    item.update(over)
    pred = {"scope": "bundle", "approver": SEALER, "decision": "approved", "time": t(55), **item}
    return dict(signed(PRED_APPROVAL, pred, PRODUCER, "producer-test-key", item["bundle_id"], item["root"]),
                policy=pol or policy(pid))


def revocation(pid, time):
    return signed(PRED_REVOCATION, {"policy_id": pid, "time": time, "reason": "test vector"}, OWNER, OWNER_HINT,
                  pid, sha256hex(pid.encode()))


def prooflog_block(date, prev):
    """A block in the format of a public daily proof log: {date, entries, prev_hash, hash}."""
    b = {"date": date, "entries": [{"sha256": sha256hex(date.encode()), "type": "kel-statement", "size": 100}],
         "prev_hash": prev}
    b["hash"] = sha256hex(json.dumps(b, sort_keys=True, separators=(",", ":")).encode())
    return b


def sample_review(log, signer=OWNER, hint=OWNER_HINT, sample=None, head=None):
    population = sorted(u7(0xC000 + i) for i in range(6))
    head = head or log[-1]["hash"]
    picked = sample or select_sample(head, population, 2)
    pred = {"period": "2026-W49", "seed": {"log": "example proof log", "date": log[-1]["date"], "head": head},
            "population": population, "size": 2, "sample": picked,
            "results": [{"bundle_id": x, "outcome": "ok", "note": "read in full; matches the evidence"} for x in picked],
            "reviewer": OWNER_PARTY, "time": "2026-12-07T09:00:00Z"}
    return signed(PRED_SAMPLE, pred, signer, hint, "sample 2026-W49", head)


def write_zip(path, entries):
    with zipfile.ZipFile(path, "w") as z:
        for name, data in entries:
            zi = zipfile.ZipInfo(name, ZIP_TIME)
            zi.compress_type = zipfile.ZIP_STORED if name == "mimetype" else zipfile.ZIP_DEFLATED
            zi.external_attr = 0o644 << 16
            zi.create_system = 3  # the same bytes on every OS (zipfile defaults to 0 on Windows)
            z.writestr(zi, data)


# ---------- scenarios ----------

def scenario(n, claims, digests=True, delegate=True, hide_target=True, decision="approved", outcome="success"):
    """A full scenario: two agents, a grant, a delegation, two actions, one approval, a checkpoint."""
    b = Bundle(n, claims)
    b.add({"type": R + "custody", "id": u7(1), "time": t(0),
           "actor": {"id": "service:evidence-recorder", "kind": "service"}, "event": "created"})
    b.add({"type": R + "agent", "id": u7(2), "time": t(1), "name": "invoice-agent", "operator": "Example Corp",
           "version": "3.2.0", "aliases": [
               {"scheme": "a2a-card", "value": "https://agents.example.com/invoice/.well-known/agent-card.json"},
               {"scheme": "mcp-registry", "value": "com.example/invoice-agent"},
               {"scheme": "spiffe", "value": "spiffe://example.com/agents/invoice"},
               {"scheme": "otel-agent-id", "value": "invoice-agent-prod"}]})
    b.add({"type": R + "agent", "id": u7(3), "time": t(2), "name": "mailer-agent", "operator": "Example Corp"})
    b.add({"type": R + "grant", "id": u7(4), "time": t(3), "agent": u7(2),
           "grantor": {"id": "user:finance-lead", "kind": "human"}, "scope": ["invoices.read", "email.send"],
           "not_before": t(3), "expires": "2026-12-02T10:00:00Z"})
    if delegate:
        b.add({"type": R + "delegation", "id": u7(5), "time": t(4), "from": u7(2), "to": u7(3),
               "grant": u7(4), "scope": ["email.send"]})
    a1 = {"type": R + "action", "id": u7(6), "time": t(5), "agent": u7(2), "grant": u7(4),
          "kind": "invoices.read", "outcome": "success", "trace_id": "4bf92f3577b34da6a3ce929d0e0e4736",
          "salt": "cmVjb3JkLXNhbHQtYWN0aW9uLTY"}
    a2 = {"type": R + "action", "id": u7(7), "time": t(7), "agent": u7(3) if delegate else u7(2), "grant": u7(4),
          "kind": "email.send", "outcome": outcome, "approval_required": True, "parent": u7(6),
          "salt": "cmVjb3JkLXNhbHQtYWN0aW9uLTc"}
    if digests:
        a1.update(input_digest={"sha256": sha256hex(b"query: open invoices")},
                  output_digest={"sha256": sha256hex(b"3 invoices")})
        a2.update(input_digest={"sha256": sha256hex(b"draft reminder email")},
                  output_digest={"sha256": sha256hex(b"250 OK")})
    hidden = b.hide(a2, "target", "mailto:accounts@customer.example", "c2FsdC1mb3ItdGFyZ2V0LTEyMzQ") if hide_target else None
    b.add(a1)
    b.add({"type": R + "approval", "id": u7(8), "time": t(6), "action": u7(7),
           "approver": {"id": "pseudonym:7f3a91", "kind": "human", "pseudonymous": True}, "decision": decision})
    b.add(a2)
    b.checkpoint(9, 8)
    return b, hidden


def minimal(n, claims=None):
    b = Bundle(n, claims or {"integrity": "I1", "coverage": "C1"})
    b.add({"type": R + "custody", "id": u7(1), "time": t(0),
           "actor": {"id": "service:evidence-recorder", "kind": "service"}, "event": "created"})
    b.add({"type": R + "agent", "id": u7(2), "time": t(1), "name": "helper-agent", "operator": "Example Corp"})
    b.add({"type": R + "action", "id": u7(3), "time": t(2), "agent": u7(2), "kind": "files.read", "outcome": "success"})
    return b


def redact(b, hidden, minute=50, log=True):
    b.disc = [d for d in b.disc if b64u(sha256(d["disclosure"].encode())) != hidden]
    if log:
        b.add({"type": R + "custody", "id": u7(0x50), "time": t(minute),
               "actor": {"id": "service:privacy-office", "kind": "service"}, "event": "redacted",
               "redacted": [hidden], "note": "recipient address removed before sharing with auditor"})


def build(out):
    cases = []

    def emit(name, entries, valid, integrity=None, coverage=None, error=None, directory=False):
        rel = f"{'valid' if valid else 'invalid'}/{name}"
        path = os.path.join(out, rel)
        if directory:
            for n, d in entries:
                os.makedirs(os.path.dirname(os.path.join(path, n)) or path, exist_ok=True)
                with open(os.path.join(path, n), "wb") as f:
                    f.write(d)
        else:
            write_zip(path, entries)
        cases.append({"bundle": rel, "valid": valid, "integrity": integrity, "coverage": coverage, "error": error})

    for d in ("valid", "invalid"):
        shutil.rmtree(os.path.join(out, d), ignore_errors=True)
        os.makedirs(os.path.join(out, d))

    # ---- valid ----
    emit("01-minimal-i1-c1.aeb", minimal(1).entries(), True, "I1", "C1")

    b02, _ = scenario(2, {"integrity": "I2", "coverage": "C2"}, digests=False)
    b02.seal()
    emit("02-signed-i2-c2.aeb", b02.entries(), True, "I2", "C2")

    b03, hidden = scenario(3, {"integrity": "I2", "coverage": "C3"})
    b03.seal()
    redact(b03, hidden)
    b03.checkpoint(0x51, 51)
    b03.seal(signer=REDACTOR, hint="redactor-test-key")
    emit("03-redacted-resealed-i2-c3.aeb", b03.entries(), True, "I2", "C3")

    b04 = minimal(4)
    b04.add({"type": "https://example.com/aeb-ext/v1/cost-note", "id": u7(4), "time": t(3), "usd": "0.02"})
    b04.extra.append(("ext/thumbnail.png", "https://example.com/aeb-ext/v1/part/thumbnail", "image/png", False, b"\x89PNG"))
    emit("04-unknown-ancillary-ignored.aeb", b04.entries(), True, "I1", "C1")

    b05, _ = scenario(5, {"integrity": "I2", "coverage": "C3"})
    b05.seal(signer=CERT_SIGNER, cert=SIGNER_CERT)
    emit("05-certificate-signed-i2-c3.aeb", b05.entries(), True, "I2", "C3")

    emit("06-unzipped-directory", b02.entries(), True, "I2", "C2", directory=True)

    b07, _ = scenario(7, {"integrity": "I1", "coverage": "C3"})
    b07.seal(signer=ATTACKER, hint="unknown-key")
    emit("07-untrusted-key-counts-as-i1.aeb", b07.entries(), True, "I1", "C3")

    # ---- invalid ----
    e = b02.entries()
    e[2] = (e[2][0], e[2][1].replace(b'"outcome":"success"', b'"outcome":"failure"', 1))
    emit("20-tampered-record.aeb", e, False, error="E_PART_DIGEST")

    b11, _ = scenario(2, {"integrity": "I2", "coverage": "C2"}, digests=False)
    b11.seal()
    b11.lines[5] = b11.lines[5].replace(b'"outcome":"success"', b'"outcome":"failure"', 1)
    emit("21-tampered-manifest-rebuilt.aeb", b11.entries(), False, error="E_SEAL")

    b12, hidden = scenario(12, {"integrity": "I1", "coverage": "C3"})
    redact(b12, hidden, log=False)
    emit("22-redaction-not-logged.aeb", b12.entries(), False, error="E_REDACTION_UNLOGGED")

    b13, _ = scenario(13, {"integrity": "I1", "coverage": "C3"})
    b13.disc[0]["disclosure"] = b64u(line(["c2FsdC1mb3ItdGFyZ2V0LTEyMzQ", "target", "mailto:someone-else@example"]))
    emit("23-forged-disclosure.aeb", b13.entries(), False, error="E_DISCLOSURE")

    b14 = minimal(14)
    ap = {"type": R + "approval", "id": u7(4), "time": t(3), "action": u7(3),
          "approver": {"id": "user:alice", "kind": "human"}, "decision": "approved"}
    b14.hide(ap, "reason", "looked fine", "c2FsdC1mb3ItcmVhc29uLTEyMzQ")
    b14.add(ap)
    emit("24-approval-redacted.aeb", b14.entries(), False, error="E_PROTECTED")

    b15 = minimal(15)
    gr = {"type": R + "grant", "id": u7(4), "time": t(3), "agent": u7(2),
          "grantor": {"id": "user:alice", "kind": "human"}}
    b15.hide(gr, "scope", ["*"], "c2FsdC1mb3Itc2NvcGUtMTIzNDU")
    b15.add(gr)
    emit("25-grant-scope-redacted.aeb", b15.entries(), False, error="E_PROTECTED")

    b16 = minimal(16)
    b16.lines.pop(0)
    emit("26-missing-custody.aeb", b16.entries(), False, error="E_CUSTODY_MISSING")

    b17 = minimal(17)
    b17.extra.append(("ext/policy.bin", "https://example.com/aeb-ext/v1/part/policy", "application/octet-stream", True, b"x"))
    emit("27-unknown-critical-part.aeb", b17.entries(), False, error="E_CRITICAL_PART")

    b18 = minimal(18)
    b18.add({"type": "https://example.com/aeb-ext/v1/kill-switch", "id": u7(4), "time": t(3), "critical": True})
    emit("28-unknown-critical-record.aeb", b18.entries(), False, error="E_CRITICAL_RECORD")

    b19, _ = scenario(19, {"integrity": "I2", "coverage": "C3"})
    b19.seal(signer=ATTACKER, hint="producer-test-key")
    emit("29-bad-signature.aeb", b19.entries(), False, error="E_SIGNATURE")

    b20, _ = scenario(20, {"integrity": "I2", "coverage": "C3"})
    b20.seal(ts_over=b"some other signature")
    emit("30-timestamp-wrong-imprint.aeb", b20.entries(), False, error="E_TIMESTAMP")

    emit("31-unsafe-path.aeb", minimal(21).entries() + [("../evil.txt", b"x")], False, error="E_PATH")

    e = minimal(22).entries()
    emit("32-mimetype-not-first.aeb", [e[1], e[0]] + e[2:], False, error="E_MIMETYPE")

    emit("33-unlisted-file.aeb", minimal(23).entries() + [("notes.txt", b"hello")], False, error="E_UNLISTED")

    b24 = minimal(24)
    b24.add({"type": R + "checkpoint", "id": u7(4), "time": t(3), "leaf_count": 3, "merkle_root": "0" * 64})
    emit("34-checkpoint-mismatch.aeb", b24.entries(), False, error="E_CHECKPOINT")

    emit("35-claim-not-met.aeb", minimal(25, {"integrity": "I2", "coverage": "C1"}).entries(), False, error="E_CLAIM")

    b26 = minimal(26)
    b26.add({"type": R + "action", "id": u7(4), "time": t(3), "agent": u7(2), "kind": "files.write",
             "outcome": "success", "crit": ["example.com/must-understand"], "ext": {"example.com/must-understand": 1}})
    emit("36-unknown-critical-extension.aeb", b26.entries(), False, error="E_CRITICAL_RECORD")

    b27, _ = scenario(27, {"integrity": "I2", "coverage": "C3"})
    b27.seal(timestamp=False)
    emit("37-signed-without-timestamp.aeb", b27.entries(), False, error="E_CLAIM")

    b28, _ = scenario(28, {"integrity": "I2", "coverage": "C3"})
    b28.seal()
    b28.lines.pop(-3)  # drop the approval record, rebuild the manifest, keep the old seal
    emit("38-approval-removed.aeb", b28.entries(), False, error="E_SEAL")

    # ---- erasure (tombstones), receipts, embedded audit records ----
    b08, _ = scenario(8, {"integrity": "I2", "coverage": "C3"})
    b08.seal()
    b08.erase(5, 0x60, 52)  # line 5 is the invoices.read action
    b08.seal(signer=ERASER, hint="eraser-test-key")
    emit("08-erasure-tombstone-i2-c3.aeb", b08.entries(), True, "I2", "C3")

    b09, _ = scenario(9, {"integrity": "I3", "coverage": "C3"})
    b09.seal()
    emit("09-receipt-present-i3-unverified.aeb",
         b09.entries() + [("receipts/0000.scitt.cose", b"provisional receipt placeholder, not a real receipt")],
         True, "I2", "C3")

    b10, _ = scenario(10, {"integrity": "I2", "coverage": "C3"})
    env = gilda_envelope()
    b10.extra.append(("attachments/audit-record.dsse.json", P + "attachment", "application/vnd.dsse.envelope.v1+json", True, env))
    a = json.loads(b10.lines[5])
    a["evidence"] = [{"digest": {"sha256": sha256hex(env)}, "media_type": "application/vnd.dsse.envelope.v1+json",
                      "predicate_type": GILDA_PREDICATE}]
    b10.lines[5] = line(a)
    b10.refresh_checkpoints()
    b10.seal()
    emit("10-embedded-audit-record-i2-c3.aeb", b10.entries(), True, "I2", "C3")

    b39, _ = scenario(39, {"integrity": "I2", "coverage": "C3"})
    b39.seal()
    b39.erase(5, 0x60, 52, log=False)
    b39.seal(signer=ERASER, hint="eraser-test-key")
    emit("39-tombstone-without-custody.aeb", b39.entries(), False, error="E_TOMBSTONE")

    b40, _ = scenario(40, {"integrity": "I2", "coverage": "C3"})
    b40.seal()
    b40.erase(5, 0x60, 52, alter=True)
    b40.seal(signer=ERASER, hint="eraser-test-key")
    emit("40-tombstone-altered-commitment.aeb", b40.entries(), False, error="E_SEAL")

    b41, _ = scenario(41, {"integrity": "I2", "coverage": "C2"})
    b41.seal()
    b41.erase(6, 0x60, 52)  # line 6 is the approval
    b41.seal(signer=ERASER, hint="eraser-test-key")
    emit("41-tombstone-of-approval.aeb", b41.entries(), False, error="E_PROTECTED")

    b42, _ = scenario(42, {"integrity": "I1", "coverage": "C3"})
    b42.erase(5, 0x60, 52)
    emit("42-tombstone-unsealed.aeb", b42.entries(), False, error="E_TOMBSTONE")

    b43, _ = scenario(43, {"integrity": "I2", "coverage": "C3"})
    a = json.loads(b43.lines[5])
    a["evidence"] = [{"digest": {"sha256": "0" * 64}, "predicate_type": GILDA_PREDICATE}]
    b43.lines[5] = line(a)
    b43.refresh_checkpoints()
    b43.seal()
    emit("43-evidence-reference-missing.aeb", b43.entries(), False, error="E_EVIDENCE_REF")

    b44, _ = scenario(44, {"integrity": "I2", "coverage": "C3"})
    b44.seal()
    emit("44-receipt-for-missing-seal.aeb", b44.entries() + [("receipts/0003.scitt.cose", b"x")], False, error="E_RECEIPT")

    # ---- sign-off profile (SPEC 17) ----
    def signed_off(n):
        b, _ = scenario(n, {"integrity": "I2", "coverage": "C3"})
        b.seal()
        return b

    b11 = signed_off(11)
    b11.signoffs.append(human_signoff(b11.item(opinion={
        "text": "We read every high finding against the exports. The ghost agent is real; fix it first.",
        "written_by": OWNER_PARTY, "method": "voice-transcribed", "audio": {"sha256": sha256hex(b"voice note")},
        "label": "transcribed from voice, reviewed by the owner"})))
    emit("11-human-signoff-i2-c3.aeb", b11.entries(), True, "I2", "C3")

    b12 = signed_off(12)
    b12.signoffs.append(policy_signoff(b12, "P-routine-2026"))
    emit("12-policy-signoff-i2-c3.aeb", b12.entries(), True, "I2", "C3")

    batch = [signed_off(n) for n in (0x13A, 0x13B, 0x13C)]
    for b, so in zip(batch, batch_signoffs([b.item() for b in batch])):
        b.signoffs.append(so)
    emit("13-batch-signoff-i2-c3.aeb", batch[1].entries(), True, "I2", "C3")

    b14 = signed_off(14)
    b14.signoffs.append(policy_signoff(b14, "P-revoked-later"))
    emit("14-policy-revoked-later-i2-c3.aeb", b14.entries(), True, "I2", "C3")

    b15, _ = scenario(15, {"integrity": "I2", "coverage": "C2"}, digests=False, decision="rejected", outcome="denied")
    b15.seal()
    emit("15-approval-rejected-action-denied-i2-c2.aeb", b15.entries(), True, "I2", "C2")

    b45 = signed_off(45)
    b45.signoffs.append(human_signoff(b45.item()))
    b45.lines[5] = b45.lines[5].replace(b'"outcome":"success"', b'"outcome":"failure"', 1)
    b45.refresh_checkpoints()
    b45.seals = []
    b45.seal()  # the system reseals the changed records; the human sign-off no longer matches
    emit("45-signoff-after-change.aeb", b45.entries(), False, error="E_SIGNOFF")

    b46 = signed_off(46)
    b46.signoffs.append(human_signoff(b46.item(), signer=ATTACKER, hint="unknown-reviewer-key"))
    emit("46-signoff-key-not-trusted.aeb", b46.entries(), False, error="E_SIGNOFF_KEY")

    b47 = signed_off(47)
    b47.signoffs.append(human_signoff(b47.item(), signer=PARTNER, hint=PARTNER_HINT))  # partner's key, owner named
    emit("47-signoff-key-not-approver.aeb", b47.entries(), False, error="E_SIGNOFF_KEY")

    b48 = signed_off(48)
    b48.signoffs.append(human_signoff(b48.item(), signer=PRODUCER, hint="producer-test-key"))
    emit("48-machine-key-human-approval.aeb", b48.entries(), False, error="E_SIGNOFF_MACHINE")

    b49 = signed_off(49)
    b49.signoffs.append(policy_signoff(b49, "P-expired", policy("P-expired", expires="2026-12-01T10:30:00Z")))
    emit("49-policy-expired.aeb", b49.entries(), False, error="E_POLICY_EXPIRED")

    b50 = signed_off(50)
    b50.signoffs.append(policy_signoff(b50, "P-revoked"))
    emit("50-policy-revoked.aeb", b50.entries(), False, error="E_POLICY_REVOKED")

    b51 = signed_off(51)
    b51.signoffs.append(policy_signoff(b51, "P-routine-2026", risk="high"))
    emit("51-policy-high-risk-out-of-scope.aeb", b51.entries(), False, error="E_POLICY_SCOPE")

    b52 = signed_off(52)
    b52.signoffs.append(policy_signoff(b52, "P-routine-2026", subject="client:new-client"))
    emit("52-policy-new-client-out-of-scope.aeb", b52.entries(), False, error="E_POLICY_SCOPE")

    b53 = signed_off(53)
    b53.signoffs.append(policy_signoff(b53, "P-routine-2026", opinion={
        "text": "Looks fine.", "written_by": SEALER, "method": "typed"}))
    emit("53-policy-opinion-out-of-scope.aeb", b53.entries(), False, error="E_POLICY_SCOPE")

    b54 = signed_off(54)
    b54.signoffs.append(policy_signoff(b54, "P-partner", policy("P-partner", PARTNER, PARTNER_HINT, PARTNER_PARTY)))
    emit("54-policy-not-signed-by-owner.aeb", b54.entries(), False, error="E_POLICY")

    b55 = [signed_off(n) for n in (0x55A, 0x55B)]
    sos = batch_signoffs([b.item() for b in b55])
    sos[1]["index"] = 0  # claims the other position in the batch
    b55[1].signoffs.append(sos[1])
    emit("55-batch-inclusion-wrong.aeb", b55[1].entries(), False, error="E_SIGNOFF")

    b56, _ = scenario(0x56, {"integrity": "I2", "coverage": "C2"}, digests=False, decision="rejected")
    b56.seal()
    emit("56-approval-rejected-action-went-ahead.aeb", b56.entries(), False, error="E_CLAIM")

    # ---- sample review profile (SPEC 18): signed files checked against a small public log ----
    sdir = os.path.join(out, "sample-review")
    shutil.rmtree(sdir, ignore_errors=True)
    os.makedirs(sdir)
    log = [prooflog_block("2026-12-05", "0" * 64)]
    log.append(prooflog_block("2026-12-06", log[-1]["hash"]))
    wrong = select_sample(log[-1]["hash"], sorted(u7(0xC000 + i) for i in range(6)), 6)[-2:]
    scases = []
    for name, doc, valid, error in (
            ("01-valid.json", sample_review(log), True, None),
            ("20-sample-not-from-seed.json", sample_review(log, sample=wrong), False, "E_SAMPLE"),
            ("21-machine-signed.json", sample_review(log, PRODUCER, "producer-test-key"), False, "E_SIGNOFF_MACHINE"),
            ("22-seed-not-in-log.json", sample_review(log, head=sha256hex(b"chosen by hand")), False, "E_SAMPLE_SEED")):
        with open(os.path.join(sdir, name), "w", newline="\n") as f:
            f.write(json.dumps(doc, indent=2) + "\n")
        scases.append({"file": name, "valid": valid, "error": error})
    with open(os.path.join(sdir, "prooflog.jsonl"), "w", newline="\n") as f:
        f.write("".join(json.dumps(b, sort_keys=True, separators=(",", ":")) + "\n" for b in log))
    with open(os.path.join(sdir, "cases.json"), "w", newline="\n") as f:
        f.write(json.dumps(scases, indent=2) + "\n")

    trust = {"production": {"$comment": "Add the relying party's own keys, pinned certificates and TSA certificates here.",
                            "keys": {}, "certificates": [], "tsa_certificates": [], "reviewers": {}, "revocations": []},
             "test": {"$comment": "PUBLISHED TEST KEYS ONLY, derived from fixed seeds in make_conformance.py. "
                                  "The verifier refuses them unless run with --test-vectors.",
                      "keys": {"producer-test-key": pem(PRODUCER), "redactor-test-key": pem(REDACTOR),
                               "eraser-test-key": pem(ERASER)},
                      "certificates": [sha256hex(SIGNER_CERT.public_bytes(serialization.Encoding.DER))],
                      "tsa_certificates": [sha256hex(TSA_CERT.public_bytes(serialization.Encoding.DER))],
                      "reviewers": {
                          OWNER_HINT: {"key": pem(OWNER), "id": OWNER_PARTY["id"], "name": "Test Owner", "role": "owner"},
                          PARTNER_HINT: {"key": pem(PARTNER), "id": PARTNER_PARTY["id"], "name": "Test Partner",
                                         "role": "partner"}},
                      "revocations": [revocation("P-revoked", "2026-12-01T10:30:00Z"),
                                      revocation("P-revoked-later", "2026-12-20T00:00:00Z")]}}
    with open(os.path.join(out, "trust.json"), "w", newline="\n") as f:
        f.write(json.dumps(trust, indent=2) + "\n")
    with open(os.path.join(out, "cases.json"), "w", newline="\n") as f:
        f.write(json.dumps(cases, indent=2) + "\n")
    return cases


if __name__ == "__main__":
    out = sys.argv[1] if len(sys.argv) > 1 else os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "conformance")
    print(f"wrote {len(build(out))} cases to {out}")
