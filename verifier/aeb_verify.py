#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Reference verifier for Agent Evidence Bundles (AEB) v1.

Uses only the Python standard library and the `cryptography` package.
Usage: python3 aeb_verify.py BUNDLE [--trust trust.json] [--require I2,C2] [--json]
BUNDLE may be a .aeb file or an unzipped bundle directory.
"""
import argparse
import base64
import hashlib
import json
import os
import re
import sys
import zipfile
from datetime import datetime

from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519

NS = "https://aeb.invictra.dev/v1/"
MIMETYPE = b"application/vnd.aeb+zip"
SCHEMA_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "schemas")
KINDS = ("agent", "grant", "delegation", "action", "approval", "checkpoint", "custody")
TYPE_KIND = {NS + "record/" + k: k for k in KINDS}
ROLES = {NS + "part/" + r for r in ("records", "disclosures", "attachment", "index")}
PROTECTED_KINDS = {"approval", "checkpoint", "custody"}  # may not hide fields
NO_TOMBSTONE_KINDS = {"approval", "checkpoint", "custody", "grant", "delegation"}  # may not be erased
SEAL_NAME = re.compile(r"seals/(\d{4})\.sigstore\.json")
RECEIPT_NAME = re.compile(r"receipts/(\d{4})\.[a-z0-9][a-z0-9.+-]*")
SIGNOFF_NAME = re.compile(r"signoffs/(\d{4})\.json")
PRED_APPROVAL, PRED_POLICY = NS + "predicate/approval", NS + "predicate/delegation-policy"
PRED_REVOCATION, PRED_SAMPLE = NS + "predicate/policy-revocation", NS + "predicate/sample-review"
RISKS = ("none", "low", "medium", "high", "critical")
MAX_TOTAL_BYTES = 1 << 30  # zip bomb guard

# Published test keys (Ed25519, raw public bytes) used by the conformance suite.
# Bundles signed or timestamped with them are refused unless --test-vectors is given.
TEST_KEYS = {
    "8a88e3dd7409f195fd52db2d3cba5d72ca6709bf1d94121bf3748801b40f6f5c",  # producer
    "8139770ea87d175f56a35466c34c7ecccb8d8a91b4ee37a25df60f5b8fc9b394",  # redactor
    "ed4928c628d1c2c6eae90338905995612959273a5c63f93636c14614ac8737d1",  # timestamp authority
    "ca93ac1705187071d67b83c7ff0efe8108e8ec4530575d7726879333dbdabe7c",  # attacker
    "6e7a1cdd29b0b78fd13af4c5598feff4ef2a97166e3ca6f2e4fbfccd80505bf1",  # certificate signer
    "8a875fff1eb38451577acd5afee405456568dd7c89e090863a0557bc7af49f17",  # eraser
    "ea4a6c63e29c520abef5507b132ec5f9954776aebebe7b92421eea691446d22c",  # owner reviewer
    "1398f62c6d1a457c51ba6a4b5f3dbd2f69fca93216218dc8997e416bd17d93ca",  # partner reviewer
}
TEST_KEY_BANNER = "TEST KEY: signed or timestamped with a published test key. This is NOT evidence."

OID_SIGNED_DATA = "1.2.840.113549.1.7.2"
OID_TSTINFO = "1.2.840.113549.1.9.16.1.4"
OID_CONTENT_TYPE = "1.2.840.113549.1.9.3"
OID_MESSAGE_DIGEST = "1.2.840.113549.1.9.4"
OID_SHA256 = "2.16.840.1.101.3.4.2.1"


def sha256(b):
    return hashlib.sha256(b).digest()


def sha256hex(b):
    return hashlib.sha256(b).hexdigest()


def b64u(b):
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode("ascii")


def b64u_decode(s):
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


def parse_time(s):
    return datetime.fromisoformat(s.replace("Z", "+00:00"))


# ---------- Merkle tree (RFC 9162 section 2.1) ----------

def leaf_hash(type_uri, commitment):
    """RFC 9162 leaf over (record type, SHA-256 of the line). Binding the type lets a
    tombstone prove which type of record it replaced without revealing the record."""
    return sha256(b"\x00" + type_uri.encode("utf-8") + b"\n" + commitment)


def line_leaf(line, obj):
    t = obj.get("type") if isinstance(obj, dict) and isinstance(obj.get("type"), str) else ""
    return leaf_hash(t, sha256(line))


def merkle_root(leaves):
    """Root over a list of leaf hashes; hex string."""
    def mth(xs):
        if not xs:
            return sha256(b"")
        if len(xs) == 1:
            return xs[0]
        k = 1
        while k * 2 < len(xs):
            k *= 2
        return sha256(b"\x01" + mth(xs[:k]) + mth(xs[k:]))
    return mth(list(leaves)).hex()


# ---------- minimal DER (enough for RFC 3161 tokens) ----------

def oid_bytes(dotted):
    parts = [int(p) for p in dotted.split(".")]
    out = bytes([40 * parts[0] + parts[1]])
    for p in parts[2:]:
        chunk = [p & 0x7F]
        p >>= 7
        while p:
            chunk.append(0x80 | (p & 0x7F))
            p >>= 7
        out += bytes(reversed(chunk))
    return out


def der_enc(tag, content):
    n = len(content)
    if n < 0x80:
        return bytes([tag, n]) + content
    lb = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([tag, 0x80 | len(lb)]) + lb + content


def tlv(buf):
    """Split a DER buffer into a list of (tag, value, raw)."""
    out, pos = [], 0
    while pos < len(buf):
        start = pos
        tag = buf[pos]
        if tag & 0x1F == 0x1F:
            raise ValueError("high tag numbers not supported")
        n = buf[pos + 1]
        pos += 2
        if n & 0x80:
            k = n & 0x7F
            if k == 0 or k > 4:
                raise ValueError("bad DER length")
            n = int.from_bytes(buf[pos:pos + k], "big")
            pos += k
        end = pos + n
        if end > len(buf):
            raise ValueError("DER value runs past end")
        out.append((tag, buf[pos:end], buf[start:end]))
        pos = end
    return out


def one(buf, tag):
    items = tlv(buf)
    if len(items) != 1 or items[0][0] != tag:
        raise ValueError("unexpected DER structure")
    return items[0]


# ---------- tiny JSON Schema subset (the schemas only use these keywords) ----------

SUPPORTED_KEYWORDS = {"$schema", "$id", "$defs", "$ref", "$comment", "title", "description",
                      "type", "const", "enum", "pattern", "minLength", "minItems", "minimum",
                      "items", "uniqueItems", "required", "properties", "additionalProperties",
                      "allOf", "examples"}


class Schemas:
    def __init__(self, d=SCHEMA_DIR):
        self.d, self.cache = d, {}

    def load(self, name):
        if name not in self.cache:
            with open(os.path.join(self.d, name), encoding="utf-8") as f:
                self.cache[name] = json.load(f)
        return self.cache[name]

    def validate(self, inst, name):
        out = []
        self._v(inst, self.load(name), name, "$", out)
        return out

    def validate_def(self, inst, name, d):
        out = []
        self._v(inst, {"$ref": f"{name}#/$defs/{d}"}, name, "$", out)
        return out

    def _v(self, x, s, base, path, out):
        if "$ref" in s:
            f, _, frag = s["$ref"].partition("#")
            f = f or base
            t = self.load(f)
            for p in frag.strip("/").split("/") if frag.strip("/") else []:
                t = t[p]
            self._v(x, t, f, path, out)
        for sub in s.get("allOf", []):
            self._v(x, sub, base, path, out)
        if "const" in s and x != s["const"]:
            out.append(f"{path}: must be {s['const']!r}")
        if "enum" in s and x not in s["enum"]:
            out.append(f"{path}: must be one of {s['enum']}")
        if "type" in s:
            types = s["type"] if isinstance(s["type"], list) else [s["type"]]
            if not any(_is_type(x, t) for t in types):
                out.append(f"{path}: expected {s['type']}")
                return
        if isinstance(x, str):
            if "pattern" in s and not re.search(s["pattern"], x):
                out.append(f"{path}: does not match {s['pattern']}")
            if len(x) < s.get("minLength", 0):
                out.append(f"{path}: too short")
        if isinstance(x, list):
            if len(x) < s.get("minItems", 0):
                out.append(f"{path}: needs at least {s['minItems']} items")
            if s.get("uniqueItems") and len({json.dumps(i, sort_keys=True) for i in x}) != len(x):
                out.append(f"{path}: items must be unique")
            if "items" in s:
                for i, v in enumerate(x):
                    self._v(v, s["items"], base, f"{path}[{i}]", out)
        if isinstance(x, dict):
            for k in s.get("required", []):
                if k not in x:
                    out.append(f"{path}: missing member {k!r}")
            props, extra = s.get("properties", {}), s.get("additionalProperties", True)
            for k, v in x.items():
                if k in props:
                    self._v(v, props[k], base, f"{path}.{k}", out)
                elif extra is False:
                    out.append(f"{path}: unexpected member {k!r}")
                elif isinstance(extra, dict):
                    self._v(v, extra, base, f"{path}.{k}", out)
        if _is_type(x, "number") and "minimum" in s and x < s["minimum"]:
            out.append(f"{path}: below minimum {s['minimum']}")


def _is_type(x, t):
    return {
        "object": isinstance(x, dict), "array": isinstance(x, list), "string": isinstance(x, str),
        "boolean": isinstance(x, bool), "null": x is None,
        "integer": isinstance(x, int) and not isinstance(x, bool),
        "number": isinstance(x, (int, float)) and not isinstance(x, bool),
    }[t]


# ---------- report ----------

class Report:
    def __init__(self, path):
        self.path, self.errors, self.warnings, self.timestamps = path, [], [], []
        self.gaps, self.erasures, self.test_key, self.transparency = {}, [], False, "absent"
        self.signoffs = []

    def err(self, code, detail):
        self.errors.append({"code": code, "detail": detail})

    def warn(self, detail):
        self.warnings.append(detail)


def bad_path(n):
    return (n.startswith("/") or "\\" in n or any(ord(c) < 0x20 for c in n)
            or any(seg in ("", ".", "..") for seg in n.split("/")))


def load_bundle(path, rep):
    files = {}
    if os.path.isdir(path):
        for root, dirs, names in os.walk(path):
            for n in dirs + names:
                full = os.path.join(root, n)
                rel = os.path.relpath(full, path).replace(os.sep, "/")
                if os.path.islink(full):
                    rep.err("E_PATH", f"symbolic link not allowed: {rel}")
                elif n in names:
                    with open(full, "rb") as f:
                        files[rel] = f.read()
            dirs[:] = [d for d in dirs if not os.path.islink(os.path.join(root, d))]
        if "mimetype" not in files:
            rep.err("E_MIMETYPE", "missing 'mimetype' file")
    else:
        try:
            z = zipfile.ZipFile(path)
        except (zipfile.BadZipFile, OSError) as e:
            rep.err("E_ZIP", f"not a readable ZIP file: {e}")
            return None
        infos = z.infolist()
        if sum(i.file_size for i in infos) > MAX_TOTAL_BYTES:
            rep.err("E_ZIP", "uncompressed size exceeds verifier limit")
            return None
        if not infos or infos[0].filename != "mimetype" or infos[0].compress_type != zipfile.ZIP_STORED:
            rep.err("E_MIMETYPE", "first ZIP entry must be an uncompressed 'mimetype'")
        for i in infos:
            n = i.filename
            if i.flag_bits & 0x1:
                rep.err("E_ZIP", f"encrypted entry not allowed: {n}")
                continue
            if i.compress_type not in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED):
                rep.err("E_ZIP", f"compression method {i.compress_type} not allowed: {n}")
                continue
            if (i.external_attr >> 16) & 0o170000 == 0o120000:
                rep.err("E_PATH", f"symbolic link not allowed: {n}")
                continue
            if n.endswith("/") and not bad_path(n[:-1]):
                continue
            if bad_path(n):
                rep.err("E_PATH", f"unsafe path: {n!r}")
                continue
            if n in files:
                rep.err("E_ZIP", f"duplicate entry: {n}")
                continue
            try:
                files[n] = z.read(i)
            except (zipfile.BadZipFile, OSError) as e:
                rep.err("E_ZIP", f"cannot read {n}: {e}")
    if "mimetype" in files and files["mimetype"] != MIMETYPE:
        rep.err("E_MIMETYPE", "mimetype content must be exactly application/vnd.aeb+zip")
    return files


def split_lines(data, where, rep):
    if not data:
        return []
    lines = data.split(b"\n")
    if lines[-1] == b"":
        lines.pop()
    else:
        rep.err("E_RECORD", f"{where}: last line must end with LF")
    for n, line in enumerate(lines, 1):
        if not line or b"\r" in line:
            rep.err("E_RECORD", f"{where}:{n}: empty line or CR")
    return lines


def scope_covers(scopes, kind):
    return any(s == "*" or s == kind or (s.endswith(".*") and kind.startswith(s[:-1])) for s in scopes)


# ---------- main checks ----------

def verify(path, trust=None, require=(), schemas=None, test_vectors=False):
    """trust: {"production": {...}, "test": {...}}; the test section is used only with test_vectors."""
    trust = trust or {}
    trust = merge_trust(trust, test_vectors)
    rep = Report(path)
    sch = schemas or Schemas()
    files = load_bundle(path, rep)
    if files is None:
        return finish(rep, None, None, {})
    mbytes = files.get("manifest.json")
    if mbytes is None:
        rep.err("E_MANIFEST", "missing manifest.json")
        return finish(rep, None, None, {})
    try:
        m = json.loads(mbytes.decode("utf-8"))
    except (UnicodeDecodeError, ValueError) as e:
        rep.err("E_MANIFEST", f"manifest.json is not JSON: {e}")
        return finish(rep, None, None, {})
    if not isinstance(m, dict) or not re.fullmatch(r"1\.\d+", str(m.get("aeb", ""))):
        rep.err("E_VERSION", f"unsupported AEB version {m.get('aeb') if isinstance(m, dict) else None!r}")
        return finish(rep, None, None, {})
    errs = sch.validate(m, "manifest.schema.json")
    for e in errs:
        rep.err("E_MANIFEST", e)
    if errs:
        return finish(rep, None, None, {})
    claims = m.get("claims", {})

    # parts: presence, digests, criticality
    listed, known_parts = set(), []
    for p in m["parts"]:
        pp = p["path"]
        if pp in listed:
            rep.err("E_MANIFEST", f"part listed twice: {pp}")
            continue
        listed.add(pp)
        if bad_path(pp) or pp in ("mimetype", "manifest.json") or pp.startswith(("seals/", "receipts/")):
            rep.err("E_PATH", f"part path not allowed: {pp!r}")
            continue
        data = files.get(pp)
        if p["role"] not in ROLES:
            if p["critical"]:
                rep.err("E_CRITICAL_PART", f"unknown critical part role {p['role']} at {pp}")
            else:
                rep.warn(f"ignored unknown ancillary part {pp} ({p['role']})")
        if data is None:
            if p["critical"]:
                rep.err("E_PART_MISSING", f"listed part missing: {pp}")
            else:
                rep.warn(f"listed ancillary part missing: {pp}")
            continue
        if sha256hex(data) != p["digest"]["sha256"] or len(data) != p["size"]:
            rep.err("E_PART_DIGEST", f"digest or size mismatch: {pp}")
            continue
        if p["role"] in ROLES:
            known_parts.append((p, data))
    for n in files:
        if (n not in listed and n not in ("mimetype", "manifest.json")
                and not SEAL_NAME.fullmatch(n) and not RECEIPT_NAME.fullmatch(n) and not SIGNOFF_NAME.fullmatch(n)):
            rep.err("E_UNLISTED", f"file not listed in manifest: {n}")

    # records, tombstones and Merkle tree
    leaves, records, tombstones = [], [], []
    for p, data in known_parts:
        if p["role"] != NS + "part/records":
            continue
        for n, line in enumerate(split_lines(data, p["path"], rep), 1):
            where = f"{p['path']}:{n}"
            try:
                obj = json.loads(line.decode("utf-8"))
            except (UnicodeDecodeError, ValueError):
                obj = None
            if isinstance(obj, dict) and "tombstone" in obj:
                errs = sch.validate(obj, "tombstone.schema.json")
                for e in errs:
                    rep.err("E_TOMBSTONE", f"{where}: {e}")
                if errs:
                    leaves.append(line_leaf(line, obj))
                    continue
                ts = obj["tombstone"]
                leaves.append(leaf_hash(ts["type"], bytes.fromhex(ts["commitment"])))
                tombstones.append((len(leaves) - 1, ts, where))
                continue
            leaves.append(line_leaf(line, obj))
            if obj is None:
                rep.err("E_RECORD", f"{where}: not a UTF-8 JSON value")
            elif not isinstance(obj, dict):
                rep.err("E_RECORD", f"{where}: record must be a JSON object")
            else:
                records.append((len(leaves) - 1, obj, where))
    mk = m["merkle"]
    if mk["leaf_count"] != len(leaves) or mk["root"] != merkle_root(leaves):
        rep.err("E_MERKLE", f"Merkle root or leaf count does not match the {len(leaves)} record lines")

    by_id, known = {}, []
    for idx, r, where in records:
        if r.get("crit"):
            rep.err("E_CRITICAL_RECORD", f"{where}: unsupported critical extensions {r['crit']}")
        kind = TYPE_KIND.get(r.get("type"))
        if kind is None:
            if r.get("critical") is True:
                rep.err("E_CRITICAL_RECORD", f"{where}: unknown critical record type {r.get('type')!r}")
            else:
                rep.warn(f"{where}: ignored unknown record type {r.get('type')!r}")
            continue
        for e in sch.validate(r, f"{kind}.schema.json"):
            rep.err("E_RECORD", f"{where}: {e}")
        rid = r.get("id")
        if rid in by_id:
            rep.err("E_DUP_ID", f"{where}: duplicate record id {rid}")
        by_id[rid] = (kind, r)
        known.append((idx, kind, r))

    check_disclosures(known_parts, known, sch, rep)
    check_tombstones(tombstones, by_id, rep)
    check_evidence_refs(known, m, known_parts, rep)

    for idx, kind, r in known:
        if kind == "checkpoint":
            n = r.get("leaf_count")
            if not isinstance(n, int) or n > idx or merkle_root(leaves[:n]) != r.get("merkle_root"):
                rep.err("E_CHECKPOINT", f"checkpoint {r.get('id')} does not match the preceding records")
    if not any(k == "custody" and r.get("event") == "created" for _, k, r in known):
        rep.err("E_CUSTODY_MISSING", "no custody record with event 'created'")

    integrity = check_seals(files, m, mbytes, leaves, trust, sch, rep)  # run even if invalid, to report every problem
    check_signoffs(files, m, leaves, trust, sch, rep)
    if tombstones and not any(SEAL_NAME.fullmatch(n) for n in files):
        rep.err("E_TOMBSTONE", "a bundle with erased records must be sealed after the erasure")
    if rep.test_key and not test_vectors:
        rep.err("E_TEST_KEY", TEST_KEY_BANNER + " Run with --test-vectors to check it as a test vector.")
    elif rep.test_key:
        rep.warn(TEST_KEY_BANNER)
    coverage = compute_coverage(known, by_id, rep) if not rep.errors else None
    if not rep.errors:
        for want in [claims.get("integrity"), claims.get("coverage")]:
            check_level(want, integrity, coverage, "E_CLAIM", "claimed", rep)
        for want in require:
            check_level(want, integrity, coverage, "E_REQUIRE", "required", rep)
    return finish(rep, integrity, coverage, claims)


def merge_trust(trust, test_vectors):
    """One flat view of the production section, plus the test section in test-vector mode."""
    sections = [trust.get("production", {})] + ([trust.get("test", {})] if test_vectors else [])
    out = {"keys": {}, "certificates": [], "tsa_certificates": [], "reviewers": {}, "revocations": []}
    for s in sections:
        for k in ("keys", "reviewers"):
            out[k].update(s.get(k, {}))
        for k in ("certificates", "tsa_certificates", "revocations"):
            out[k] += s.get(k, [])
    return out


# ---------- sign-off profile (SPEC 17) and sample reviews (SPEC 18) ----------

def open_signed(doc, pred_type, pred_def, trust, sch, rep, where):
    """Check a signed file's shape, statement and signature. Returns (statement, reviewer entry or None,
    hint) or None after recording an error. A reviewer entry means a human's key; None means a machine key."""
    errs = sch.validate_def(doc, "signoff.schema.json", "signed")
    st = None
    if not errs:
        try:
            payload = base64.b64decode(doc["dsseEnvelope"]["payload"], validate=True)
            st = json.loads(payload.decode("utf-8"))
        except (ValueError, UnicodeDecodeError) as e:
            errs = [f"payload is not base64 JSON: {e}"]
    if st is not None:
        errs = sch.validate_def(st, "signoff.schema.json", "statement")
        if not errs and st["predicateType"] != pred_type:
            errs = [f"predicateType must be {pred_type}"]
        errs = errs or sch.validate_def(st["predicate"], "signoff.schema.json", pred_def)
    if errs:
        for e in errs:
            rep.err("E_SIGNOFF", f"{where}: {e}")
        return None
    pt = doc["dsseEnvelope"]["payloadType"].encode()
    pae = b"DSSEv1 %d %b %d %b" % (len(pt), pt, len(payload), payload)
    sigs = [base64.b64decode(s["sig"]) for s in doc["dsseEnvelope"]["signatures"]]
    for k in TEST_KEYS:
        if any(verify_sig(ed25519.Ed25519PublicKey.from_public_bytes(bytes.fromhex(k)), sg, pae) for sg in sigs):
            rep.test_key = True
    hint = doc["publicKey"]["hint"]
    reviewer = trust["reviewers"].get(hint)
    pem = reviewer["key"] if reviewer else trust["keys"].get(hint)
    if not pem:
        rep.err("E_SIGNOFF_KEY", f"{where}: key {hint!r} is not a trusted reviewer or machine key")
        return None
    key = serialization.load_pem_public_key(pem.encode())
    if not any(verify_sig(key, sg, pae) for sg in sigs):
        rep.err("E_SIGNATURE", f"{where}: signature does not verify with key {hint!r}")
        return None
    return st, reviewer, hint


def revocations(trust, sch, rep):
    """{policy_id: revocation time} from owner-signed revocations in the trust file."""
    out = {}
    for i, doc in enumerate(trust["revocations"]):
        opened = open_signed(doc, PRED_REVOCATION, "revocation", trust, sch, rep, f"trust revocations[{i}]")
        if opened and opened[1] and opened[1].get("role") == "owner":
            p = opened[0]["predicate"]
            out[p["policy_id"]] = min(p["time"], out.get(p["policy_id"], p["time"]))
        elif opened:
            rep.err("E_SIGNOFF_KEY", f"trust revocations[{i}]: only an owner reviewer may revoke a policy")
    return out


def batch_leaf(item_bytes):
    return sha256(b"\x00" + item_bytes)


def inclusion_root(leaf, index, size, path):
    """RFC 9162 2.1.3.2: the root an inclusion path leads to, or None if the path has the wrong shape."""
    if not 0 <= index < size:
        return None
    fn, sn, r = index, size - 1, leaf
    for p in path:
        if sn == 0:
            return None
        if fn & 1 or fn == sn:
            r = sha256(b"\x01" + p + r)
            while not fn & 1 and fn != 0:
                fn, sn = fn >> 1, sn >> 1
        else:
            r = sha256(b"\x01" + r + p)
        fn, sn = fn >> 1, sn >> 1
    return r if sn == 0 else None


def check_signoffs(files, m, leaves, trust, sch, rep):
    names = sorted(n for n in files if SIGNOFF_NAME.fullmatch(n))
    if names != [f"signoffs/{i:04d}.json" for i in range(len(names))]:
        rep.err("E_SIGNOFF", "sign-off files must be numbered 0000, 0001, ... without gaps")
        return
    revoked = revocations(trust, sch, rep) if names else {}
    for n in names:
        try:
            doc = json.loads(files[n].decode("utf-8"))
        except (UnicodeDecodeError, ValueError) as e:
            rep.err("E_SIGNOFF", f"{n}: not JSON: {e}")
            continue
        opened = open_signed(doc, PRED_APPROVAL, "approval", trust, sch, rep, n)
        if not opened:
            continue
        st, reviewer, hint = opened
        pr = st["predicate"]
        item = pr
        if pr["scope"] == "batch":
            try:
                ib = doc["item"].encode("utf-8")
                item = json.loads(ib)
                top = inclusion_root(batch_leaf(ib), doc["index"], pr["size"], [bytes.fromhex(x) for x in doc["path"]])
            except (KeyError, ValueError, TypeError):
                top = None
            if top is None or top.hex() != pr["root"]:
                rep.err("E_SIGNOFF", f"{n}: this bundle's item is not in the signed batch (bad inclusion proof)")
                continue
        errs = sch.validate_def(item, "signoff.schema.json", "item")
        for e in errs:
            rep.err("E_SIGNOFF", f"{n}: item {e}")
        if errs:
            continue
        lc = item["leaf_count"]
        if item["bundle_id"] != m["bundle_id"] or lc > len(leaves) or merkle_root(leaves[:lc]) != item["root"]:
            rep.err("E_SIGNOFF", f"{n}: signed root does not match this bundle's first {lc} records (changed after sign-off?)")
            continue
        if lc < len(leaves):
            rep.warn(f"{n}: {len(leaves) - lc} record(s) were added after this sign-off and are not covered by it")
        entry = {"file": n, "scope": pr["scope"], "decision": pr["decision"], "time": pr["time"],
                 "conclusion": item["conclusion"], "covers": lc, "of": len(leaves)}
        if "opinion" in item:
            o = item["opinion"]
            names = {r.get("id"): r.get("name") for r in trust["reviewers"].values()}
            entry["opinion"] = {"written_by": names.get(o["written_by"]["id"]) or o["written_by"]["id"],
                                "method": o["method"], "label": o.get("label")}
        if "policy" in item:
            pol = check_policy(doc, item, pr, hint, reviewer, revoked, trust, sch, rep, n)
            if pol is None:
                continue
            entry.update(kind="policy", by=hint, policy=pol)
        else:
            if reviewer is None:
                rep.err("E_SIGNOFF_MACHINE", f"{n}: signed by machine key {hint!r}; an approval without a policy needs a human reviewer's key")
                continue
            if pr["approver"]["kind"] != "human" or pr["approver"]["id"] != reviewer.get("id"):
                rep.err("E_SIGNOFF_KEY", f"{n}: key {hint!r} belongs to reviewer {reviewer.get('id')!r}, not approver {pr['approver']['id']!r}")
                continue
            if "opinion" in item and item["opinion"]["written_by"]["kind"] != "human":
                rep.err("E_SIGNOFF", f"{n}: the opinion must be written by a human")
                continue
            entry.update(kind="human", by=reviewer.get("name") or reviewer.get("id"), role=reviewer.get("role"),
                         reviewer=reviewer.get("id"))
        rep.signoffs.append(entry)


def check_policy(doc, item, pr, hint, reviewer, revoked, trust, sch, rep, n):
    """A machine sign-off under a delegation policy signed by an owner. Returns what to report, or None."""
    if "policy" not in doc:
        rep.err("E_POLICY", f"{n}: names policy {item['policy']!r} but does not carry it")
        return None
    opened = open_signed(doc["policy"], PRED_POLICY, "policy", trust, sch, rep, f"{n} policy")
    if not opened:
        return None
    pst, owner, _ = opened
    p = pst["predicate"]
    if not owner or owner.get("role") != "owner" or p["issuer"]["id"] != owner.get("id"):
        rep.err("E_POLICY", f"{n}: policy {p['policy_id']!r} is not signed by its issuer as an owner reviewer")
        return None
    if p["policy_id"] != item["policy"] or reviewer is not None or hint != p["delegate"] or pr["approver"]["kind"] == "human":
        rep.err("E_POLICY", f"{n}: not signed by the machine key policy {p['policy_id']!r} delegates to, as a non-human approver")
        return None
    t = pr["time"]
    if not p["not_before"] <= t < p["expires"]:
        rep.err("E_POLICY_EXPIRED", f"{n}: sealed at {t}, outside policy {p['policy_id']!r} ({p['not_before']} to {p['expires']})")
        return None
    rv = revoked.get(p["policy_id"])
    if rv and rv <= t:
        rep.err("E_POLICY_REVOKED", f"{n}: policy {p['policy_id']!r} was revoked at {rv}, before this seal ({t})")
        return None
    if rv:
        rep.warn(f"{n}: policy {p['policy_id']!r} was revoked later, at {rv}")
    out_of_scope = [why for why, bad in (
        ("the opinion needs a human", "opinion" in item),
        ("finding classes outside the policy", not set(item.get("classes") or ["?"]) <= set(p["classes"])),
        ("risk above the policy limit", RISKS.index(item.get("risk", "critical")) > RISKS.index(p["max_risk"])),
        ("subject not named in the policy", item.get("subject") not in p["subjects"])) if bad]
    if out_of_scope:
        rep.err("E_POLICY_SCOPE", f"{n}: outside policy {p['policy_id']!r}: " + "; ".join(out_of_scope))
        return None
    return {"id": p["policy_id"], "signed_by": owner.get("name") or owner.get("id"), "expires": p["expires"],
            "revoked": rv}


def select_sample(head, population, size):
    """The sample a seed picks: the `size` bundle ids with the lowest SHA-256(head "\n" id), lowest first."""
    return sorted(population, key=lambda b: sha256hex(f"{head}\n{b}".encode("utf-8")))[:size]


def verify_sample_review(doc, trust=None, log_lines=None, test_vectors=False, schemas=None):
    """Check a signed sample review (SPEC 18). log_lines: lines of the public log the seed names, if available."""
    trust = merge_trust(trust or {}, test_vectors)
    rep, sch = Report("sample review"), schemas or Schemas()
    opened = open_signed(doc, PRED_SAMPLE, "sample_review", trust, sch, rep, "sample review")
    out = {"valid": False, "reviewer": None, "sample": [], "seed_checked": False}
    if opened:
        st, reviewer, hint = opened
        p = st["predicate"]
        out["sample"], out["period"] = p["sample"], p["period"]
        if reviewer is None:
            rep.err("E_SIGNOFF_MACHINE", f"signed by machine key {hint!r}; a sample review needs a human reviewer's key")
        elif p["reviewer"]["id"] != reviewer.get("id") or p["reviewer"]["kind"] != "human":
            rep.err("E_SIGNOFF_KEY", f"key {hint!r} belongs to {reviewer.get('id')!r}, not reviewer {p['reviewer']['id']!r}")
        else:
            out["reviewer"] = reviewer.get("name") or reviewer.get("id")
        if p["population"] != sorted(p["population"]):
            rep.err("E_SAMPLE", "population must be sorted")
        if p["sample"] != select_sample(p["seed"]["head"], p["population"], p["size"]):
            rep.err("E_SAMPLE", "sample is not the one the seed picks from the population")
        if sorted(r["bundle_id"] for r in p["results"]) != sorted(p["sample"]):
            rep.err("E_SAMPLE", "results must cover exactly the sampled bundles")
        if log_lines is not None:
            heads = {}
            for ln in log_lines:
                try:
                    b = json.loads(ln)
                    heads[b["date"]] = b["hash"]
                except (ValueError, KeyError, TypeError):
                    continue
            if heads.get(p["seed"]["date"]) != p["seed"]["head"]:
                rep.err("E_SAMPLE_SEED", f"seed head is not the log's head for {p['seed']['date']}")
            out["seed_checked"] = True
    if rep.test_key and not test_vectors:
        rep.err("E_TEST_KEY", TEST_KEY_BANNER)
    out.update(valid=not rep.errors, errors=rep.errors, warnings=rep.warnings, test_key=rep.test_key)
    return out


def check_tombstones(tombstones, by_id, rep):
    for idx, ts, where in tombstones:
        kind = TYPE_KIND.get(ts["type"])
        if kind in NO_TOMBSTONE_KINDS:
            rep.err("E_PROTECTED", f"{where}: {kind} records can never be erased")
            continue
        k, c = by_id.get(ts["erasure"], (None, None))
        if k != "custody" or c.get("event") != "erased" or ts["commitment"] not in c.get("erased", []):
            rep.err("E_TOMBSTONE", f"{where}: no custody record {ts['erasure']} with event 'erased' lists this commitment")
            continue
        if not c.get("legal_basis") or not c.get("request_id"):
            rep.err("E_TOMBSTONE", f"{where}: erasure custody record must give legal_basis and request_id")
            continue
        rep.erasures.append({"type": ts["type"], "commitment": ts["commitment"], "by": c["actor"]["id"],
                             "time": c["time"], "legal_basis": c["legal_basis"], "request_id": c["request_id"]})


def check_evidence_refs(known, m, known_parts, rep):
    """Actions may embed external audit records (for example a DSSE envelope with the
    draft-gilda agent-audit-record predicate) as attachments referenced by digest."""
    attachments = {p["digest"]["sha256"]: d for p, d in known_parts if p["role"] == NS + "part/attachment"}
    for _, kind, r in known:
        for ref in r.get("evidence", []) if kind == "action" else []:
            data = attachments.get(ref["digest"]["sha256"])
            if data is None:
                rep.err("E_EVIDENCE_REF", f"action {r['id']}: evidence {ref['digest']['sha256'][:12]}... is not an attachment")
                continue
            if "predicate_type" in ref:
                try:
                    env = json.loads(data.decode("utf-8"))
                    st = json.loads(base64.b64decode(env["payload"]))
                    ok = st.get("predicateType") == ref["predicate_type"]
                except (ValueError, KeyError, TypeError, AttributeError, UnicodeDecodeError):
                    ok = False
                if not ok:
                    rep.err("E_EVIDENCE_REF", f"action {r['id']}: evidence is not a DSSE in-toto envelope with predicate {ref['predicate_type']}")


def check_disclosures(known_parts, known, sch, rep):
    owner = {}
    for _, kind, r in known:
        sd = r.get("_sd", [])
        if sd and kind in PROTECTED_KINDS:
            rep.err("E_PROTECTED", f"{kind} record {r.get('id')} must not hide fields (_sd)")
        for d in sd:
            if d in owner:
                rep.err("E_DISCLOSURE", f"_sd digest used twice: {d}")
            owner[d] = (kind, r)
    disclosed = set()
    for p, data in known_parts:
        if p["role"] != NS + "part/disclosures":
            continue
        for n, line in enumerate(split_lines(data, p["path"], rep), 1):
            where = f"{p['path']}:{n}"
            try:
                obj = json.loads(line.decode("utf-8"))
            except (UnicodeDecodeError, ValueError):
                rep.err("E_DISCLOSURE", f"{where}: not JSON")
                continue
            errs = sch.validate(obj, "disclosure.schema.json")
            for e in errs:
                rep.err("E_DISCLOSURE", f"{where}: {e}")
            if errs:
                continue
            dg = b64u(sha256(obj["disclosure"].encode("ascii")))
            kind, r = owner.get(dg, (None, None))
            if r is None or r.get("id") != obj["record"]:
                rep.err("E_DISCLOSURE", f"{where}: disclosure does not match any _sd digest of record {obj['record']}")
                continue
            if dg in disclosed:
                rep.err("E_DISCLOSURE", f"{where}: disclosure repeated")
                continue
            try:
                salt, name, _value = json.loads(b64u_decode(obj["disclosure"]))
                ok = isinstance(salt, str) and len(salt) >= 22 and isinstance(name, str)
            except (ValueError, TypeError):
                ok = False
            if not ok:
                rep.err("E_DISCLOSURE", f"{where}: disclosure must be [salt (>= 128 bits), name, value]")
                continue
            schema = sch.load(f"{kind}.schema.json")
            fixed = set(schema.get("required", [])) | set(sch.load("common.schema.json")["$defs"]["record"]["required"])
            if name in fixed or name in r or name in ("_sd", "crit", "ext"):
                rep.err("E_PROTECTED", f"{where}: field {name!r} of {kind} records cannot be selectively disclosed")
            disclosed.add(dg)
    logged = set()
    for _, kind, r in known:
        if kind == "custody" and r.get("event") == "redacted":
            logged.update(r.get("redacted", []))
    for dg, (kind, r) in owner.items():
        if dg not in disclosed and dg not in logged:
            rep.err("E_REDACTION_UNLOGGED", f"field of {kind} record {r.get('id')} is withheld but no custody record logs it")


def compute_coverage(known, by_id, rep):
    def get(rid, kind):
        v = by_id.get(rid)
        return v[1] if v and v[0] == kind else None

    actions = [r for _, k, r in known if k == "action"]
    delegations = [r for _, k, r in known if k == "delegation"]
    approvals = {}
    for _, k, r in known:
        if k == "approval":
            approvals.setdefault(r["action"], set()).add(r.get("decision"))
    gaps = {1: [], 2: [], 3: []}
    if not actions:
        gaps[1].append("no action records")
    for a in actions:
        if not get(a["agent"], "agent"):
            gaps[1].append(f"action {a['id']}: agent record missing")
        g = get(a.get("grant"), "grant")
        if g is None:
            gaps[2].append(f"action {a['id']}: no grant record")
        elif not authorized(a, g, delegations):
            gaps[2].append(f"action {a['id']}: not within grant {g['id']} (scope, time or agent)")
        # an approved decision is needed, except a denied action may rest on any recorded decision (ask, reject, deny)
        if a.get("approval_required") and not ("approved" in approvals.get(a["id"], ())
                                               or (a.get("outcome") == "denied" and a["id"] in approvals)):
            gaps[2].append(f"action {a['id']}: requires approval but no approved decision is recorded")
        if "input_digest" not in a or "output_digest" not in a:
            gaps[3].append(f"action {a['id']}: input or output digest missing")
    if not any(k == "checkpoint" for _, k, _ in known):
        gaps[3].append("no checkpoint record")
    for d in delegations:
        g = get(d["grant"], "grant")
        if g is None or not all(scope_covers(g["scope"], s) for s in d["scope"]):
            gaps[3].append(f"delegation {d['id']}: scope not within its grant")
    rep.gaps = {f"C{k}": v for k, v in gaps.items() if v}
    level = 0
    for c in (1, 2, 3):
        if gaps[c]:
            break
        level = c
    return f"C{level}"


def authorized(a, g, delegations):
    if not scope_covers(g["scope"], a["kind"]):
        return False
    t = parse_time(a["time"])
    if ("not_before" in g and t < parse_time(g["not_before"])) or ("expires" in g and t >= parse_time(g["expires"])):
        return False
    agents, grew = {g["agent"]}, True
    while grew:  # follow delegation chains under this grant
        grew = False
        for d in delegations:
            if d["grant"] == g["id"] and d["from"] in agents and d["to"] not in agents and scope_covers(d["scope"], a["kind"]):
                agents.add(d["to"])
                grew = True
    return a["agent"] in agents


# ---------- seals: DSSE + in-toto in Sigstore bundle v0.3, RFC 3161 ----------

def check_seals(files, m, mbytes, leaves, trust, sch, rep):
    names = sorted(n for n in files if SEAL_NAME.fullmatch(n))
    if not names:
        return "I1"
    if names != [f"seals/{i:04d}.sigstore.json" for i in range(len(names))]:
        rep.err("E_SEAL", "seal files must be numbered 0000, 0001, ... without gaps")
        return None
    all_signed, timestamped, prev = True, False, None
    for i, n in enumerate(names):
        raw = files[n]
        try:
            b = json.loads(raw.decode("utf-8"))
            errs = sch.validate(b, "sigstore-bundle.schema.json")
            payload = base64.b64decode(b["dsseEnvelope"]["payload"], validate=True) if not errs else b""
            st = json.loads(payload.decode("utf-8")) if not errs else None
            errs += sch.validate(st, "seal-statement.schema.json") if st is not None else []
        except (ValueError, UnicodeDecodeError, KeyError, TypeError) as e:
            errs = [str(e)]
        if errs:
            for e in errs:
                rep.err("E_SEAL", f"{n}: {e}")
            return None
        pr = st["predicate"]
        if pr["bundle_id"] != m["bundle_id"] or pr["sequence"] != i or pr["previous"] != prev:
            rep.err("E_SEAL", f"{n}: bundle id, sequence or previous-seal link is wrong")
        if pr["leaf_count"] > len(leaves) or merkle_root(leaves[:pr["leaf_count"]]) != pr["merkle_root"]:
            rep.err("E_SEAL", f"{n}: sealed Merkle root does not match the first {pr['leaf_count']} records")
        if i == len(names) - 1:
            subj = {s["name"]: s["digest"].get("sha256") for s in st["subject"]}
            if pr["leaf_count"] != len(leaves):
                rep.err("E_SEAL", f"{n}: last seal does not cover all records")
            if subj.get("manifest.json") != sha256hex(mbytes):
                rep.err("E_SEAL", f"{n}: last seal does not cover this manifest.json")
        sig = verify_dsse(b, payload, trust, rep, n)
        all_signed = all_signed and sig is not None
        if i == len(names) - 1 and sig is not None:
            timestamped = check_timestamps(b, sig, trust, rep, n)
        prev = sha256hex(raw)
    for r in sorted(n for n in files if RECEIPT_NAME.fullmatch(n)):
        num = int(RECEIPT_NAME.fullmatch(r).group(1))
        if num >= len(names):
            rep.err("E_RECEIPT", f"{r}: no seal {num:04d} for this receipt")
        elif num == len(names) - 1:
            # shortcut: no receipt format is final yet, so no receipt is ever checked (SPEC 7.5)
            rep.transparency = "unverified"
            rep.warn(f"{r}: transparency receipt present but its format is provisional; I3 unverified")
    if rep.errors:
        return None
    return "I2" if all_signed and timestamped else "I1"


def verify_sig(key, sig, data):
    try:
        if isinstance(key, ed25519.Ed25519PublicKey):
            key.verify(sig, data)
        elif isinstance(key, ec.EllipticCurvePublicKey):
            key.verify(sig, data, ec.ECDSA(hashes.SHA256()))
        else:
            return False
        return True
    except InvalidSignature:
        return False


def verify_dsse(b, payload, trust, rep, n):
    """Return the verified signature bytes, or None."""
    vm, env = b["verificationMaterial"], b["dsseEnvelope"]
    pt = env["payloadType"].encode()
    pae = b"DSSEv1 %d %b %d %b" % (len(pt), pt, len(payload), payload)
    for s in env["signatures"]:  # detect published test keys whatever the trust file says
        for k in TEST_KEYS:
            if verify_sig(ed25519.Ed25519PublicKey.from_public_bytes(bytes.fromhex(k)), base64.b64decode(s["sig"]), pae):
                rep.test_key = True
    if "publicKey" in vm:
        pem = trust.get("keys", {}).get(vm["publicKey"]["hint"])
        if not pem:
            rep.warn(f"{n}: key {vm['publicKey']['hint']!r} is not in the trust file; signature not checked")
            return None
        key = serialization.load_pem_public_key(pem.encode())
    elif "certificate" in vm:
        der = base64.b64decode(vm["certificate"]["rawBytes"])
        if sha256hex(der) not in trust.get("certificates", []):
            rep.warn(f"{n}: signing certificate is not pinned in the trust file; signature not checked")
            return None
        key = x509.load_der_x509_certificate(der).public_key()
    else:
        rep.err("E_SEAL", f"{n}: no publicKey or certificate in verificationMaterial")
        return None
    for s in env["signatures"]:
        sig = base64.b64decode(s["sig"])
        if verify_sig(key, sig, pae):
            return sig
    rep.err("E_SIGNATURE", f"{n}: no DSSE signature verifies with the trusted key")
    return None


def check_timestamps(b, sig, trust, rep, n):
    tss = b["verificationMaterial"].get("timestampVerificationData", {}).get("rfc3161Timestamps", [])
    if not tss:
        rep.warn(f"{n}: no RFC 3161 timestamp, so I2 is not reached")
        return False
    good = False
    for t in tss:
        try:
            trusted, gen, is_test = check_rfc3161(base64.b64decode(t["signedTimestamp"]), sig, trust)
            rep.test_key = rep.test_key or is_test
        except (ValueError, KeyError, IndexError, StopIteration) as e:
            rep.err("E_TIMESTAMP", f"{n}: {e}")
            continue
        rep.timestamps.append(gen)
        if trusted:
            good = True
        else:
            rep.warn(f"{n}: timestamp authority certificate is not in the trust file")
    return good


def check_rfc3161(tok, sig, trust):
    """Check an RFC 3161 TimeStampToken over `sig`. Returns (tsa_trusted, genTime)."""
    ci = tlv(one(tok, 0x30)[1])
    if ci[0] != (0x06, oid_bytes(OID_SIGNED_DATA), ci[0][2]) or ci[1][0] != 0xA0:
        raise ValueError("timestamp is not CMS SignedData")
    sd = tlv(one(ci[1][1], 0x30)[1])
    encap = tlv(sd[2][1])
    if encap[0][1] != oid_bytes(OID_TSTINFO):
        raise ValueError("timestamp content is not TSTInfo")
    tst_der = one(encap[1][1], 0x04)[1]
    certs = next(x for x in sd[3:-1] if x[0] == 0xA0)
    cert_der = tlv(certs[1])[0][2]
    si = tlv(one(sd[-1][1], 0x30)[1])
    attrs = next(x for x in si if x[0] == 0xA0)
    signature = [x for x in si if x[0] == 0x04][-1][1]
    md = None
    for attr in tlv(attrs[1]):
        a = tlv(attr[1])
        if a[0][1] == oid_bytes(OID_MESSAGE_DIGEST):
            md = one(a[1][1], 0x04)[1]
    if md != sha256(tst_der):
        raise ValueError("timestamp messageDigest does not match TSTInfo")
    tst = tlv(one(tst_der, 0x30)[1])
    mi = tlv(tst[2][1])
    if tlv(mi[0][1])[0][1] != oid_bytes(OID_SHA256) or mi[1][1] != sha256(sig):
        raise ValueError("timestamp does not cover the seal signature")
    cert = x509.load_der_x509_certificate(cert_der)
    if not verify_sig(cert.public_key(), signature, b"\x31" + attrs[2][1:]):
        raise ValueError("timestamp authority signature does not verify")
    gen = tst[4][1].decode("ascii")
    pub = cert.public_key()
    is_test = isinstance(pub, ed25519.Ed25519PublicKey) and pub.public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw).hex() in TEST_KEYS
    return sha256hex(cert_der) in trust.get("tsa_certificates", []), gen, is_test


# ---------- levels and output ----------

def check_level(want, integrity, coverage, code, verb, rep):
    if not want:
        return
    have = integrity if want[0] == "I" else coverage
    if have is None or int(have[1]) >= int(want[1]):
        return
    if want == "I3" and have == "I2" and rep.transparency == "unverified" and code == "E_CLAIM":
        rep.warn("I3 claimed: receipt present but unverified, so I2 is reported")
        return
    rep.err(code, f"{want} {verb} but only {have} reached"
            + (" (transparency receipt unverified)" if want == "I3" and rep.transparency == "unverified" else ""))


def finish(rep, integrity, coverage, claims):
    valid = not rep.errors
    return {
        "bundle": rep.path, "valid": valid,
        "integrity": integrity if valid else None, "coverage": coverage if valid else None,
        "claims": claims, "coverage_gaps": rep.gaps if valid else {},
        "transparency": rep.transparency, "erasures": rep.erasures if valid else [], "test_key": rep.test_key,
        "timestamps": rep.timestamps, "signoffs": rep.signoffs if valid else [],
        "errors": rep.errors, "warnings": rep.warnings,
    }


def mapping_status(d=os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "mappings")):
    """Status of each OSCAL mapping file: title, version, status, reviewer."""
    out = []
    for n in sorted(os.listdir(d)) if os.path.isdir(d) else []:
        if not n.endswith(".json"):
            continue
        with open(os.path.join(d, n), encoding="utf-8") as f:
            md = json.load(f)["mapping-collection"]["metadata"]
        props = {p["name"]: p["value"] for p in md.get("props", [])}
        out.append({"file": n, "title": md["title"], "version": md["version"],
                    "status": props.get("review-status", "unknown"), "reviewer": props.get("reviewer", "")})
    return out


def signoff_line(so):
    what = f"{so['decision']} over {so['covers']} of {so['of']} records ({so['scope']}): {so['conclusion']}"
    if so["kind"] == "policy":
        p = so["policy"]
        line = (f"sealed under policy {p['id']} (signed by {p['signed_by']}, expires {p['expires']}"
                + (f", revoked {p['revoked']}" if p["revoked"] else "") + f"), {what}")
    else:
        line = f"signed off by {so['by']} ({so['role']}), {what}"
    o = so.get("opinion")
    return line + (f"; opinion written by {o['written_by']}" + (f", {o['label']}" if o.get("label") else "") if o else "")


def main(argv=None):
    ap = argparse.ArgumentParser(description="Verify an Agent Evidence Bundle (AEB v1).")
    ap.add_argument("bundle", nargs="?")
    ap.add_argument("--sample-review", metavar="FILE", help="check a signed sample review instead of a bundle (SPEC 18)")
    ap.add_argument("--log", metavar="FILE", help="with --sample-review: the public log (JSON lines with date and hash) its seed names")
    ap.add_argument("--trust", help="JSON file with trusted keys, certificates and TSA certificates")
    ap.add_argument("--require", default="", help="comma-separated minimum levels, e.g. I2,C2")
    ap.add_argument("--json", action="store_true", help="print the full JSON report")
    ap.add_argument("--test-vectors", action="store_true",
                    help="accept bundles signed with the published test keys (conformance testing only)")
    ap.add_argument("--mappings", action="store_true", help="also print the review status of the regulation mappings")
    a = ap.parse_args(argv)
    trust = {}
    if a.trust:
        with open(a.trust, encoding="utf-8") as f:
            trust = json.load(f)
    if a.sample_review:
        with open(a.sample_review, encoding="utf-8") as f:
            doc = json.load(f)
        lines = None
        if a.log:
            with open(a.log, encoding="utf-8") as f:
                lines = f.read().splitlines()
        r = verify_sample_review(doc, trust, lines, a.test_vectors)
        if a.json:
            print(json.dumps(r, indent=2))
        else:
            print(f"{a.sample_review}: {'VALID' if r['valid'] else 'INVALID'}"
                  + (f"  sample of {len(r['sample'])} for {r['period']} reviewed by {r['reviewer']}" if r["valid"] else "")
                  + ("" if r["seed_checked"] or not r["valid"] else "  (seed not checked against a log: pass --log)"))
            for e in r["errors"]:
                print(f"  error {e['code']}: {e['detail']}")
            if r["test_key"]:
                print(f"  *** {TEST_KEY_BANNER}")
        return 0 if r["valid"] else 1
    if not a.bundle:
        ap.error("give a bundle, or --sample-review FILE")
    require = [x.strip() for x in a.require.split(",") if x.strip()]
    for x in require:
        if not re.fullmatch(r"[IC][123]", x):
            ap.error(f"bad level {x!r}")
    r = verify(a.bundle, trust, require, test_vectors=a.test_vectors)
    if a.mappings:
        r["mappings"] = mapping_status()
    if a.json:
        print(json.dumps(r, indent=2))
    else:
        print(f"{r['bundle']}: {'VALID' if r['valid'] else 'INVALID'}"
              + (f"  integrity={r['integrity']} coverage={r['coverage']}" if r["valid"] else ""))
        for e in r["errors"]:
            print(f"  error {e['code']}: {e['detail']}")
        if r["test_key"]:
            print("  " + "*" * 76 + f"\n  *** {TEST_KEY_BANNER}\n  " + "*" * 76)
        if r["erasures"]:
            print(f"  {len(r['erasures'])} record(s) removed under erasure: "
                  + "; ".join(f"{e['legal_basis']} request {e['request_id']}" for e in r["erasures"]))
        print(f"  transparency receipt: {r['transparency']}")
        for so in r["signoffs"]:
            print("  " + signoff_line(so))
        for w in r["warnings"]:
            if w != TEST_KEY_BANNER:
                print(f"  warning: {w}")
        for mp in r.get("mappings", []):
            print(f"  mapping {mp['file']} v{mp['version']}: {mp['status']}"
                  + (f", reviewer {mp['reviewer']}" if mp["reviewer"] else ", no reviewer"))
    return 0 if r["valid"] else 1


if __name__ == "__main__":
    sys.exit(main())
