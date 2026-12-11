"""Access to the real production bundles of the self-owned demonstration runs.

The bundles are included under records/; each one contains the fixture organization's name inside its certificate
and statement. Paths are relative to NAKVERIFY_ORIGINALS,
which defaults to the artifact root; the tests are skipped only if the bundles are absent. The sha256 of each bundle
file is recorded in real_bundles.json."""
import base64
import glob
import hashlib
import json
import os

import pytest
from cryptography import x509

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.environ.get("NAKVERIFY_ORIGINALS") or os.path.abspath(os.path.join(HERE, "..", ".."))
MANIFEST = json.load(open(os.path.join(HERE, "real_bundles.json")))
needs_originals = pytest.mark.skipif(not os.path.exists(os.path.join(ROOT, MANIFEST["cases"][0]["P"]["bundle"])),
                                     reason="real bundles not found under NAKVERIFY_ORIGINALS")


def path(rel):
    p = os.path.join(ROOT, rel)
    if "*" in p:
        m = sorted(glob.glob(p))
        assert len(m) == 1, rel
        p = m[0]
    return p


def read(rel):
    return open(path(rel), "rb").read()


def leaf(bundle_bytes):
    from nakverify.backends import b64cert, load_bundle_docs
    return x509.load_der_x509_certificate(b64cert(load_bundle_docs(bundle_bytes)[0]))


def subject_sha256(bundle_bytes):
    from nakverify.backends import load_bundle_docs
    env = load_bundle_docs(bundle_bytes)[0]["dsseEnvelope"]
    return json.loads(base64.b64decode(env["payload"]))["subject"][0]["digest"]["sha256"]


def check_manifest_hashes():
    bad = []
    for case in MANIFEST["cases"]:
        for role in ("P", "S"):
            r = case.get(role)
            if r and hashlib.sha256(read(r["bundle"])).hexdigest() != r["bundle_sha256"]:
                bad.append(f'{case["id"]}/{role}')
    return bad
