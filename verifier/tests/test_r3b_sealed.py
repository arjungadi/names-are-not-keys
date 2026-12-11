"""Regression on the sealed R3b laboratory material (certificates issued by a local Fulcio, hand-off statements
signed by the predecessor P). The fixtures are byte-identical to the sealed run (checked against the hashes copied
from its SHA256SUMS). Reproduces the paper's Section 8.4 cases with the reference verifier."""
import hashlib
import os

import pytest
from cryptography import x509

from nakverify.backends import verify_lab
from nakverify.handoff import Handoff
from nakverify.policy import Policy

FX = os.path.join(os.path.dirname(__file__), "fixtures", "r3b")
ISS = "http://127.0.0.1:8098"
POL = Policy(issuer=ISS, owner_ids=frozenset({"1001"}), workflow_path=".github/workflows/release.yml",
             ref="refs/heads/main")


def rb(n):
    return open(os.path.join(FX, n), "rb").read()


def cert(n):
    return x509.load_pem_x509_certificate(rb(n))


ANCHORS = x509.load_pem_x509_certificates(rb("chain.pem"))


def handoff(name):
    return Handoff(rb(f"handoff-{name}.json"), rb(f"handoff-{name}.sig"), cert(f"handoff-{name}.cert.pem"),
                   tuple(ANCHORS))


def run(who, ho=None, pol=POL):
    return verify_lab([(cert(f"cert-{who}.pem"), rb(f"artifact-{who}.txt"), rb(f"artifact-{who}.sig"))],
                      pol, ANCHORS, ho)[0]


def test_fixtures_match_seal():
    for line in rb("SEALED-SHA256SUMS").decode().splitlines():
        h, n = line.split("  ", 1)
        assert hashlib.sha256(rb(n)).hexdigest() == h, n


@pytest.mark.parametrize("who,ho,code", [
    ("P", None, "SAME_OWNER"),                       # predecessor P (pinned owner)
    ("Pr", None, "SAME_OWNER"),                      # renamed: SAN owner segment changed, id unchanged
    ("S", None, "OWNER_CHANGED"),                    # re-registration: byte-identical SAN, new id
    ("S", "P-to-1002", "HANDOFF"),                   # predecessor-signed hand-off to S
    ("S", "S-self", "HANDOFF_NOT_FROM_PINNED"),      # statement signed by the successor
    ("S", "P-to-1003", "HANDOFF_WRONG_TARGET"),      # statement whose to_owner_id is a different successor
    ("X", "P-to-1002", "HANDOFF_WRONG_TARGET"),      # unrelated owner presenting P's hand-off for S
    ("X", None, "OWNER_CHANGED"),
])
def test_r3b_cases(who, ho, code):
    d = run(who, handoff(ho) if ho else None)
    assert d.code == code


def test_name_pin_contrast():
    """The stock name pin (exact SAN of P) does the opposite on the rename and the re-registration."""
    san = lambda c: c.extensions.get_extension_for_class(x509.SubjectAlternativeName).value.get_values_for_type(
        x509.UniformResourceIdentifier)[0]
    pinned = san(cert("cert-P.pem"))
    assert san(cert("cert-Pr.pem")) != pinned          # name pin rejects the rename
    assert san(cert("cert-S.pem")) == pinned           # name pin accepts the successor


def test_handoff_size_bytes():
    parts = {k: len(rb(f"handoff-P-to-1002.{k}")) for k in ("json", "sig", "cert.pem")}
    assert parts == {"json": 158, "sig": 70, "cert.pem": 2089} and sum(parts.values()) == 2317
