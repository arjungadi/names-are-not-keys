"""Cryptographic backends (SPEC R10): Sigstore bundles (production) and the laboratory CA."""
import base64
import hashlib
import json

from .policy import ACCEPT, REJECT, Decision, decide_certificate


# ------------------------------------------------------------------ bundle input
def _accepted(per, detail):
    """Summary of an accepted set, independent of its order (as decide_all): the common reason code and owner
    identifier if every certificate shares them, else MIXED_ACCEPT and no single owner identifier."""
    codes, owners = {d.code for d in per}, {d.owner_id for d in per}
    return Decision(ACCEPT, codes.pop() if len(codes) == 1 else "MIXED_ACCEPT", detail,
                    owners.pop() if len(owners) == 1 else None)


def load_bundle_docs(raw: bytes):
    """All Sigstore bundle objects in a file: one bundle, a JSON array, a {"attestations": [...]} wrapper,
    or JSONL (gh attestation download). Every entry is returned (R9 needs all of them)."""
    if not raw.strip():
        return []
    try:
        docs = [json.loads(raw)]
    except ValueError:
        docs = []
        for n, line in enumerate(raw.splitlines(), 1):
            if line.strip():
                try:
                    docs.append(json.loads(line))
                except ValueError as e:
                    raise ValueError(f"line {n}: not JSON ({e})") from None
    out = []
    for d in docs:
        items = d["attestations"] if isinstance(d, dict) and "attestations" in d else d
        for it in items if isinstance(items, list) else [items]:
            b = it.get("bundle", it) if isinstance(it, dict) else it
            if not isinstance(b, dict) or "verificationMaterial" not in b:
                raise ValueError("entry is not a Sigstore bundle")
            out.append(b)
    return out


class _SigstorePolicy:
    """Adapter: evaluates SPEC Section 4 as sigstore-python's verification policy, so the check runs inside
    Verifier.verify_dsse on the certificate that the verifier itself authenticated."""

    def __init__(self, policy, handoff):
        self.policy, self.handoff, self.decision = policy, handoff, None

    def verify(self, cert):
        from sigstore.errors import VerificationError
        self.decision = decide_certificate(cert, self.policy, self.handoff)
        if not self.decision.accepted:
            raise VerificationError(f"{self.decision.code}: {self.decision.detail}")


def verify_bundles(raw: bytes, policy, trusted_root_path, artifact: bytes | None, handoff=None, verifier=None):
    """R9 + R10 for Sigstore bundles. Returns (Decision, per_bundle_list)."""
    from sigstore.models import Bundle, TrustedRoot
    from sigstore.verify import Verifier
    try:
        docs = load_bundle_docs(raw)
    except ValueError as e:
        return Decision(REJECT, "INPUT_MALFORMED", str(e)), []
    if not docs:
        return Decision(REJECT, "EMPTY", "no bundle to verify (fail closed)"), []
    if verifier is None:
        verifier = Verifier(trusted_root=TrustedRoot.from_file(trusted_root_path))
    digest = hashlib.sha256(artifact).hexdigest() if artifact is not None else None
    per = []
    for doc in docs:
        adapter = _SigstorePolicy(policy, handoff)
        try:
            b = Bundle.from_json(json.dumps(doc).encode())
            ptype, payload = verifier.verify_dsse(b, adapter)
        except Exception as e:
            if adapter.decision is not None and not adapter.decision.accepted:
                per.append(adapter.decision)
            else:
                per.append(Decision(REJECT, "CRYPTO_FAIL", f"{type(e).__name__}: {e}"))
            continue
        d = adapter.decision
        if d is None or not d.accepted:      # cannot happen: verify_dsse calls the policy; fail closed anyway
            per.append(Decision(REJECT, "POLICY_NOT_EVALUATED", "verification policy was not evaluated"))
            continue
        if ptype != "application/vnd.in-toto+json":
            per.append(Decision(REJECT, "PAYLOAD_TYPE", f"unexpected DSSE payload type {ptype!r}"))
            continue
        if digest is not None:
            try:
                subs = {s["digest"]["sha256"] for s in json.loads(payload)["subject"] if "sha256" in s.get("digest", {})}
            except Exception as e:
                per.append(Decision(REJECT, "PAYLOAD_MALFORMED", f"in-toto statement: {e}"))
                continue
            if digest not in subs:
                per.append(Decision(REJECT, "ARTIFACT_NOT_COVERED", "artifact sha256 is not a subject of the statement"))
                continue
        per.append(d)
    bad = [x for x in per if not x.accepted]
    if bad:
        first = min(bad, key=lambda d: d.code)           # order-independent, as in decide_all
        return Decision(REJECT, first.code, f"{len(bad)}/{len(per)} bundle(s) rejected: {first.detail}",
                        first.owner_id), per
    return _accepted(per, f"all {len(per)} bundle(s) verified and accepted"), per


# ------------------------------------------------------------------ laboratory backend (local CA, no log)
def lab_authentic(cert, anchors, artifact: bytes, signature: bytes):
    """Leaf issued directly by an anchor CA, code-signing EKU, ECDSA P-256/SHA-256 signature over the artifact.
    Returns None if authentic, else a Decision(REJECT, CRYPTO_FAIL)."""
    from .handoff import Handoff, _authentic
    from .policy import _Reject
    try:
        _authentic(Handoff(artifact, signature, cert, tuple(anchors)))
    except _Reject as r:
        return Decision(REJECT, "CRYPTO_FAIL", r.detail.replace("hand-off ", "").replace("signer ", ""))
    return None


def verify_lab(items, policy, anchors, handoff=None):
    """items: iterable of (cert, artifact_bytes, signature_bytes). R9 over the set."""
    items = list(items)
    if not items:
        return Decision(REJECT, "EMPTY", "no certificate to verify (fail closed)"), []
    per = []
    for cert, art, sig in items:
        bad = lab_authentic(cert, anchors, art, sig)
        per.append(bad if bad else decide_certificate(cert, policy, handoff))
    rej = [x for x in per if not x.accepted]
    if rej:
        first = min(rej, key=lambda d: d.code)           # order-independent, as in decide_all
        return Decision(REJECT, first.code, f"{len(rej)}/{len(per)} rejected: {first.detail}", first.owner_id), per
    return _accepted(per, f"all {len(per)} accepted"), per


def b64cert(bundle_doc):
    vm = bundle_doc["verificationMaterial"]
    raw = vm.get("certificate", {}).get("rawBytes") or vm["x509CertificateChain"]["certificates"][0]["rawBytes"]
    return base64.b64decode(raw)
