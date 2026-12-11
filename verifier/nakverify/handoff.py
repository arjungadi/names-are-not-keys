"""Predecessor-signed hand-off (SPEC Section 5)."""
import json
import re
from dataclasses import dataclass
from datetime import datetime, timezone

from .policy import _Reject, check_constraints, is_canonical_id

STATEMENT_TYPE = "owner-handover/v1"
_MEMBERS = {"type", "issuer", "name", "from_owner_id", "to_owner_id", "not_before"}
_TS = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z\Z", re.ASCII)


@dataclass(frozen=True)
class Handoff:
    statement: bytes          # exact bytes that were signed
    signature: bytes          # DER ECDSA signature over `statement`
    cert: object              # cryptography x509.Certificate of the signer
    anchors: tuple            # CA certificates the signer's certificate must be issued by


def _dupless(pairs):
    d = {}
    for k, v in pairs:
        if k in d:
            raise ValueError(f"duplicate key {k!r}")
        d[k] = v
    return d


def parse_statement(b: bytes):
    """H3. Returns (statement, not_before) or raises _Reject."""
    try:
        st = json.loads(b.decode("utf-8", errors="strict"), object_pairs_hook=_dupless)
    except (UnicodeDecodeError, ValueError) as e:
        raise _Reject("HANDOFF_STATEMENT_MALFORMED", f"not strict JSON: {e}")
    if not isinstance(st, dict) or set(st) != _MEMBERS:
        got = sorted(st) if isinstance(st, dict) else type(st).__name__
        raise _Reject("HANDOFF_STATEMENT_MALFORMED", f"members must be exactly {sorted(_MEMBERS)}, got {got}")
    if not all(isinstance(v, str) for v in st.values()):
        raise _Reject("HANDOFF_STATEMENT_MALFORMED", "every member must be a string")
    if st["type"] != STATEMENT_TYPE:
        raise _Reject("HANDOFF_STATEMENT_MALFORMED", f"type {st['type']!r} != {STATEMENT_TYPE!r}")
    if st["name"] == "" or st["issuer"] == "":
        raise _Reject("HANDOFF_STATEMENT_MALFORMED", "empty name or issuer")
    for k in ("from_owner_id", "to_owner_id"):
        if not is_canonical_id(st[k]):
            raise _Reject("HANDOFF_STATEMENT_MALFORMED", f"{k} {st[k]!r} is not canonical")
    if st["from_owner_id"] == st["to_owner_id"]:
        raise _Reject("HANDOFF_STATEMENT_MALFORMED", "from_owner_id == to_owner_id")
    if not _TS.match(st["not_before"]):
        raise _Reject("HANDOFF_STATEMENT_MALFORMED", "not_before must be YYYY-MM-DDTHH:MM:SSZ")
    try:
        nb = datetime.strptime(st["not_before"], "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
    except ValueError as e:
        raise _Reject("HANDOFF_STATEMENT_MALFORMED", f"not_before: {e}")
    return st, nb


def _authentic(h: Handoff):
    """H1: signer certificate issued directly by an anchor CA, code-signing EKU, signature over the bytes."""
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import ExtendedKeyUsageOID
    parent = None
    for ca in h.anchors:
        if ca.subject == h.cert.issuer:
            try:
                bc = ca.extensions.get_extension_for_class(x509.BasicConstraints).value
            except x509.ExtensionNotFound:
                continue
            if not bc.ca:
                continue
            try:
                h.cert.verify_directly_issued_by(ca)
            except Exception:
                continue
            parent = ca
            break
    if parent is None:
        raise _Reject("HANDOFF_SIGNATURE_INVALID", "signer certificate not issued by a hand-off trust anchor")
    try:
        eku = h.cert.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value
    except Exception:
        raise _Reject("HANDOFF_SIGNATURE_INVALID", "signer certificate has no extended key usage")
    if ExtendedKeyUsageOID.CODE_SIGNING not in eku:
        raise _Reject("HANDOFF_SIGNATURE_INVALID", "signer certificate lacks code-signing EKU")
    key = h.cert.public_key()
    if not isinstance(key, ec.EllipticCurvePublicKey) or not isinstance(key.curve, ec.SECP256R1):
        raise _Reject("HANDOFF_SIGNATURE_INVALID", "signer key is not ECDSA P-256")
    try:
        key.verify(h.signature, h.statement, ec.ECDSA(hashes.SHA256()))
    except Exception:
        raise _Reject("HANDOFF_SIGNATURE_INVALID", "signature does not verify over the statement bytes")


def validate(h: Handoff, cert, observed_owner_id: str, policy):
    """SPEC H1-H5. Returns (ok, code, detail)."""
    try:
        _authentic(h)                                                       # H1
        try:
            p = check_constraints(h.cert, policy)                           # H2: same R1-R6 as artifacts
        except _Reject as r:
            raise _Reject("HANDOFF_CERT_" + r.code, r.detail)
        if p not in policy.owner_ids:
            raise _Reject("HANDOFF_NOT_FROM_PINNED", f"hand-off signed under owner id {p}, which is not pinned")
        st, nb = parse_statement(h.statement)                               # H3
        if st["issuer"] != policy.issuer:                                   # H4
            raise _Reject("HANDOFF_WRONG_ISSUER", f"statement issuer {st['issuer']!r} != {policy.issuer!r}")
        if st["from_owner_id"] != p:
            raise _Reject("HANDOFF_WRONG_PREDECESSOR",
                          f"statement from {st['from_owner_id']} but signed under {p}")
        if st["to_owner_id"] != observed_owner_id:
            raise _Reject("HANDOFF_WRONG_TARGET",
                          f"statement names {st['to_owner_id']}, certificate owner is {observed_owner_id}")
        hb, ha = h.cert.not_valid_before_utc, h.cert.not_valid_after_utc     # H5
        if not (hb <= nb <= ha):
            raise _Reject("HANDOFF_BACKDATED",
                          f"not_before {st['not_before']} outside the signer certificate's validity")
        cb = cert.not_valid_before_utc
        if cb < nb:
            raise _Reject("HANDOFF_NOT_YET_EFFECTIVE",
                          f"certificate issued {cb:%Y-%m-%dT%H:%M:%SZ} before the hand-off took effect")
        if policy.handoff_max_age_seconds is not None and (cb - nb).total_seconds() > policy.handoff_max_age_seconds:
            raise _Reject("HANDOFF_STALE", f"certificate issued more than {policy.handoff_max_age_seconds} s after the hand-off")
    except _Reject as r:
        return False, r.code, r.detail
    return True, "HANDOFF", f"owner id {observed_owner_id} admitted by a hand-off signed under pinned owner id {p}"
