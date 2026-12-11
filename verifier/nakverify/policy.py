"""The owner-identifier pin (SPEC Sections 3, 4, 6). Pure functions over cryptography certificates."""
import json
import re
from dataclasses import dataclass, field

from .der import DerError, decode_utf8string

OID_ISSUER_V1 = "1.3.6.1.4.1.57264.1.1"
OID_ISSUER_V2 = "1.3.6.1.4.1.57264.1.8"
OID_REPO_ID = "1.3.6.1.4.1.57264.1.15"
OID_OWNER_ID = "1.3.6.1.4.1.57264.1.17"

_CANON_ID = re.compile(r"[1-9][0-9]{0,19}\Z", re.ASCII)   # anchored: match() == whole-string match
_GH_SAN = re.compile(
    r"https://github\.com/(?P<owner>[^/]+)/(?P<repo>[^/]+)/"
    r"(?P<path>\.github/workflows/[^/]+?)@(?P<ref>refs/.+)\Z", re.DOTALL)

ACCEPT, REJECT = "ACCEPT", "REJECT"


class PolicyError(ValueError):
    """Invalid policy (SPEC R0). Raised at load time, never as a verdict."""


def is_canonical_id(s) -> bool:
    return isinstance(s, str) and _CANON_ID.match(s) is not None


@dataclass(frozen=True)
class Decision:
    verdict: str
    code: str
    detail: str = ""
    owner_id: str | None = None

    @property
    def accepted(self) -> bool:
        return self.verdict == ACCEPT


@dataclass(frozen=True)
class Policy:
    issuer: str
    owner_ids: frozenset
    workflow_path: str
    ref: str
    repository_ids: frozenset = field(default_factory=frozenset)
    handoff_max_age_seconds: int | None = None

    _MEMBERS = {"issuer", "owner_ids", "workflow_path", "ref", "repository_ids", "handoff_max_age_seconds"}

    def __post_init__(self):
        for name in ("issuer", "workflow_path", "ref"):
            v = getattr(self, name)
            if not isinstance(v, str) or v == "":
                raise PolicyError(f"{name} must be a non-empty string")
        if not isinstance(self.owner_ids, frozenset) or not self.owner_ids:
            raise PolicyError("owner_ids must be a non-empty set")
        for i in self.owner_ids:
            if not is_canonical_id(i):
                raise PolicyError(f"owner id {i!r} is not a canonical decimal identifier")
        if not isinstance(self.repository_ids, frozenset):
            raise PolicyError("repository_ids must be a set")
        for i in self.repository_ids:
            if not is_canonical_id(i):
                raise PolicyError(f"repository id {i!r} is not a canonical decimal identifier")
        m = self.handoff_max_age_seconds
        if m is not None and (isinstance(m, bool) or not isinstance(m, int) or m <= 0):
            raise PolicyError("handoff_max_age_seconds must be a positive integer")
        probe = _GH_SAN.match(f"https://github.com/o/r/{self.workflow_path}@{self.ref}")
        if not probe or probe.group("path") != self.workflow_path:
            raise PolicyError("workflow_path must be .github/workflows/<file> and ref must start with refs/")

    @classmethod
    def from_dict(cls, d):
        if not isinstance(d, dict):
            raise PolicyError("policy must be a JSON object")
        unknown = set(d) - cls._MEMBERS
        if unknown:
            raise PolicyError(f"unknown policy member(s): {sorted(unknown)}")
        for req in ("issuer", "owner_ids", "workflow_path", "ref"):
            if req not in d:
                raise PolicyError(f"missing policy member {req!r}")
        for lst in ("owner_ids", "repository_ids"):
            if lst in d and (not isinstance(d[lst], list) or not all(isinstance(x, str) for x in d[lst])):
                raise PolicyError(f"{lst} must be a JSON array of strings")
        return cls(issuer=d["issuer"], owner_ids=frozenset(d["owner_ids"]), workflow_path=d["workflow_path"],
                   ref=d["ref"], repository_ids=frozenset(d.get("repository_ids", [])),
                   handoff_max_age_seconds=d.get("handoff_max_age_seconds"))

    @classmethod
    def from_json(cls, text):
        try:
            d = json.loads(text, object_pairs_hook=_no_dup_object)
        except (ValueError, TypeError) as e:
            raise PolicyError(f"policy is not valid JSON: {e}") from None
        return cls.from_dict(d)


def _no_dup_object(pairs):
    d = {}
    for k, v in pairs:
        if k in d:
            raise ValueError(f"duplicate key {k!r}")
        d[k] = v
    return d


# ------------------------------------------------------------------ certificate field access
class _Reject(Exception):
    def __init__(self, code, detail=""):
        super().__init__(detail)
        self.code, self.detail = code, detail


def _extensions(cert):
    """R1: parse the extension list; cryptography raises on duplicate OIDs."""
    try:
        exts = list(cert.extensions)
    except Exception as e:  # DuplicateExtension, ValueError on malformed encodings
        raise _Reject("CERT_MALFORMED", f"{type(e).__name__}: {e}")
    seen = set()
    out = {}
    for e in exts:
        oid = e.oid.dotted_string
        if oid in seen:  # defensive: cryptography already rejects this
            raise _Reject("CERT_MALFORMED", f"duplicate extension {oid}")
        seen.add(oid)
        out[oid] = e
    return out


def _raw(ext):
    v = ext.value
    return bytes(getattr(v, "value", b""))


def _der_str(exts, oid):
    """R4: strict DER UTF8String value of extension `oid`, or None if absent."""
    e = exts.get(oid)
    if e is None:
        return None
    try:
        return decode_utf8string(_raw(e))
    except DerError as err:
        raise _Reject("EXT_MALFORMED", f"{oid}: {err}")


def parse_san(cert):
    """Return (owner, repo, workflow_path, ref) of a GitHub workflow SAN, or raise _Reject (R3)."""
    from cryptography import x509
    try:
        san = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    except x509.ExtensionNotFound:
        raise _Reject("SAN_MALFORMED", "no Subject Alternative Name")
    names = list(san)
    if len(names) != 1 or not isinstance(names[0], x509.UniformResourceIdentifier):
        raise _Reject("SAN_MALFORMED", f"expected exactly one URI general name, got {len(names)} name(s)")
    m = _GH_SAN.match(names[0].value)
    if not m:
        raise _Reject("SAN_MALFORMED", "SAN is not https://github.com/<owner>/<repo>/.github/workflows/<file>@refs/...")
    return m.group("owner"), m.group("repo"), m.group("path"), m.group("ref")


def check_constraints(cert, policy):
    """R1-R6. Returns the certificate's canonical owner id, or raises _Reject."""
    exts = _extensions(cert)                                           # R1
    iss = _der_str(exts, OID_ISSUER_V2)                                # R2 (+R4)
    if iss is None:
        raise _Reject("ISSUER_MISSING", "no .1.8 issuer extension")
    if iss != policy.issuer:
        raise _Reject("ISSUER_MISMATCH", f"issuer {iss!r} != {policy.issuer!r}")
    if OID_ISSUER_V1 in exts:
        try:
            v1 = _raw(exts[OID_ISSUER_V1]).decode("utf-8", errors="strict")
        except UnicodeDecodeError:
            raise _Reject("EXT_MALFORMED", ".1.1: invalid UTF-8")
        if v1 != policy.issuer:
            raise _Reject("ISSUER_MISMATCH", f".1.1 issuer {v1!r} disagrees with .1.8 / policy")
    _owner, _repo, path, ref = parse_san(cert)                         # R3
    if path != policy.workflow_path:
        raise _Reject("WORKFLOW_MISMATCH", f"workflow {path!r} != {policy.workflow_path!r}")
    if ref != policy.ref:
        raise _Reject("REF_MISMATCH", f"ref {ref!r} != {policy.ref!r}")
    if policy.repository_ids:                                          # R5
        rid = _der_str(exts, OID_REPO_ID)
        if rid is None:
            raise _Reject("REPO_ID_MISSING", "no .1.15 repository identifier")
        if not is_canonical_id(rid):
            raise _Reject("REPO_ID_MALFORMED", f".1.15 {rid!r} is not canonical")
        if rid not in policy.repository_ids:
            raise _Reject("REPO_ID_MISMATCH", f"repository id {rid} not pinned")
    oid = _der_str(exts, OID_OWNER_ID)                                 # R6
    if oid is None:
        raise _Reject("OWNER_ID_MISSING", "no .1.17 owner identifier (fail closed)")
    if not is_canonical_id(oid):
        raise _Reject("OWNER_ID_MALFORMED", f".1.17 {oid!r} is not canonical")
    return oid


def owner_id_of(cert):
    """Strictly decoded .1.17, or None if absent. Raises ValueError if malformed. Diagnostic helper."""
    try:
        exts = _extensions(cert)
        return _der_str(exts, OID_OWNER_ID)
    except _Reject as r:
        raise ValueError(f"{r.code}: {r.detail}") from None


def decide_certificate(cert, policy, handoff=None):
    """SPEC Section 4. `handoff` is a nakverify.handoff.Handoff or None."""
    try:
        oid = check_constraints(cert, policy)
    except _Reject as r:
        return Decision(REJECT, r.code, r.detail)
    if oid in policy.owner_ids:                                        # R7
        return Decision(ACCEPT, "SAME_OWNER", f"owner id {oid} is pinned", oid)
    if handoff is None:                                                # R8
        return Decision(REJECT, "OWNER_CHANGED",
                        f"owner id {oid} is not pinned and no hand-off was supplied "
                        "(remedy: predecessor-signed hand-off, or manual approval)", oid)
    from .handoff import validate
    ok, code, detail = validate(handoff, cert, oid, policy)
    if ok:
        return Decision(ACCEPT, "HANDOFF", detail, oid)
    return Decision(REJECT, code, detail, oid)


def decide_all(certs, policy, handoff=None):
    """SPEC R9: ACCEPT iff non-empty and every certificate is accepted. Order-independent."""
    certs = list(certs)
    if not certs:
        return Decision(REJECT, "EMPTY", "no certificate to verify (fail closed)"), []
    per = [decide_certificate(c, policy, handoff) for c in certs]
    bad = [(i, d) for i, d in enumerate(per) if not d.accepted]
    if bad:
        i, d = min(bad, key=lambda x: (x[1].code, x[0]))
        return Decision(REJECT, d.code, f"{len(bad)}/{len(per)} certificate(s) rejected; first by code: #{i}: {d.detail}",
                        d.owner_id), per
    return Decision(ACCEPT, per[0].code if len({d.code for d in per}) == 1 else "MIXED_ACCEPT",
                    f"all {len(per)} certificate(s) accepted"), per
