#!/usr/bin/env python3
"""Coverage measurement for Fulcio OID 1.3.6.1.4.1.57264.1.24 ("Token Subject").

CLAIM UNDER TEST:
  Of the signing certificates recorded in the Sigstore public-good Rekor v1 log
  since Fulcio v1.8.6 shipped .1.24 (2026-05-26), what fraction contain .1.24?
  Denominator = sampled Rekor entries in the window that actually contain a
  parseable X.509 signing certificate issued by Fulcio. Entries signed with a
  self-managed (non-Fulcio) key have no Fulcio extensions at all and are counted
  and reported separately; they are not part of the .1.24 denominator.

METHOD: systematic (every-k-th) sample of logIndex over [start, treeSize), with
  the start index found by binary search on integratedTime. The offset inside the
  first interval is drawn from a fixed seed so the sample is reproducible. Because this is
  a sample, the output reports a Wilson score interval with the ratio.

All requests are unauthenticated read-only GETs/POSTs against the public Rekor
API. Nothing is signed, uploaded, or registered.
"""
import base64, json, math, random, sys, time, urllib.request, urllib.error
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone

from cryptography import x509

REKOR = "https://rekor.sigstore.dev"
UA = ("nak-research/1.0 (academic research measurement; identity-mutability census)")
H = {"User-Agent": UA, "Accept": "application/json"}

# Fulcio OIDs we look for. Names from sigstore/fulcio docs/oid-info.md.
OIDS = {
    "1.3.6.1.4.1.57264.1.1":  "issuer_v1",
    "1.3.6.1.4.1.57264.1.8":  "issuer_v2",
    "1.3.6.1.4.1.57264.1.11": "runner_environment",
    "1.3.6.1.4.1.57264.1.15": "source_repository_identifier",
    "1.3.6.1.4.1.57264.1.17": "source_repository_owner_identifier",
    "1.3.6.1.4.1.57264.1.24": "token_subject",
}
# Fulcio v1.8.6 released 2026-05-26; window starts at 00:00 UTC that day.
WINDOW_START = datetime(2026, 5, 26, 0, 0, 0, tzinfo=timezone.utc)
SEED = 20260803
N = int(sys.argv[1]) if len(sys.argv) > 1 else 6000
OUT = sys.argv[2] if len(sys.argv) > 2 else "oid_124.json"


def _req(url, data=None):
    r = urllib.request.Request(
        url, data=data,
        headers=dict(H, **({"Content-Type": "application/json"} if data else {})))
    for attempt in range(5):
        try:
            return json.load(urllib.request.urlopen(r, timeout=60))
        except urllib.error.HTTPError as e:
            if e.code in (429, 500, 502, 503, 504):
                time.sleep([2, 5, 15, 30, 60][attempt])
                continue
            raise
        except Exception:
            time.sleep([2, 5, 15, 30, 60][attempt])
    return None


def entry_at(i):
    d = _req(f"{REKOR}/api/v1/log/entries?logIndex={i}")
    return list(d.values())[0] if d else None


def batch(idxs):
    d = _req(f"{REKOR}/api/v1/log/entries/retrieve",
             json.dumps({"logIndexes": list(idxs)}).encode())
    out = []
    for item in (d or []):
        out.extend(item.values())
    return out


def find_start(tree_size, target_ts):
    """Smallest logIndex whose integratedTime >= target_ts (binary search)."""
    lo, hi = 0, tree_size - 1
    while lo < hi:
        mid = (lo + hi) // 2
        e = entry_at(mid)
        if e is None:                      # unretrievable index: step forward
            lo = mid + 1
            continue
        if e["integratedTime"] < target_ts:
            lo = mid + 1
        else:
            hi = mid
    return lo


def pems(body_b64):
    """Return (kind, candidate base64-DER/PEM blobs containing the signer material)."""
    try:
        b = json.loads(base64.b64decode(body_b64))
    except Exception:
        return "unparseable", []
    kind, spec = b.get("kind", "?"), b.get("spec", {})
    blobs = []
    if kind == "hashedrekord":
        blobs = [spec.get("signature", {}).get("publicKey", {}).get("content")]
    elif kind == "dsse":
        blobs = [s.get("verifier") for s in spec.get("signatures", [])]
    elif kind == "intoto":
        if spec.get("publicKey"):
            blobs = [spec["publicKey"]]
        else:
            env = spec.get("content", {}).get("envelope", {})
            blobs = [s.get("publicKey") for s in env.get("signatures", [])]
    elif kind in ("rekord", "rfc3161", "alpine", "helm", "jar", "cose", "tuf"):
        sig = spec.get("signature", {}) or {}
        blobs = [(sig.get("publicKey") or {}).get("content")
                 if isinstance(sig.get("publicKey"), dict) else None]
    return kind, [x for x in blobs if x]


def parse_cert(blob_b64):
    try:
        raw = base64.b64decode(blob_b64)
    except Exception:
        return None
    if b"BEGIN CERTIFICATE" not in raw:
        return None                        # bare public key, not a certificate
    try:
        return x509.load_pem_x509_certificate(raw)
    except Exception:
        try:                               # cert chain: first cert is the leaf
            head = raw.split(b"-----END CERTIFICATE-----")[0] + \
                b"-----END CERTIFICATE-----\n"
            return x509.load_pem_x509_certificate(head)
        except Exception:
            return None


def ext_value(cert, dotted):
    for e in cert.extensions:
        if e.oid.dotted_string == dotted:
            v = e.value.value if hasattr(e.value, "value") else b""
            return v
    return None


def der_utf8(v):
    """Fulcio v2 OIDs are DER-encoded UTF8String; v1 OIDs are raw bytes."""
    if v is None:
        return None
    if len(v) >= 2 and v[0] == 0x0C:
        n = v[1]
        if n & 0x80:                       # DER long-form length
            nb = n & 0x7F
            n = int.from_bytes(v[2:2 + nb], "big")
            return v[2 + nb:2 + nb + n].decode("utf-8", "replace")
        return v[2:2 + n].decode("utf-8", "replace")
    return v.decode("utf-8", "replace")


def san(cert):
    try:
        s = cert.extensions.get_extension_for_class(
            x509.SubjectAlternativeName).value
        vals = [str(u) for u in s.get_values_for_type(x509.UniformResourceIdentifier)]
        vals += list(s.get_values_for_type(x509.RFC822Name))
        if not vals:                       # otherName (URI SANs Fulcio emits)
            vals = [str(g.value) for g in s if isinstance(g, x509.OtherName)]
        return vals[0] if vals else ""
    except Exception:
        return ""


def issuer_of(cert):
    try:
        return cert.issuer.rfc4514_string()
    except Exception:
        return "?"


def classify(entry):
    rec = {"logIndex": entry.get("logIndex"),
           "integratedTime": entry.get("integratedTime")}
    kind, blobs = pems(entry.get("body", ""))
    rec["kind"] = kind
    cert = None
    for b in blobs:
        cert = parse_cert(b)
        if cert:
            break
    if cert is None:
        rec["cert"] = False
        return rec
    rec["cert"] = True
    rec["ca"] = issuer_of(cert)
    rec["fulcio"] = "sigstore" in rec["ca"].lower() or ext_value(
        cert, "1.3.6.1.4.1.57264.1.8") is not None or ext_value(
        cert, "1.3.6.1.4.1.57264.1.1") is not None
    rec["notBefore"] = cert.not_valid_before_utc.isoformat()
    rec["san"] = san(cert)
    for dotted, name in OIDS.items():
        v = ext_value(cert, dotted)
        rec[name] = der_utf8(v) if v is not None else None
    return rec


def wilson(k, n, z=1.96):
    if n == 0:
        return (0.0, 0.0)
    p = k / n
    d = 1 + z * z / n
    c = p + z * z / (2 * n)
    m = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n))
    return ((c - m) / d, (c + m) / d)


def main():
    log = _req(f"{REKOR}/api/v1/log")
    tree_size = log["treeSize"]
    target = int(WINDOW_START.timestamp())
    start = find_start(tree_size, target)
    span = tree_size - start
    k = max(1, span // N)
    off = random.Random(SEED).randrange(k)
    idxs = [start + off + i * k for i in range(N) if start + off + i * k < tree_size]
    sys.stderr.write(f"treeSize={tree_size} start={start} span={span} "
                     f"interval={k} offset={off} n={len(idxs)}\n")

    chunks = [idxs[i:i + 10] for i in range(0, len(idxs), 10)]
    recs = []
    with ThreadPoolExecutor(max_workers=6) as ex:
        for j, res in enumerate(ex.map(batch, chunks)):
            recs.extend(classify(e) for e in res)
            if j % 50 == 0:
                sys.stderr.write(f"  {j}/{len(chunks)} chunks, {len(recs)} entries\n")

    fulcio = [r for r in recs if r.get("fulcio")]
    n_f = len(fulcio)
    with124 = [r for r in fulcio if r.get("token_subject") is not None]
    lo, hi = wilson(len(with124), n_f)

    by_issuer = {}
    for r in fulcio:
        iss = r.get("issuer_v2") or r.get("issuer_v1") or "(none)"
        b = by_issuer.setdefault(iss, {"n": 0, "with_124": 0, "with_111": 0,
                                       "with_115": 0})
        b["n"] += 1
        b["with_124"] += r.get("token_subject") is not None
        b["with_111"] += r.get("runner_environment") is not None
        b["with_115"] += r.get("source_repository_identifier") is not None
    for iss, b in by_issuer.items():
        b["frac_124"] = b["with_124"] / b["n"]
        b["ci95_124"] = wilson(b["with_124"], b["n"])

    earliest = sorted(r["notBefore"] for r in with124)[:1]
    out = {
        "generated_utc": datetime.now(timezone.utc).isoformat(),
        "method": "systematic every-k-th sample of Rekor v1 logIndex; "
                  "start index by binary search on integratedTime",
        "log": REKOR, "tree_size": tree_size,
        "window_start_utc": WINDOW_START.isoformat(),
        "window_start_logIndex": start, "window_span_entries": span,
        "seed": SEED, "interval_k": k, "offset": off,
        "n_requested": len(idxs), "n_retrieved": len(recs),
        "n_with_certificate": sum(1 for r in recs if r.get("cert")),
        "n_fulcio_certificates": n_f,
        "n_with_oid_124": len(with124),
        "frac_oid_124": (len(with124) / n_f) if n_f else None,
        "ci95_oid_124": [lo, hi],
        "n_with_oid_111_runner_environment": sum(
            1 for r in fulcio if r.get("runner_environment") is not None),
        "n_with_oid_115_source_repo_id": sum(
            1 for r in fulcio if r.get("source_repository_identifier") is not None),
        "n_with_oid_117_source_repo_owner_id": sum(
            1 for r in fulcio if r.get("source_repository_owner_identifier") is not None),
        "earliest_notBefore_with_124": earliest[0] if earliest else None,
        "by_issuer": by_issuer,
        "kinds": {kd: sum(1 for r in recs if r["kind"] == kd)
                  for kd in {r["kind"] for r in recs}},
        "records": recs,
    }
    # This writes the full file, records included. `records[].san` identifies third-party repositories and
    # accounts, so only the aggregate (without `records`) is released, as data/oid_124_2026-08-03.json.
    with open(OUT, "w") as f:
        json.dump(out, f, indent=1)
    o = dict(out); o.pop("records")
    print(json.dumps(o, indent=1))


if __name__ == "__main__":
    main()
