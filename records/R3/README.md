# R3 — Kubernetes admission: name pin admits the successor; the owner-id pin and the Listing-1 fix

Date: 2026-11-25. Host: author-owned AWS EC2, Ubuntu 24.04.5, x86_64. Supports Section 6.4 and Listing 1.
Two complementary, fully-local captures (no third-party contact):

- `verifier/` — offline verification of the authors' **real** A/B signing material (nak-verify + the
  owner-id gate), with the pinned public trust root. Shows the name pin accepts the successor and only
  the owner-id (.1.17) check separates A from B. All five predictions held.
- `incluster/` — a fully-local keyless reproduction in a kind cluster with **Kyverno v1.18.2**: a local
  Fulcio (sigstore/fulcio @ aef42c7, ephemeral CA, no CT log) issues two certs with byte-identical SAN
  but different owner-id (.1.17 = 100001 for P, 100002 for S); two local images are signed and verified
  at admission. No contact with public Fulcio/Rekor/CT or any third party.

## The Listing-1 correction (incluster/)
An earlier version of Listing 1 implied the owner-id policy's `kubectl apply` fails. The capture shows the
correct ordering:
- O1: `kubectl apply` of the owner-id ClusterPolicy **SUCCEEDS** (`clusterpolicy.kyverno.io/nak-ownerid created`).
- O2: the **pod** of the successor image is then **DENIED at admission** with
  `.attestors[0].entries[0].keyless: invalid certificate extension 1.3.6.1.4.1.57264.1.17`
  — the same error string as the archived 2026-08-02 run.

## Sharper finding (incluster/, DIAG): the owner-id pin is not expressible in stock Kyverno
A naive reading predicted the owner-id policy would ADMIT the predecessor P (whose .1.17 equals the
required value) and DENY the successor S. The capture refuted that: the owner-id policy denies BOTH P
and S. The DIAG block isolates why:
- D1: pinning the legacy string OID .1.5 (repository) ADMITS P — `additionalExtensions` works for the
  raw-string Fulcio OIDs (.1.2–.1.6).
- D3: pinning the legacy string OID .1.6 (ref) ADMITS P — likewise.
- D2: pinning the DER-encoded owner-id OID .1.17 to P's own value (100001) DENIES P.
Kyverno/cosign `additionalExtensions` compares the **raw ASN.1 bytes** of the extension against the
supplied string; the legacy OIDs store a raw string, but .1.17 stores a DER-wrapped UTF8String
(`0c 06 31 30 30 30 30 31` for "100001"), so no human-writable value matches and the pin fails closed
for everyone. **Consequence:** a cluster operator cannot express a working owner-id continuity pin in
stock Kyverno v1.18.2 — the attempt denies the legitimate predecessor too. Only a library that decodes
.1.17 (nak-verify, see `verifier/`) can pin it. This demonstrates, rather than asserts, the paper's
"libraries can express an id check; no CLI or controller can."


## Capture table (incluster/out/, canonical run r3-final.log, within the fresh-cert validity window)
| Step | Policy | Pod | Result |
|---|---|---|---|
| N1 | name pin (SAN+issuer) apply | — | clusterpolicy created |
| N2 | name pin | S (successor) | **ADMITTED** (SAN byte-identical to P) |
| N3 | name pin | P (predecessor) | ADMITTED |
| O1 | owner-id (.1.17=100001) apply | — | **clusterpolicy created (apply succeeds)** |
| O2 | owner-id | S | **DENIED**: invalid certificate extension 1.3.6.1.4.1.57264.1.17 |
| O3 | owner-id | P | DENIED (same; see DIAG — .1.17 not pinnable) |
| D1 | pin .1.5 repository | P | ADMITTED |
| D2 | pin .1.17 owner-id=100001 | P | DENIED (matching value, still fails) |
| D3 | pin .1.6 ref | P | ADMITTED |
| C1 | name pin, unsigned image | — | DENIED: no signatures found |
| C2 | wrong-subject pin | S | DENIED: subject mismatch |

## Build provenance (incluster/)
- Local Fulcio config `fulcio-config-gh.yaml` (a github-workflow ci-provider pointed at the self-made
  issuer `gh_issuer.py` on 127.0.0.1:8100; the github claim→extension mapping is Fulcio's own, from the
  census snapshot config). `fulcio-root.pem` is the local ephemeral CA root.
- cosign v2.4.1 signed the two local images keyless against the local Fulcio (`--tlog-upload=false
  --insecure-skip-verify=true`); Kyverno ran with `--allowInsecureRegistry=true` against a local
  registry on the kind network. Policies set `rekor.ignoreTlog` and `ctlog.ignoreSCT` (no Rekor/CT);
  the fresh certs validate against current time. Certs are short-lived, so the canonical capture
  re-signs and runs all phases in one session inside the validity window.
