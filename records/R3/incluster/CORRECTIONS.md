# Corrections / refuted prediction — R3 in-cluster

## O3 prediction refuted (and clarified)
PREDICTIONS.md (hashed 2026-11-25T, before the run) predicted O3: pod P (predecessor, .1.17=100001)
ADMITTED under the owner-id policy whose required .1.17 is 100001. The canonical capture shows O3 was
DENIED, with the same "invalid certificate extension 1.3.6.1.4.1.57264.1.17" as O2.

The prediction assumed stock Kyverno can pin the DER-encoded owner-id OID. The DIAG block (run in the
same session) shows it cannot: legacy raw-string OIDs .1.5 (D1) and .1.6 (D3) pin correctly and admit
P, but .1.17 pinned to P's own value (D2) still denies P. Kyverno/cosign `additionalExtensions`
compares the raw ASN.1 bytes, and .1.17 is a DER-wrapped UTF8String, so the pin fails closed for every
subject. The corrected statement: the owner-id continuity pin is NOT expressible in stock Kyverno
v1.18.2 (it denies the legitimate predecessor too); the library path (nak-verify, ../verifier/)
decodes .1.17 and pins it correctly.

## Short-lived certs
The local Fulcio ephemeral CA issues short-lived leaf certs. A first capture (incluster-out/, retained
on the VM) had its two control cases run ~12 min after signing, so C2 returned a cert-expiry error
instead of the subject-mismatch error. The canonical capture (out/, r3-final.log) re-signs P and S and
runs every phase in one session within the validity window; there C2 returns the clean "subject
mismatch" error. The policies set rekor.ignoreTlog and ctlog.ignoreSCT because the local Fulcio has no
Rekor or CT log; the fresh certs validate against current time.

## Registry/transport notes
- skopeo cannot read the modern docker daemon API (1.44) with skopeo 1.13.3, so images were moved with
  `docker save` + `skopeo copy docker-archive:`.
- The local registry is HTTP on the kind network; Kyverno ran with `--allowInsecureRegistry=true` and
  the node's containerd was configured with an insecure `certs.d` entry for it.
