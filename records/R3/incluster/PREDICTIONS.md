# R3 in-cluster (Kyverno v1.18.2) admission — pre-registered predictions

Fully local, no third-party contact. kind v1.31.0 cluster; Kyverno v1.18.2; a local Fulcio
(sigstore/fulcio @ aef42c7, ephemeral CA, NO CT log) fed by a self-made GitHub-Actions-shaped OIDC
issuer; two locally built images signed keylessly with fresh local-Fulcio certs and pushed to a
local registry. Predecessor identity P (repository_owner_id 100001) and successor S (100002) have
BYTE-IDENTICAL SAN https://github.com/nak-demo/pkg/.github/workflows/attest.yml@refs/heads/main and
differ only in Fulcio OID .1.17 (owner-id). No Rekor/CT: policies set rekor.ignoreTlog and
ctlog.ignoreSCT; the fresh certs validate against current time.

imgP = 172.18.0.3:5000/pkg@sha256:30a397e5e7329ce631b824b3e916541c61535f4d3db5548440e52e17cd3dc5a7   (signed by P, .1.17=100001)
imgS = 172.18.0.3:5000/pkg@sha256:1725cd034a301d90cac0027d4e155ff6c8b1286e9819376cf7367cc17fbc4b59   (signed by S, .1.17=100002)

This run fixes the submitted Listing 1, which implied the owner-id policy's `kubectl apply` fails.
The prediction, matching the 2026-08-02 archive, is that the apply SUCCEEDS and the denial occurs at
POD ADMISSION.

N1 apply name-pin policy (SAN+issuer, no owner-id): `kubectl apply` succeeds (policy created).
N2 create pod S under name-pin: ADMITTED (S's SAN is byte-identical to P's; the name pin cannot tell them apart).
N3 create pod P under name-pin: ADMITTED (control: the legitimate predecessor).
O1 apply owner-id policy (name-pin PLUS additionalExtensions 1.3.6.1.4.1.57264.1.17 = 100001):
   `kubectl apply` SUCCEEDS (clusterpolicy created) — NOT a failure at apply time.
O2 create pod S under owner-id policy: DENIED at pod admission, error contains
   "invalid certificate extension 1.3.6.1.4.1.57264.1.17" (S's .1.17=100002 != required 100001).
O3 create pod P under owner-id policy: ADMITTED (control: P's .1.17=100001 matches).
C1 control — unsigned image under name-pin: DENIED (no signature).
C2 control — wrong-subject pin on pod S: DENIED ("none of the ... identities matched" / subject mismatch).

Ordering is the deliverable: O1 (apply succeeds) then O2 (admission denied). Captured in one recorded
session with kubectl outputs, `kubectl get pod -o yaml`, admission-controller logs, and PolicyReports.
