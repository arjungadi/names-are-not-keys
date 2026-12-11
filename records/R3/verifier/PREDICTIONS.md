# R3 verifier-level (offline) — pre-registered predictions

Real-data, zero-network verification of the author's own A/B signing material on the VM, with the
pinned public Sigstore trust root (trusted_root.json sha256 6494e21e…). No third-party contact:
nak-verify's verify path performs no network I/O (the trust root is a local file; the cert validity
window is checked at the signing time recovered from the bundle's Rekor SET, so the long-expired
short-lived Fulcio certs verify correctly offline).

Predecessor A owner-id (.1.17) = P_OWNER_ID_POC ; successor B owner-id = S_OWNER_ID_POC ; SAN byte-identical =
https://github.com/fixture-name-poc/pkg/.github/workflows/attest.yml@refs/heads/main

G1 ownerid_gate.py cert_A.pem : name-pin (SAN+issuer) match = True; .1.17 = P_OWNER_ID_POC; VERDICT ADMIT; exit 0.
G2 ownerid_gate.py cert_B.pem : name-pin match = True (SAN byte-identical to A); .1.17 = S_OWNER_ID_POC;
   trusted = P_OWNER_ID_POC; owner-id continuity False; VERDICT REJECT; exit 1.
   (This is the Listing-1 point: the name pin that stock policy-controller/Kyverno express accepts the
    successor; only the owner-id continuity check separates B from A.)

V1 nak-verify verify poc-B.bundle.jsonl P_OWNER_ID_POC --artifact poc-B.artifact.bin --san <SAN> :
   full offline Sigstore verification PASSES, then owner-id pin fails -> REJECT, exit 2.
V2 nak-verify verify poc-B.bundle.jsonl S_OWNER_ID_POC --artifact poc-B.artifact.bin --san <SAN> :
   ACCEPT, exit 0. (Same bundle; pinning B's own id accepts -> proves the bundle is otherwise fully
   valid, so V1's rejection is solely the owner-id continuity, not a broken bundle.)
V3 control: nak-verify verify poc-B.bundle.jsonl S_OWNER_ID_POC --artifact poc-A.artifact.bin :
   REJECT (subject-digest binding fails: B's bundle presented with A's artifact bytes). exit 2.
