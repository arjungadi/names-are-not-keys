# PREDICTIONS — verifier-fix (owner-id continuity reference verifier)

Written before any verifier-fix code was run. Hashed into `PREDICTIONS.sha256` before execution.
Host: author-owned macOS (Darwin 24.4.0, x86_64). All inputs are local, self-owned, or already-sealed
evidence; no third party is contacted; no network at verify time.

Tool under test: `nak_idpin.py` — the owner-id continuity reference verifier. It replaces the stock
name pin (SAN + issuer) with an **issuer + owner-id (.1.17)** pin, and admits a *changed* owner-id only
via a predecessor-id-signed hand-off statement.

Inputs:
- REAL Sigstore bundles from E3-MIN (`../E3-MIN/evidence/{before,after}/*.jsonl`),
  pinned public trust root `the pinned public Sigstore trust root`.
  before: owner-id P_OWNER_ID_E3; after: owner-id S_OWNER_ID_E3; SAN byte-identical across the two.
- CONTROLLED lab certificates from the sealed R3b run
  (`../R3b/lab/out/cert-{P,Pr,S,X}.pem`, chain `chain.pem`), lab issuer
  `http://127.0.0.1:8098`: P id 1001 (holder), Pr id 1001 (P after a rename, SAN owner segment changed),
  S id 1002 (P's freed name re-registered, SAN byte-identical to P), X id 1003 (unrelated).
- Sealed R3b hand-off statements P→1002, P→1003, S-self.

## Predictions

### A. Real data, end to end (bundle mode, full offline Sigstore verification + id pin)
1. `bundle before, pin issuer+P_OWNER_ID_E3` → **ACCEPT**, exit 0 (crypto checklist passes; owner-id matches).
2. `bundle after,  pin issuer+P_OWNER_ID_E3` → **REJECT**, exit 1, printing observed S_OWNER_ID_E3 ≠ pinned
   P_OWNER_ID_E3 (crypto checklist passes; owner-id is the only discriminator — the re-registration case).
3. Stock **name** pin on `after` (SAN + issuer) → **ACCEPT** (the attack the paper reports: byte-identical
   SAN, different principal). Recorded as a contrast.

### B. Controlled rename / re-registration (cert mode, policy only on the leaf)
4. `cert-P, pin issuer+1001` → **ACCEPT** (the current holder).
5. `cert-Pr, pin issuer+1001` → **ACCEPT** — a legitimately **renamed** owner: owner-id unchanged (1001),
   SAN owner segment changed (`lab-org` → `lab-org-renamed`). The id pin does not false-reject the rename.
6. `cert-S, pin issuer+1001` (no hand-off) → **REJECT** — re-registration: owner-id 1002 ≠ 1001, SAN
   byte-identical to P.
7. Stock **name** pin on `cert-Pr` → **REJECT** (false-rejects the legitimate rename), and on `cert-S` →
   **ACCEPT** (the attack). Recorded as the contrast that motivates the id pin.

### C. Secure ownership handover (cert mode, changed id admitted only by predecessor-signed hand-off)
8.  `cert-S, pin 1001, --handoff P→1002` (signed by owner 1001) → **ACCEPT** (owner-id 1002 admitted by a
    valid predecessor-signed hand-off).
9.  `cert-S, pin 1001, --handoff S-self` (signed by owner 1002, the successor) → **REJECT** (the hand-off
    is not signed by the pinned predecessor — auto-admission on a holder-controlled signal is refused).
10. `cert-S, pin 1001, --handoff P→1003` (names the wrong successor) → **REJECT** (statement does not name
    1001 → 1002).

### D. Overhead (re-run of the sealed R3b benchmark on this host)
11. Hand-off material size ≈ 2,317 bytes; median verify time with a hand-off is a low single-digit
    multiple of the no-hand-off time, both sub-millisecond-to-low-millisecond (sealed R3b: 675.5 µs →
    1,277.7 µs median). The fresh reproduction may differ by host load; the ordering (with-hand-off >
    without) must hold.

## Falsification conditions
- Any real-data cell A1/A2 inverts (before rejected, or after accepted under the id pin).
- The id pin false-rejects the rename (B5 REJECT) or accepts the re-registration (B6 ACCEPT).
- A hand-off not signed by the pinned predecessor is accepted (C9/C10 ACCEPT).
- The crypto checklist does NOT pass on the real bundles (i.e. the rejection in A2 is due to a broken
  bundle rather than the owner-id), which would be shown by the issuer-only crypto step failing.
