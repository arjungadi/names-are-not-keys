# RUNLOG — verifier-fix (UTC)

Host: author-owned macOS, Darwin 24.4.0 x86_64. See `ENV.md` for tool versions. No network at verify time.

- **2026-11-26T14:27:17Z** — `PREDICTIONS.md` written and hashed (`PREDICTIONS.sha256`,
  sha256 `0d670dbe…7bc4`) before any verifier-fix code ran.
- **2026-11-26T~14:28Z** — `bash run.sh` executed. All inputs are local: pinned public trust root
  `the pinned public Sigstore trust root`; real E3-MIN bundles (`before`/`after`); sealed R3b lab certs
  and hand-off statements (`../R3b/lab/out/`).
- **2026-11-26T14:28:51Z** — `ENV.md` captured.

## Predicted vs observed (all 11 held; zero falsifications)

| Cell | Prediction | Observed | file |
|---|---|---|---|
| A1 | before, id-pin → ACCEPT | crypto PASS; `.1.17` P_OWNER_ID_E3 == pin → ACCEPT (exit 0) | out/A1-before-idpin.txt |
| A2 | after, id-pin → REJECT | crypto PASS; S_OWNER_ID_E3 ≠ P_OWNER_ID_E3 → REJECT (exit 1) | out/A2-after-idpin.txt |
| A3 | after, name-pin → ACCEPT | NAME-pin verify_dsse(after) → ACCEPT (attack) | out/A3-after-namepin.txt |
| B4 | cert-P, id-pin 1001 → ACCEPT | 1001 == 1001 → ACCEPT | out/B4-P-idpin.txt |
| B5 | cert-Pr (rename), id-pin 1001 → ACCEPT | 1001 == 1001, SAN owner changed → ACCEPT | out/B5-Pr-idpin.txt |
| B6 | cert-S (re-reg), id-pin 1001 → REJECT | 1002 ≠ 1001 → REJECT | out/B6-S-idpin.txt |
| B7 | name-pin: Pr REJECT, S ACCEPT | Pr REJECT (false reject), S ACCEPT (attack) | out/B7-namepin-lab.txt |
| C8 | S + hand-off P→1002 → ACCEPT | admitted by hand-off signed by predecessor 1001 → ACCEPT | out/C8-S-handoff-P1002.txt |
| C9 | S + hand-off S-self → REJECT | signed by owner 1002, not pinned 1001 → REJECT | out/C9-S-handoff-Sself.txt |
| C10 | S + hand-off P→1003 → REJECT | statement does not name 1001 → 1002 → REJECT | out/C10-S-handoff-P1003.txt |
| D | size ≈2317 B; with-hand-off > without | 2317 B; 641.1 µs → 1252.8 µs median (fresh); sealed R3b 675.5 → 1277.7 µs | out/D-overhead.txt |

## Notes / deviations

- **sigstore-python is 4.5.0** here (R3b used 4.5.1; E3-MIN used 4.5.0). The policy API
  (`OIDCIssuer`, `OIDCSourceRepositoryOwnerIdentifier`, `verify_dsse`) is unchanged across these; the
  real-data result (A1/A2) stands on 4.5.0.
- The `UserWarning: Attribute's length must be >= 2 and <= 2, but it was 3` in the C8–C10 outputs comes
  from the `cryptography` library parsing the **ephemeral lab CA**'s subject name (documented in the R3b
  README); it does not affect verification. Not present for the real bundles (A/B).
- **Cert mode is policy-only** by design: the lab certs chain to a local CA with no Rekor entry, so the
  cryptographic/log half is not re-checked there (it is for the real bundles in A1/A2 via `verify_dsse`).
  This mirrors how E3-MIN's Consumer I was described: a policy check on the leaf, with the crypto half
  done by the signer tool for the same bundle.
- The overhead re-run drives the **sealed** R3b `handover_verify.py` on the sealed R3b inputs, so the
  fresh numbers are a reproduction of the same measurement on this host, not a new experiment.
