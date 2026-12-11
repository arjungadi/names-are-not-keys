# Reference verifier: the owner-identifier pin with predecessor-signed hand-off

`SPEC.md` is the normative specification (rules R0-R10, H1-H5). `nakverify/` implements it (stdlib + `cryptography`;
the Sigstore backend uses `sigstore-python` >= 4.5 for the cryptographic verification).

## Use

Policy file (JSON; the owner identifier is recorded from a certificate the consumer already trusts):

    {"issuer": "https://token.actions.githubusercontent.com", "owner_ids": ["<owner id>"],
     "workflow_path": ".github/workflows/release.yml", "ref": "refs/heads/main"}

Optional members: `repository_ids` (pin `.1.15` too), `handoff_max_age_seconds`.

    python3 -m nakverify bundle --policy POLICY.json --trusted-root trusted_root.json --artifact FILE BUNDLE.jsonl
    python3 -m nakverify lab    --policy POLICY.json --ca chain.pem --artifact FILE --sig SIG CERT.pem \
                                [--handoff STATEMENT.json STATEMENT.sig SIGNER-CERT.pem CA.pem]
    python3 -m nakverify crypto --trusted-root trusted_root.json BUNDLE.jsonl   # Sigstore checks only

Exit 0 = accept, 1 = reject (including a file that is not a bundle), 2 = usage error, unreadable file, or invalid policy. In `bundle` and `lab` modes the output is JSON with a reason
code (SPEC §4-§6 and §8); `crypto` mode prints PASS or FAIL per bundle.

## Tests

    ./run_tests.sh                 # unit, property/fuzz, sealed-R3b regression, CLI, glue, real bundles
    NAKVERIFY_GO_VERIFY=<go_verify> ./run_tests.sh   # + the sigstore-go differential (driver: ../records/R2/harness/go_verify)

`run_tests.sh` writes `RESULTS.json` (counts) and `COVERAGE.txt` to `$NAKVERIFY_OUT`, by default a new temporary
directory; the recorded results are `tests/RESULTS.json`, `tests/COVERAGE.txt` (run without the sigstore-go driver)
and `tests/RESULTS-with-originals.json`, `tests/COVERAGE-with-originals.txt` (run with the sigstore-go driver).
Other variables: `NAKVERIFY_FUZZ_SCALE` multiplies the property-test iteration counts, and `NAKVERIFY_REPORT_DIR`
makes the differential tests write their verdict matrices there.

| File | What it covers |
|---|---|
| `test_der.py` | R4: canonical DER UTF8String; wrong tags, indefinite/non-minimal/5-octet lengths, truncation, trailing bytes and TLVs, invalid UTF-8 |
| `test_policy_load.py` | R0: empty or missing expected values, wrong types, unknown members, duplicate JSON keys, canonical identifiers (leading zeros, whitespace, non-ASCII digits) |
| `test_certificate.py` | R1-R8, and bypasses 1 and 3 of paper Section 8.1 with the repository part of bypass 4: name-valued extension instead of `.1.17`; missing extension fails closed; another repository of the same owner (`.1.15` pin); issuer scoping and case; workflow/ref exactness; several SANs; duplicate `.1.17`; rename acceptance |
| `test_sets.py` | R9/R10 (lab): every certificate (bypass 2), order independence, empty set, identifier and workflow constraints from the same certificate (bypass 4) |
| `test_handoff.py` | H1-H5 and SPEC §7: valid; signed by the successor; wrong target, issuer, predecessor, pinned id; signer from another issuer or workflow; signer not issued by the anchor; tampered statement; malformed statements; back-dated, not-yet-effective, stale; replay; chains; deleted predecessor and manual approval |
| `test_r3b_sealed.py` | the sealed R3b laboratory certificates and hand-offs (byte-identical to the seal): P, renamed Pr, S, S + hand-offs, X; hand-off size 2,317 B (statement 158, signature 70, certificate 2,089) |
| `test_property.py` | seeded property/fuzz tests: DER round trip; only canonical encodings accepted (30,000 mutated or random inputs); canonical-id oracle; policy vs. an independent oracle on random certificates; rename metamorphic relation; set semantics; statement parser robustness |
| `test_backend_glue.py` | the Sigstore-backend checks around the cryptographic verification (stubbed): artifact binding, payload type, crypto failure before/after the policy, input forms; order-independent reason codes; trust-anchor and signer-key edge cases |
| `test_real_bundles.py` | real production bundles of the self-owned runs (R1, E3-MIN, PoC): P accepted and S rejected with full Sigstore verification passing for both; repository pin; artifact binding; multi-bundle sets; raw `gh` download fails closed; tampered bundle |
| `test_differential.py` | sigstore-python (policy objects, and full verification on real bundles) and sigstore-go (driver binary): verdict agreement on real bundles; the reference verifier is never more permissive than sigstore-python's owner-id policy |
| `test_cli.py` | exit codes |
| `conftest.py` | shared fixtures (two in-memory local CAs) and the writer of `RESULTS.json` (`NAKVERIFY_RESULTS`) |
| `real.py` | loader for the real production bundles: resolves them under `NAKVERIFY_ORIGINALS` (default: the artifact root) and checks each against `real_bundles.json` |

The real production bundles contain the names of the fixture organizations; they are included under `../records/`
(`tests/real_bundles.json` lists their paths and the sha256 of each bundle file). Three differential tests also need
the sigstore-go driver (`NAKVERIFY_GO_VERIFY`, built with `go build` in `../records/R2/harness/go_verify`); without
it they are skipped.

`bench/mutation_check.py` applies 29 deliberate defects, covering rules R2-R7, R9 and R10 and the hand-off rules H1-H5, and checks that the
suite fails on each; the results are in `bench/mutation-results.json`.

## Overhead benchmark

    python3 bench/bench.py [--out FILE] [--r3b-verifier ../records/R3b/lab/handover_verify.py]

See the docstring of `bench/bench.py` for exactly what is timed. The recorded run, `bench/results.json`, records the host, versions, per-trial values, and (with `--r3b-verifier`) the sealed R3b verifier re-run on the same host.

## Test certificates

Apart from the real production bundles above, all test certificates come from an in-memory local CA (`tests/localca.py`) created per test run, or from the sealed
R3b laboratory run (a local Fulcio with an ephemeral CA). No key is stored; no network service is used.
