# Corrections — R5

## C1. First execution (out-run1-harnessbug/) — discarded, harness bug in phase 3.
The first run of `r5b-run.sh` changed the registry's advertised signing key for v1.0.0 to Y but did
not re-sign `SHA256SUMS_1.0.0` with Y; the file on disk still carried X's detached signature from
`setup.sh`. `tofu init` therefore fetched X's signature while the registry advertised Y's public
key, and correctly refused it:

    Error while installing registry.nak.local/nak-corp/demo v1.0.0: the provider is not signed
    with a valid signing key; please contact the provider author
    (authentication signature from unknown issuer)

This is not the phase-3 scenario (it is a key/sig mismatch, which OpenTofu is supposed to reject).
The archived artifact transcript shows v1.0.0 re-signed by Y and accepted. The harness was corrected
to re-sign `SHA256SUMS_1.0.0` with Y over the unchanged content before serving key=Y, and the full
run (setup + four phases) was re-executed from scratch with freshly generated keys and freshly
pre-registered predictions (PREDICTIONS.sha256 hashed at 2026-11-25T18:09:02Z, before the phases).
The discarded run is kept verbatim in `out-run1-harnessbug/` and its predictions in
`PREDICTIONS-run1-harnessbug.md`.

Note: `out/exits.txt` was opened in append mode and contains the phase-exit lines from both
executions in order (phase3 exit=1 from run 1, then phase1..4 = 0,0,0,1 from run 2). The canonical
per-phase outputs are the `out/transcript_*.txt` files, which were truncated and rewritten by run 2.
