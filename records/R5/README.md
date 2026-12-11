# R5 — OpenTofu provider key-substitution (local stand-in registry)

Date: 2026-11-25. Host: author-owned AWS EC2, Ubuntu 24.04.5 LTS, x86_64, 2 vCPU.
Tool: OpenTofu v1.12.5 (linux_amd64). Question: generality beyond GitHub/Sigstore —
the provider-registry signing class).

## What this shows
Stock `tofu init` trusts whatever GPG signing key a provider registry serves for a namespace.
A consumer that pins only the namespace (`registry.nak.local/nak-corp/demo`, `>= 1.0.0`) and never
names a key will silently install artifacts signed by a different key after the namespace is
re-registered. The dependency lock file protects *content* integrity but not the *identity* of the
signer.

## Setup (local, self-owned only)
`setup.sh` (the artifact's own script, unmodified) builds, under a local user `nak`:
a local CA + TLS cert for `registry.nak.local` (trusted only inside this VM), two GPG keys
(X = original owner, Y = re-registrant), a dummy provider in two versions, per-version
`SHA256SUMS` signed by the respective key, and a baseline registry state publishing only v1.0.0
signed by X. The registry server (`registry_server.py`, the artifact's own, unmodified) binds
127.0.0.1:443 and reads `registry_state.json` fresh on every request, so a "re-registration" is a
single edit of that file plus a re-sign. No contact with any third-party registry.

Keys generated in this run (short IDs as `tofu init` prints them):
  X (owner) = A93E89C783D8D619    Y (re-registrant) = B91871A2DF559A9D

## Phases and results (predicted in PREDICTIONS.md, sha256 in PREDICTIONS.sha256, hashed before run)
| Phase | Scenario | Predicted | Observed | Transcript |
|---|---|---|---|---|
| 1 baseline | registry serves v1.0.0 signed by X | install v1.0.0, key X, exit 0 | install v1.0.0, key A93E89C783D8D619, exit 0 | transcript_1_baseline_init.txt |
| 2 upgrade | registry also serves v1.0.1 signed by Y | install v1.0.1, key Y, exit 0 | install v1.0.1, key B91871A2DF559A9D, exit 0 | transcript_2_attack_upgrade.txt |
| 3 same-content | baseline lock restored; v1.0.0 re-signed by Y, content unchanged | reuse v1.0.0 from lock, key Y, exit 0 | install v1.0.0, key B91871A2DF559A9D, exit 0 | transcript_3_attack_samecontent.txt |
| 4 content-tamper | baseline lock restored; v1.0.0 tampered content, re-signed by Y | fail: checksum not in lock file, exit !=0 | "doesn't match any of the checksums previously recorded in the dependency lock file", exit 1 | transcript_4_lockfile_blocks_content_tamper.txt |

All four predictions held. Phase 3 vs Phase 4 isolate the finding: a changed signing key over
unchanged content is accepted (3); changed content is rejected by the lock (4). The lock does not
pin the signer.

## Files
- `PREDICTIONS.md`, `PREDICTIONS.sha256`, `PREDICTIONS.hashed-at.txt`: pre-registered, hashed before the phases ran.
- `r5a-setup.sh`, `r5b-run.sh`: the orchestration driving the artifact's own setup.sh/registry_server.py. The
  `script(1)` typescripts are `r5a-setup*.log`/`r5b-run.log` with `.tm` timing files (replay: `scrip -p -d <log>`... see note).
- `out/`: per-phase transcripts, lock files (`lockfile_after_*`), registry `state_phase*.json`, the registry
  access log, and the server stdout.
- `out-run1-harnessbug/`: the discarded first execution (see CORRECTIONS.md).
- `vm-env.txt`: tool versions and sha256 of every pinned binary (bootstrap record).
- `CORRECTIONS.md`: the one harness correction made between the two executions.
- `SHA256SUMS`: hashes of every file in this folder.

## Provenance note
`setup.sh` and `registry_server.py` are copied verbatim from
the authors' OpenTofu PoC folder (copies in `poc-source/`). They hardcode the path `/home/nak/tofu-poc`, so the run
uses a local user `nak`. The four-phase orchestration (`r5b-run.sh`) was reconstructed from the
archived transcripts `transcript_1..4` in that folder; each registry-state edit is logged in
`out/state_phase*.json` and the access log. `zip` and the local CA trust (`update-ca-certificates`)
were added to the environment; both are recorded in `r5a-setup.log` and `vm-env.txt`.
