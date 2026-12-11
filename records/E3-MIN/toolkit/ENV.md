# ENV

- captured_utc: 2026-10-31T10:39:08Z
- os: Darwin 24.4.0 x86_64
- gh: gh version 2.103.3 (2026-10-26)
- cosign: - kubectl: not installed
- kind: not installed
- python3: Python 3.12.3
- go: - sigstore-python: 4.5.0
- policy-controller/kyverno: n/a

## gh client used for E3-MIN (recorded 2026-10-31)
- `gh` 2.103.3 (2026-10-26), official prebuilt `gh_2.103.3_macOS_amd64.zip`,
  sha256 `a2f86418f4350ae6e9ec60d5000bdf7665728436946a97fc27fe50e6ae752682`,
  matching the vendor's published `gh_2.103.3_checksums.txt`.
- Chosen over the Homebrew path because Homebrew publishes no bottle for Intel on this
  macOS and the from-source build is blocked by outdated Command Line Tools.
- Placed first on `PATH` when running the consumer scripts; the scripts themselves were
  not modified after being written (pre-event integrity).
- 2.103.3 post-dates the identity-matching fixes GHSA-wjmr-j3rp-mh2g and
  GHSA-4mq3-hpgx-9cx8 (both fixed in 2.102.0), so neither can explain a verdict.
