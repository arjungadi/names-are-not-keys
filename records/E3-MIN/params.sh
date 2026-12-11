#!/usr/bin/env bash
# Fill in ONCE, before any event. Nothing here changes afterwards.
export P_NAME="fixture-name-e3"              # predecessor org name — the name that gets freed and re-taken
export P_REPO="release-fixture"       # repo name, recreated identically by the successor
export TAG="v1"                      # release tag, reused by the successor so the URL is identical
export ASSET="artifact.bin"
export WORKFLOW=".github/workflows/release.yml"
export REF="refs/heads/main"
export ISSUER="https://token.actions.githubusercontent.com"
# Captured BEFORE the rename by capture_ids.sh — the whole experiment depends on this:
export P_OWNER_ID="P_OWNER_ID_E3"        # .1.17 of the predecessor (captured 2026-10-31T10:34:41Z)
export P_REPO_ID="P_REPO_ID_E3"       # .1.15 of the predecessor (captured 2026-10-31T10:34:41Z)
export EXACT_SAN="https://github.com/${P_NAME}/${P_REPO}/${WORKFLOW}@${REF}"
export ASSET_URL="https://github.com/${P_NAME}/${P_REPO}/releases/download/${TAG}/${ASSET}"
