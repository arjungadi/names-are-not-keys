#!/usr/bin/env bash
# Filled once, before any namespace event. Not edited afterwards (sha256 recorded in the run log).
export P_NAME="fixture-name-r1"
export S_PRE_NAME="fixture-s-original-r1"
export REPO_A="release-fixture"            # default repository (no release immutability)
export REPO_B="release-fixture-immutable"  # repository with release immutability enabled before v1
export TAG="v1"
export ASSET="artifact.bin"
export WORKFLOW=".github/workflows/release.yml"
export REF="refs/heads/main"
export ISSUER="https://token.actions.githubusercontent.com"
export P_OWNER_ID="P_OWNER_ID_R1"
export P_REPO_A_ID="P_REPO_A_ID_R1"
export P_REPO_B_ID="P_REPO_B_ID_R1"
export GH="$HOME/bin/gh-pinned"
export COSIGN="$HOME/bin/cosign"
