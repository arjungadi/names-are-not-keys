# npm trusted-publishing binding-window takeover (warmed-org rename variant, 2026-08-07)

**Result: CONFIRMED.** npm binds the trusted-publisher owner-id via trust-on-first-use (captured at first OIDC
publish, not resolved at config-save). A principal controlling the configured org NAME at first-publish binds
their id — even though the config was created intending a different principal.

## The sequence (all self-owned)
- npm package `fixture-npm-pkg-tofu` (owner: fixture-npm-scope), bootstrapped 1.0.0 via a granular token (revoked).
- Trusted Publisher configured for org **`fixture-npm-p-renamed`** when that name resolved to **V** (fixture-name-poc-old,
  owner-id **P_OWNER_ID_NPM**). npm SAVED it without resolving/pinning an id.
- Name handed over via renames: V renamed `fixture-npm-p-renamed`→`fixture-npm-name-retired` (id P_OWNER_ID_NPM); A
  (fixture-name-poc) renamed `fixture-npm-name`→`fixture-npm-p-renamed` (id **S_OWNER_ID_NPM**). No new-org Actions hold (renames).
- A published `fixture-npm-pkg-tofu@1.0.1` first via OIDC from `fixture-npm-p-renamed/demo`.

## Evidence
- OIDC claims minted: `repository_owner: fixture-npm-p-renamed`, `repository_owner_id: S_OWNER_ID_NPM` (A, NOT intended V P_OWNER_ID_NPM).
- npm token exchange: `POST 201 …/oidc/token/exchange/package/fixture-npm-pkg-tofu`; `PUT 200`; `+ fixture-npm-pkg-tofu@1.0.1`.
- Provenance to Rekor: logIndex **LOGINDEX_NPM_1**. Run: RUNID_NPM_TOFU. Files: tofu-run-RUNID_NPM_TOFU.log, v1.0.1-attestations.json.
- The bound id (S_OWNER_ID_NPM) ≠ the id the config author intended (P_OWNER_ID_NPM) → cross-principal takeover of a
  trusted-publisher config on a DEFENDED registry.

## Scope
Proves the **pre-first-publish binding window is OPEN** on npm: the id is TOFU-captured at first publish, so whoever
controls the configured name at first-publish binds. It does NOT claim npm fails to block
POST-first-publish resurrection (it does — separate baseline). Cleanup: unpublish ≤72h; rename orgs back.

## Consumer-side acceptance (2026-08-07; re-captured 2026-08-09)

> 2026-08-09: the `npm audit signatures` transcript is now archived at
> `consumer-audit-signatures-2026-08-09.txt` in this directory. Re-captured self-owned
> (`npm install fixture-npm-pkg-tofu@1.0.1 && npm audit signatures` in a clean project) with the package still
> published (dist-tag latest = 1.0.1); stdout committed verbatim: **"1 package has a verified registry
> signature" + "1 package has a verified attestation."** Supersedes the 2026-08-08 correction.
> The publish-side takeover is also verified (Rekor logIndex LOGINDEX_NPM_1, live).
`npm install fixture-npm-pkg-tofu@1.0.1` then `npm audit signatures` →
**"1 package has a verified registry signature" + "1 package has a verified attestation."**
So the takeover's output passes npm's OWN provenance verification — a downstream consumer running the recommended
`npm audit signatures` supply-chain check trusts the attacker-published package as legitimately attested from
`fixture-npm-p-renamed`. This is the npm analog of the signing-forgery's admission-gate acceptance: the exploit reaches the
consumer's trust decision, not just the registry.
