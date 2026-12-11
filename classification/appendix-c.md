## Appendix C. Full System Classification

Tables 8 to 13 list all 145 identity-binding systems we classified against the conditions of Section 3.3, grouped by class, with their status as of 27 November 2026, and that of row P18 as of December 2026. A verdict of *exposed* means all conditions are met; *first-use window*, exposed until the identifier is captured at first use; *non-default configuration*, exposed only in the documented configuration listed; *undetermined*, a decisive fact is not public; *outside*, a different trust mechanism or no stored binding. In the Exposed configuration column, *none* on an exposed row means the default configuration is exposed; on a defended row, the column records a residual case or opt-in that the verdict does not count. Tier T1V means every decisive cell rests on a primary source or one of our experiments and was re-checked; T2 means provisional, because a decisive cell is derived (D) or unknown (U); OPEN means a decisive cell is unsettled. Evidence is *tested* where we ran the system and *documented* where we read its specification or source. Mechanisms: M1 never reassign the identifier; M2 reservation, cooldown or popularity-gated retirement; M3 the issuer refuses to re-mint the old string for a new principal; M4 resolve the name to an identifier when the binding is written and enforce the identifier; M5 lock the identifier on first use; M6 the principal is a key, and succession needs the predecessor's endorsement; M7 time-scoped binding; M8 bounded lifetime with revalidation or revocation; M9 notify relying parties of recycling; M10 human re-authorization gate; M11 opaque, random or key-derived identifier; M12 content address instead of identity; M13 secret-gated first-use binding. C1–C4 abbreviate Conditions 1–4; fpt and ghec are GitHub's Free/Pro/Team and Enterprise Cloud plans.

*Table 8. Class A: authentication and identity federation.*

| ID | System | Verdict | Exposed configuration | Mechanism | Tier | Evidence |
|---|---|---|---|---|---|---|
| A01 | Google consumer accounts (`sub`; @gmail.com) → any RP | defended | none | M1 | T1V | documented |
| A02 | Google Workspace → RP | non-default configuration | RP keyed on email (an admin can reassign the address) | M1 (`sub`) | T1V | documented |
| A03 | Microsoft Entra ID → RP / API | non-default configuration | RP keyed on email, UPN or `preferred_username` ("can also be reused over time") | M1 (`oid`/`sub`) | T1V | documented |
| A04 | Sign in with Apple → RP | defended | none | M11, M9 | T2 | documented |
| A05 | GitHub as OAuth IdP → RP | non-default configuration | RP keyed on `login` | M1 (numeric id) | T1V | documented |
| A06 | GitLab.com as OIDC IdP → RP | non-default configuration | RP keyed on `preferred_username` | M1 (`sub`) | T2 | documented |
| A07 | Okta → RP | non-default configuration | RP keyed on login or email | M1 (presumed; id non-reuse U) | T2 | documented |
| A08 | Auth0 (`provider\|upstream-id`) → RP | non-default configuration | Google Workspace connection with default `user_id` = email (fixed at creation) | M10 | T1V | documented |
| A09 | Auth.js / NextAuth account linking | defended | `allowDangerousEmailAccountLinking`; email (magic-link) provider keyed on the address (inherits A14) | M10 | T1V | documented |
| A10 | Keycloak identity brokering | defended | AutoLink by email; SAML broker Principal Type = attribute | M10 | T1V | documented |
| A11 | Firebase Auth / Identity Platform | non-default configuration | any SAML ("trusted") provider enabled: auto-link by verified email is the default | M10 | T2 | documented |
| A12 | AWS Cognito `AdminLinkProviderForUser` | non-default configuration | link pre-staged on the email attribute (AWS's own example) | M1 via `Cognito_Subject` | T1V | documented |
| A13 | Spring Security OAuth2 Login | defended | app-chosen non-`sub` attribute; built-in X provider defaults to `username` | M1 | T1V | documented |
| A14 | Email as account-recovery channel | exposed | default (at providers that recycle addresses) | M7 (RFC 7293), M2 | T1V | documented |
| A15 | Phone number / SMS OTP | exposed | none | M2 (45–90-day aging), M7 (FCC RND) | T1V | documented |
| A16 | AT Protocol (`did:plc` defended; `did:web` follows its domain) | non-default configuration | `did:web` identity | M11 | T1V | documented |

*Table 9. Class B: authorization policies and workload identity.*

| ID | System | Verdict | Exposed configuration | Mechanism | Tier | Evidence |
|---|---|---|---|---|---|---|
| B01 | AWS IAM role trust policy `Principal` ARN (roles, users); S3 bucket policies show never-reused unique ids; other resource policies inferred | defended | re-saving the policy re-resolves the name | M4 (ARN → unique id at save; documented by 2017-12-23) | T1V | documented |
| B02 | AWS IAM `aws:PrincipalArn` condition keys; identity policies on friendly names | exposed | none | none ("AWS does not convert condition key ARNs to IDs") | T1V | documented |
| B03 | GCP IAM allow-policy role bindings | defended | adding a binding for "a new principal with the same name" | M4 (`deleted:…?uid=`; documented by 2018-11) | T1V | documented |
| B04 | GCP service account attached to a resource | defended | none | M4 | T1V | documented |
| B05 | GCP Workload Identity Federation ← external IdP (e.g. GitHub name conditions) | non-default configuration | name or email attribute mapped and granted by attribute or pool; Google warns | none on the federated side | T1V | documented |
| B06 | GKE Workload Identity | non-default configuration | principal by Kubernetes SA name (by UID is defended) | M4 (UID form) | T1V | documented |
| B07 | Azure RBAC role assignment (`principalId`) | defended | `--assignee` re-resolution | M4 | T1V | documented |
| B08 | Azure managed identity re-created under the same name | defended | none | M4 | T1V | documented |
| B09 | Entra workload identity federation ← GitHub OIDC | defended | classic FIC with a custom `sub` template without `repo` | M3 (immutable `sub`) for classic FIC; M4 enforced by the RP for flexible FIC | T1V | documented |
| B10 | GitHub OIDC → AWS IAM trust policy | non-default configuration | restriction on name claims (`repository`, `actor`) with a broad `sub`; AWS warns | M3 (immutable `sub`) when `sub`-restricted | T1V | documented |
| B12 | GitLab.com OIDC → cloud policy on a path `sub` | defended | none | M3 (issuance guard) | T1V | documented |
| B13 | GitLab Self-Managed → AWS (only `sub` supported) | defended | the admin disables `block_jwt_for_reclaimed_paths`; paths vacated before 19.1 | M3 | T2 | documented |
| B14 | CircleCI OIDC → AWS | defended | none | M11 | T1V | documented |
| B15 | Kubernetes RBAC User/Group from OIDC | non-default configuration | username claim = email at an IdP that reuses addresses | M1 inherited (default `sub`) | T1V | documented |
| B16 | Kubernetes RBAC referring to a ServiceAccount that is re-created | exposed | none | none (RBAC `Subject` has no uid) | T1V | documented |
| B17 | Kubernetes bound service-account tokens | defended | none | M4 (name and UID re-checked) + M8 | T1V | documented |
| B18 | Vault Kubernetes auth (role `bound_service_account_names`) | exposed | default (entity policies via the default UID alias are defended) | M4 for the alias only | T1V | documented |
| B19 | Vault GitHub auth (org pinned by id; user map by login) | defended | successor already admitted to the org | M4 (org) + M10 | T1V | documented |
| B20 | Vault LDAP/Okta/Kerberos/RADIUS/TLS name aliases | exposed | none | none | T1V | documented |
| B21 | Vault JWT/OIDC auth (`user_claim`, no default) | non-default configuration | `user_claim` = email or username | M1 inherited | T1V | documented |
| B22 | Active Directory / Windows ACLs (SIDs) | defended | SIDHistory (deliberate succession) | M1 + M4 ("never reuse SIDs") | T1V | documented |
| B23 | Unix accounts (UIDs; sudoers by name or `#uid`) | exposed | none | none (UIDs are recyclable) | T1V | documented |
| B24 | LDAP groups (`member` DN vs `uniqueMember` with UID) | non-default configuration | `member` / DN-only | M4 (X.520 uniqueMember) | T1V | documented |
| B25 | SPIFFE/SPIRE within a trust domain | exposed | none | none | T1V | documented |
| B26 | Istio AuthorizationPolicy principals | exposed | none | none | T1V | documented |
| B27 | GitHub CODEOWNERS | defended | successor already has write access | M10 (write gate) | T1V | documented |
| B28 | GitHub rulesets bypass list (`actor_id`) | defended | none | M4 | T1V | documented |
| B29 | GitLab protected branches (`user_id`) and CODEOWNERS (membership) | defended | none | M4, M10 | T1V | documented |
| B30 | OpenSSH certificate principals (`AuthorizedPrincipalsFile`) | exposed | default (certificates default to no expiry; a successor gets a fresh certificate for the same principal) | none (M7/M8 do not help; KRL revokes only the predecessor) | T1V | documented |
| B31 | SPIFFE federation across trust domains (`https_spiffe`, static bundles) | defended | `https_web` bundle endpoint (U) | M6 (key-scoped) | T1V | documented |
| B32 | opkssh / OpenPubkey SSH authorization (`/etc/opk/auth_id`) | non-default configuration | the vendor's email examples at an IdP that reassigns addresses, e.g. the vendor example using the personal-Microsoft-account tenant; generic `oidc:<claim>:<value>` name claims such as `repository` (D); `email_verified` is only logged, not enforced | M3 inherited (GitHub immutable `sub`); M1 (`sub`) | T1V | documented |

*Table 10. Class P: software publishing authorization.*

| ID | System | Verdict | Exposed configuration | Mechanism | Tier | Evidence |
|---|---|---|---|---|---|---|
| P01 | GitHub → PyPI | defended | configuration written after the handover | M4 | T1V | documented |
| P02 | GitLab → PyPI (namespace id pinned on first use; merged 2026-11-03) | first-use window | none | M5 | T1V | documented |
| P03 | Google service account → PyPI | defended | non-SA email (restricted inbox) | M1 | T1V | documented |
| P04 | ActiveState → PyPI | defended | none | M4 | T2 | documented |
| P05 | GitHub → npm | first-use window | none | M5 (≤48 h) | T1V | tested |
| P06 | GitLab → npm | first-use window | none | M5 (≤48 h) | T1V | documented |
| P07 | CircleCI → npm | defended | none | M11 | T1V | documented |
| P08 | GitHub → crates.io | defended | configuration-time residual | M4 | T1V | documented |
| P09 | GitLab → crates.io | first-use window | none | M5 | T1V | documented |
| P10 | GitHub → RubyGems | defended | configuration-time residual | M4 | T1V | documented |
| P11 | GitHub → NuGet | first-use window | none | M5 (7-day restartable window) | T1V | documented |
| P12 | GitLab → NuGet (code locks `namespace_id`/`project_id`) | first-use window | none | M5 | T1V | documented |
| P13 | GitHub → pub.dev | first-use window | none | M5 (fail-closed) | T1V | documented |
| P14 | GitHub → JSR | defended | link-time residual | M4 | T1V | documented |
| P15 | GitHub/GitLab → Packagist | first-use window | none | M5 (freeze) | T1V | documented |
| P16 | GitHub/GitLab → Open VSX trusted publishing (landed 2026-11; deployment U) | defended | none | M4; M13 for private repos | T2 | documented |
| P17 | Open VSX login identity (`authId` mismatch refused) | defended | none | M5 | T2 | documented |
| P18 | GitHub → OpenTofu provider-key admission | exposed | default (new provider versions under a re-registered namespace; published versions immutable on the public registry) | none (lock-file change left to operator review) | T1V | tested on a stand-in registry; maintainers' response |
| P19 | GitHub → Terraform Registry keys | undetermined | none | unknown | OPEN | documented |
| P20 | GitHub → Maven Central `io.github.*` | undetermined | none | unknown | OPEN | documented |

*Table 11. Class V: signature and provenance verification (part 1 of 2).*

| ID | System | Verdict | Exposed configuration | Mechanism | Tier | Evidence |
|---|---|---|---|---|---|---|
| V01 | GitHub Actions → Fulcio → cosign / gh (2.104.0 tested; no id option through 2.106.0) / policy-controller / Kyverno | exposed | default (retirement protects exact-repo pins only, never `--owner` pins) | none read | T1V | tested |
| V02 | GitHub private-repo attestations → gh | exposed | none | none | T2 | documented |
| V04 | Custom-domain email (Workspace, Dex, hello.coop) → Fulcio → email pin; gitsign | exposed | none | none | T2 | documented |
| V05 | GitLab.com → Fulcio → GitLab's documented path pin | exposed | default (paths vacated before 19.1) | partial M3 | T2 | documented; mechanism reproduced on our self-managed instance |
| V06 | GitLab self-managed Fulcio issuers (operator-gated sign-up) | undetermined | none | unknown | OPEN | tested on our instance |
| V07 | Codefresh → Fulcio (ids in the SAN) | defended | the documented account-name regex | M11 | T1V | documented |
| V08 | CircleCI → Fulcio (UUID SAN) | defended | none | M11 | T1V | documented |
| V09 | Buddy → Fulcio (`pipeline_id` in the SAN) | defended | slug-prefix regex | M11 | T1V | documented |
| V10 | Gmail → Fulcio → email pin | defended | none | M1 | T1V | documented |
| V11 | GCP service account → Fulcio → email pin (e.g. release signing) | defended | owner-internal re-creation | M1 | T1V | documented |
| V12 | Kubernetes cluster issuers → Fulcio | defended | issuer-glob pins | M1 (GKE) | T1V | documented |
| V13 | Chainguard `issuer.enforce.dev` → Fulcio | defended | none | M11 | T2 | documented |
| V14 | IBM, Eclipse, Kaggle email issuers → Fulcio | undetermined | none | unknown | OPEN | documented |
| V15 | `glab attestation verify <project-id>` | defended | `<path>` form (OPEN) | M4 | T1V | documented |
| V16 | Homebrew core bottles | defended | none | M4 (numeric ids since 7.0.16); M2 | T1V | documented |
| V17 | A package manager's third-party repositories | exposed | none | none | T1V | documented |
| V18 | slsa-verifier `--source-uri` (Section 6.3) | exposed | none | none | T2 | documented |
| V19 | OpenSSF model-signing `verify sigstore` | exposed | none | none | T1V | documented |
| V20 | Offline `pypi-attestations --repository` consumers | exposed | default (only where the successor can also publish) | none | T2 | documented |
| V21 | Azure Artifact Signing → WDAC durable EKU | defended | none | M4 | T1V | documented |
| V22 | Notation + private CA | defended | none | M1 | T2 | documented |
| V23 | Notation + public vetted CA | outside (other mechanism) | none | M8 | T2 | documented |
| V24 | Apple Developer ID Team ID requirement | defended | none | M11 | T2 | documented |
| V25 | Docker Content Trust / Notary v1 (shuts down 2026-12-08) | defended | none | M6 | T1V | documented |
| V26 | git SSH signing, key lines | defended | `cert-authority` lines (name-keyed); `valid-after` is not a defense | M6 | T1V | documented |
| V27 | Android APK signing | defended | none | M6 | T1V | documented |
| V28 | GitHub "Verified" commit badge | defended | none (history only) | M7 (record fixed at push) | T1V | documented |
| V29 | GitLab "Verified" GPG commits | defended | none | M6 | T1V | documented |
| V30 | Gitea commit verification | defended | none | M6 | T1V | documented |
| V31 | S/MIME (CA/B BR) | outside (other mechanism) | none | M8 | T1V | documented |
| V32 | keys.openpgp.org | outside (no binding) | none | fresh lookup (C2 fails) | T1V | documented |

*Table 12. Class V: signature and provenance verification (part 2 of 2).*

| ID | System | Verdict | Exposed configuration | Mechanism | Tier | Evidence |
|---|---|---|---|---|---|---|
| V33 | apt archive `Signed-By` | defended | none | M6 | T1V | documented |
| V34 | Debian Maintainer keyring → dak ACL | defended | none | M6 | T2 | documented |
| V35 | Helm `.prov` (OpenPGP) | defended | key discovery by name | M6 | T1V | documented |
| V38 | Windows App Control `Publisher` level | undetermined | none | unknown | OPEN | documented |
| V39 | Authenticode → SmartScreen reputation | undetermined | none | unknown | OPEN | documented |
| V41 | containers/image `sigstoreSigned` + `fulcio` (Podman, CRI-O, Skopeo) | exposed | vendor example: custom-domain email under the GitHub OAuth issuer | none | T2 | documented |
| V42 | OpenShift `ClusterImagePolicy`/`ImagePolicy` `FulcioCAWithRekor` | exposed | as V41 | none | T2 | documented |
| V43 | Red Hat Trusted Artifact Signer (private Fulcio; operator-run IdP: Keycloak or Cognito) | exposed | Entra or Google email issuers; signer email pinned (Keycloak reuse U) | none | T2 | documented |
| V44 | Kubewarden `verify-image-signatures`: `githubActions` (owner, optional repo) + keyless `subject` / `urlPrefix` | exposed | default (owner-only pins accept any repo under the owner) | none | T1V | documented |
| V45 | Flux source-controller OCIRepository/HelmChart `verify.provider: cosign` + `matchOIDCIdentity` | exposed | none | none | T1V | documented |
| V46 | Ratify (Gatekeeper; cosign verifier, keyless) | exposed | none | none | T1V | documented |
| V47 | Connaisseur cosign validator (keyless) | exposed | none | none | T1V | documented |
| V48 | Argo CD source integrity (`AppProject.spec.sourceIntegrity`, GnuPG) | defended | Helm/OCI sources cannot be verified | M6 | T1V | documented |
| V50 | Witness / go-witness policy, `root` functionary `certConstraint` (Archivista = storage only) | outside (other mechanism) | URI/email constraints without `extensions` | M7 (policy expiry); opt-in M4 | T1V | documented |
| V51 | sigstore-go `verify.CertificateIdentity` (library; used by gh, Ratify, model-signing) | exposed | none | none by default; M4-capable | T2 | tested |
| V52 | sigstore-python API + `sigstore verify identity/github` CLI | exposed | none | none by default; API M4-capable | T2 | tested |
| V53 | sigstore-java `FulcioCertificateMatcher` (library; Maven/Gradle plugins sign only) | exposed | none | none by default; M4-capable | T2 | documented |
| V54 | sigstore-js `@sigstore/verify` / `sigstore.verify` | exposed | none | none by default; API M4-capable (`certificateOIDs`, DER-encoded `.1.17`; tested: rejects S) | T1V | tested |
| V55 | sigstore-rs `bundle::verify::policy` (used by Kubewarden for constraints) | exposed | none | none built in | T2 | documented |
| V56 | sigstore-ruby `Sigstore::Policy` | exposed | none | none | T2 | documented |
| V57 | GUAC ingestion verifier (DSSE) | defended | none | M6 | T1V | documented |
| V58 | GitHub immutable releases → `gh release verify[-asset] TAG` (fpt, ghec, GHES ≥3.20) | undetermined | docs state the tag block only for repository delete-and-recreate; opt-in, future releases only; `gh release verify` accepts any GitHub release-signer certificate (no repository check) | M3 (issuer-side tag tombstone; cf. M2) | OPEN | tested |
| V59 | Docker Hardened Images / `docker scout attest` | defended | key fetched by URL (rotation by Docker; not name reuse) | M6 | T1V | documented |
| V60 | Google Binary Authorization (attestors; CV `sigstoreSignatureCheck`) | defended | none (no keyless identity option found) | M6 | T1V | documented |
| V61 | AWS Signer + Notation (ECR) | defended | owner-internal re-creation of a profile name (U) | M1 + M8 (cancelled profiles; `GetRevocationStatus`) | T2 | documented |
| V62 | Sigsum (`sigsum-verify`) | defended | none | M6 | T1V | documented |
| V63 | A language runtime's release-signing instructions (custom-domain email identities) | exposed | none | none | T2 | documented |
| V64 | PyPI "verified" project links and live repository statistics (human display) | exposed | none | none (vendor warning only) | T1V | documented |
| V65 | npm package-page provenance (green check, Source Commit, Build File, Build Summary) | defended | the warning shown when "the linked source commit or repository cannot be found" is a name-keyed liveness check | M12 (content address) | T2 | documented |
| V66 | Nix binary caches (`trusted-public-keys`, `require-sigs` default true) | defended | none | M6 | T1V | documented |
| V67 | Tekton Pipelines trusted resources (`VerificationPolicy.authorities`) | defended | none | M6 | T1V | documented |

*Table 13. Class N: distribution namespaces.*

| ID | System | Verdict | Exposed configuration | Mechanism | Tier | Evidence |
|---|---|---|---|---|---|---|
| N01 | npm package names (24-hour block after full unpublish) | exposed | default (new versions of unpublished low-use names) | M2 | T2 | documented |
| N02 | PyPI project names ("releasing this project name for use by any other PyPI user") | exposed | none | none | T1V | documented |
| N03 | RubyGems names (claimable after 100 days) | exposed | none | M2 | T1V | documented |
| N04 | crates.io names (24-hour block) | exposed | default (narrow: low-use crates) | M2 | T1V | documented |
| N05 | NuGet package IDs and usernames (no deletion; soft-deleted usernames) | defended | none | M1 | T1V | documented |
| N06 | Docker Hub Docker IDs | defended | organization deletion (OPEN) | M1 | T1V | documented |
| N07 | VS Code Marketplace extension names | defended | publisher deletion (OPEN) | M1 | T1V | documented |
| N08 | Chrome Web Store extension IDs (key-derived) | defended | none | M11 | T1V | documented |
| N09 | Firefox AMO add-on guids | defended | none | M1 | T1V | documented |
| N10 | Open VSX namespaces | defended | none | M4 | T2 | documented |
| N11 | Maven Central DNS groupIds | undetermined | none | unknown | OPEN | documented |
| N12 | ECR Public aliases / Quay | undetermined | none | unknown | OPEN | documented |
| N13 | Hugging Face orgs and models | undetermined | none | unknown | OPEN | documented |
| N14 | Dependabot / Renovate following a renamed package | undetermined | none | unknown | OPEN | documented |
| N15 | GitHub Actions workflow dependency lockfile (GA 2026-10-28) | defended | regeneration re-resolves | M4 (`owner_id`/`repo_id` checked at run time) | T1V | documented |
| N16 | GitHub Actions `uses: owner/repo@tag`, no lockfile | exposed | default (retired if Marketplace-listed or >100 clones/uses a week; renamed-repo action calls are not redirected) | M2 | T1V | documented |
