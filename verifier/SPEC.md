# Specification: the owner-identifier pin with predecessor-signed hand-off

This is the normative specification of the decision procedure that the paper describes in Algorithm 1 (paper Section
8.1), the hand-off of paper Section 8.4, and the statement format of Listing 2. The reference implementation is
`nakverify/` in this folder; each rule below is labelled (R1, R2, ...), and most test modules in `tests/` list in
their docstring the rules they exercise. Section numbers written §N refer to this specification; "paper Section N" refers to the paper.

## 1. Threat model and goal

- **Trusted:** the certificate authority (Fulcio, or the local CA in the lab), the transparency log, the
  verifier's trust root, and the consumer's own policy file. The CA writes the extension values from the
  identity token issued by the identity provider.
- **Adversary:** the successor S, any party that can register a freed account or organization name and run workflows under it
  (paper Section 3.2). It obtains genuine certificates whose name-valued fields equal the predecessor's and
  whose immutable identifiers are its own. It may present any number of certificates or bundles, in any order,
  and any hand-off statement it can obtain or construct. It cannot sign with the predecessor's keys or obtain a
  certificate that contains the predecessor's owner identifier.
- **Goal:** admit an artifact only if every certificate presented for it was issued to the pinned principal (or to
  a successor that the pinned principal designated in a signed hand-off, or that the consumer approved by hand), and
  satisfies the consumer's workflow constraints. Renames of the pinned principal must not cause rejection.
- **Out of scope:** a compromised CA or identity provider; a predecessor that signs a hand-off it did not intend;
  consumers whose policy is itself wrong. Strict DER decoding (R4) is defense in depth against parser
  differentials: a correctly operating CA always emits canonical DER, so a malformed value means a broken or
  misbehaving issuer, and the verifier fails closed instead of guessing.

## 2. Definitions

- *OIDs* (Fulcio, prefix `1.3.6.1.4.1.57264.1`): `.1.1` issuer (legacy, raw bytes), `.1.8` issuer (DER
  UTF8String), `.1.15` source repository identifier, `.1.17` source repository owner identifier. Fulcio encodes
  `.1.8` and every extension from `.1.8` upward as a DER UTF8String; `.1.1`-`.1.6` are raw bytes.
- *Canonical identifier:* an ASCII string matching `[1-9][0-9]{0,19}`. No sign, no whitespace, no leading zeros,
  no non-ASCII digits. Identifiers are compared as canonical strings, never as numbers.
- *GitHub workflow SAN:* a certificate whose Subject Alternative Name extension contains exactly one general name,
  a URI of the form `https://github.com/<owner>/<repo>/<workflow_path>@<ref>`, where `<owner>` and `<repo>` are
  non-empty and contain no `/`, `<workflow_path>` is `.github/workflows/<file>` with a non-empty `<file>` that
  contains no `/`, and `<ref>` starts with `refs/`. The split is unambiguous because `<file>` contains no `/` and
  `<ref>` begins with `refs/`.
- *Attestation set:* everything the consumer is asked to accept for one artifact: one or more Sigstore bundles
  (a single bundle, a JSON array, a `gh attestation download` JSONL file, or a `{"attestations": [...]}` wrapper),
  or, in the laboratory backend, one or more (certificate, signature) pairs.

## 3. Policy

A policy is a JSON object with exactly these members (unknown members are an error, R0):

| Member | Type | Required | Meaning |
|---|---|---|---|
| `issuer` | string | yes | OIDC issuer URL; compared byte for byte |
| `owner_ids` | array of canonical identifiers | yes, non-empty | owner identifiers the consumer trusts: the one recorded at first trust, plus any it later approved by hand (§7) |
| `workflow_path` | string | yes | e.g. `.github/workflows/release.yml`; compared byte for byte |
| `ref` | string | yes | e.g. `refs/heads/main`; compared byte for byte |
| `repository_ids` | array of canonical identifiers | no | if present and non-empty, `.1.15` must be one of them (narrows an owner-wide pin to repositories) |
| `handoff_max_age_seconds` | integer > 0 | no | if present, a hand-off admits only certificates issued at most this long after the statement's `not_before` |

- **R0 (policy validation).** The policy is rejected at load time, before any certificate is examined, if a member
  is missing, unknown, of the wrong type, an empty string, an empty `owner_ids`, or an identifier that is not
  canonical, or if `workflow_path` is not `.github/workflows/<file>` or `ref` does not start with `refs/`. An empty
  expected value never means "match anything".
- The owner is never compared by name. Owner and repository names in the SAN are parsed (to locate the workflow
  path and ref) and then ignored.

## 4. Decision for one certificate: `decide_certificate(c, policy, handoff)`

Checks run in this order; the first failure determines the verdict `REJECT` with the reason code shown. Every
value is read from the same certificate `c`.

- **R1 (well-formed extensions).** The certificate's extension list parses and contains no OID twice
  (RFC 5280 §4.2). Otherwise `CERT_MALFORMED`.
- **R2 (issuer).** `.1.8` is present, decodes under R4 as a string, and equals `policy.issuer`; if `.1.1` is also
  present, its raw bytes decode as UTF-8 and equal `policy.issuer`. Otherwise `ISSUER_MISMATCH` (or
  `ISSUER_MISSING` / `EXT_MALFORMED`). The owner identifier namespace is per issuer, so a pin is the pair
  (issuer, owner id); an identical number from another issuer is a different principal.
- **R3 (workflow constraints).** The SAN is a GitHub workflow SAN (§2), its `<workflow_path>` equals
  `policy.workflow_path` and its `<ref>` equals `policy.ref`. Otherwise `SAN_MALFORMED`, `WORKFLOW_MISMATCH` or
  `REF_MISMATCH`. Comparisons are exact and case-sensitive (git paths and refs are case-sensitive); the
  `<owner>`/`<repo>` segments are not compared, so a rename passes.
- **R4 (strict DER for UTF8String extension values).** A value is accepted only if it is exactly one TLV with tag
  `0x0C`, a definite length in minimal form (short form below 128; long form only for lengths >= 128, with 1 to 4
  length octets and no leading zero octet), content of exactly that length with no trailing bytes, and valid UTF-8.
  Wrong tag, indefinite length, non-minimal length, truncated content, trailing bytes, and invalid UTF-8 are all
  `EXT_MALFORMED`. Equivalently: a value is accepted iff re-encoding the decoded string reproduces the input bytes.
- **R5 (repository pin, optional).** If `policy.repository_ids` is non-empty: `.1.15` is present, decodes under
  R4, is canonical, and is in `policy.repository_ids`. Otherwise `REPO_ID_MISSING` / `REPO_ID_MALFORMED` /
  `REPO_ID_MISMATCH`.
- **R6 (owner identifier, fail closed).** `.1.17` is present (else `OWNER_ID_MISSING`), decodes under R4, and is
  canonical (else `OWNER_ID_MALFORMED`). Name-valued extensions (`.1.16` owner URI, `.1.5`/`.1.12` repository,
  SAN) are never used as a substitute.
- **R7 (same principal).** If the owner identifier is in `policy.owner_ids`: `ACCEPT` (`SAME_OWNER`).
- **R8 (hand-off).** Otherwise, if a hand-off is supplied and is valid for this certificate (§5): `ACCEPT`
  (`HANDOFF`). If a hand-off is supplied and invalid: `REJECT` with the hand-off's reason code. If none is
  supplied: `REJECT` (`OWNER_CHANGED`), whose remedy is a hand-off or manual approval (§7).

## 5. Hand-off validity: `handoff_valid(h, c, policy)`

A hand-off `h` consists of the statement bytes, a signature over exactly those bytes, and the signing certificate
`h.cert`. It is valid for certificate `c` (whose owner identifier is `o`) iff all of the following conditions are met:

- **H1 (authentic).** `h.cert` verifies against the hand-off trust anchors (laboratory backend: issued directly by
  one of the supplied CA certificates, which must be a CA, and `h.cert` has the code-signing extended key usage), and the
  signature verifies over the exact statement bytes with `h.cert`'s key (ECDSA P-256, SHA-256). Else
  `HANDOFF_SIGNATURE_INVALID`.
- **H2 (signed under the pinned identity and the same constraints).** `h.cert` itself passes R1-R6 under the same
  policy, and its owner identifier `p` is in `policy.owner_ids`. Else `HANDOFF_NOT_FROM_PINNED` (or the R1-R6 code,
  prefixed `HANDOFF_CERT_`). The hand-off authority is thus no wider than the signing authority: only the workflow
  that may sign artifacts may hand the identity over.
- **H3 (strict statement).** The statement is a JSON object with exactly the members `type`, `issuer`, `name`,
  `from_owner_id`, `to_owner_id`, `not_before`, all strings, no duplicate keys, no other members; `type` is
  `owner-handover/v1`; `name` is non-empty (informational: it records the name at hand-off time and is not
  compared, because a legitimate successor usually has a different name); `from_owner_id` and `to_owner_id` are
  canonical and differ; `not_before` is an RFC 3339 UTC timestamp `YYYY-MM-DDTHH:MM:SSZ`. Else
  `HANDOFF_STATEMENT_MALFORMED`.
- **H4 (binding).** `statement.issuer == policy.issuer`, `statement.from_owner_id == p`, and
  `statement.to_owner_id == o`. Else `HANDOFF_WRONG_ISSUER`, `HANDOFF_WRONG_PREDECESSOR`, or `HANDOFF_WRONG_TARGET`.
  A statement therefore admits exactly one successor of exactly one pinned predecessor at exactly one issuer;
  replaying it for any other pair, issuer, or policy fails here. Chains (p -> o1 -> o2) are not followed: after
  admitting `o1`, the consumer records it in `owner_ids` (§7).
- **H5 (time).** Let `t = not_before`. (a) `h.cert.not_valid_before <= t <= h.cert.not_valid_after`: the statement
  claims a time at which the predecessor's certificate was valid, so it cannot be back-dated before the predecessor
  could sign it. (b) `c.not_valid_before >= t`: a hand-off does not admit certificates issued before it took effect.
  (c) If `policy.handoff_max_age_seconds` is set, `c.not_valid_before - t <= handoff_max_age_seconds` (a stale
  hand-off expires). Else `HANDOFF_BACKDATED`, `HANDOFF_NOT_YET_EFFECTIVE`, or `HANDOFF_STALE`. All three use
  CA-attested certificate times, not the verifier's clock, so the decision is reproducible.

## 6. Decision for an attestation set: `decide_all(certs, policy, handoff)`

- **R9 (every certificate).** `ACCEPT` iff the set is non-empty and every certificate is accepted by
  `decide_certificate`. An empty set is `REJECT` (`EMPTY`). Neither the verdict nor the reported reason code depends on the order of the
  set (the reported code is the smallest of the rejecting codes).
- **R10 (cryptographic verification first).** In the Sigstore backend, each bundle first passes the full Sigstore
  verification of sigstore-python's `Verifier.verify_dsse` against the pinned trust root (certificate chain to the
  Fulcio root, signed certificate timestamp, transparency-log inclusion proof and checkpoint, certificate validity at
  the logged integration time, DSSE signature, log-entry consistency), with this policy evaluated as the
  verification policy on the bundle's signing certificate. A bundle that fails any of these is `REJECT`
  (`CRYPTO_FAIL`). The DSSE payload type must be `application/vnd.in-toto+json`, and, unless the caller explicitly
  disables artifact binding, the SHA-256 of the supplied artifact must be one of the in-toto statement's subject
  digests (`ARTIFACT_NOT_COVERED`). In the laboratory backend (no log, local CA), each certificate must be issued
  directly by a supplied CA certificate and the artifact signature must verify with the certificate's key.

## 7. Manual approval and deleted predecessors

When the predecessor no longer exists or cannot sign (for example after an account deletion), no hand-off can be
produced. The verifier then returns `REJECT` (`OWNER_CHANGED`) and never admits the new identifier automatically.
The only path is manual approval: the consumer, having established the succession out of band, adds the new
identifier to `owner_ids`. The same step records a successor after a valid hand-off, so that later artifacts need no
hand-off. A rename needs neither, because the identifier does not change.

## 8. Outputs

`decide_*` return a verdict (`ACCEPT` / `REJECT`), a reason code from the list above, and a human-readable detail.
The backends add input and payload codes: `INPUT_MALFORMED` (the file is not a bundle or bundle list),
`PAYLOAD_TYPE` (the DSSE payload is not an in-toto statement), `PAYLOAD_MALFORMED` (the statement does not parse),
`POLICY_NOT_EVALUATED` (defensive; the verification returned without evaluating the policy), and, for an accepted
set whose certificates were accepted for different reasons, `MIXED_ACCEPT`.
The CLI exits 0 on `ACCEPT`, 1 on `REJECT` (including `INPUT_MALFORMED`), and 2 on a usage error, an unreadable file, or an invalid policy (R0). Only
exit 0 means accept.
