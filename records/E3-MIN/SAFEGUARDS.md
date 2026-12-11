# SAFEGUARDS — E3-MIN, run 2026-10-31

- **Principals.** Both organizations are held by the authors, under **one personal account the authors own**. No
  collaborator account was used, so "organizations we own" / "self-owned" remains the accurate wording in the paper. No login was shared with anyone.
- **Who did what.** The authors performed every account-side step: both organization creations, the repository
  creation and its recreation, **both renames**, and both workflow dispatches. The authors' tooling held a working token and
  performed only reads, downloads of the authors' own release asset, and local verification. The authors' tooling executed no
  rename, no re-registration and no deletion, and wrote nothing into this folder.
- **The name was freed, and for how long.** P-name was freed and re-taken inside a window bounded by two API
  observations: at **10:40** it still resolved to P-org's id `P_OWNER_ID_E3`, and by **10:42:34** it resolved to S-org's
  id `S_OWNER_ID_E3`. **The interval is therefore under three minutes** (under 4.5 on raw captures alone; see RESULTS.md). Organization rename has no API, so the exact
  instants are in the authors' screenshots of the rename confirmation and the name-availability state.
- **Confirmation that no third party took it.** P-name is held by **S-org, which the authors hold** (public API,
  re-checked 2026-10-31). The name *was* unheld between the two renames. In principle anyone could have claimed it in
  that window, which is under 4.5 minutes on the raw evidence. Nobody did: S-org holds it.
  > Correction (2026-10-31): this item said the name "was never left unheld" and "no third party could have
  > registered it", which contradicted the free interval stated above.
- **Nothing deleted afterwards.** Both organizations and both repositories remain held, so **no name returns to the
  pool**. P-org remains reachable under its new name with its owner id `P_OWNER_ID_E3` unchanged.
- **Third parties.** No third-party consumer, registry, chart, action or image was configured, contacted or
  referenced at any point. The earlier demo organization is untouched by this run.
- **Rekor footprint.** **Two** signatures were produced, each writing a permanent public entry:
  **logIndex LOGINDEX_E3_P** (predecessor, 10:36:56) and **logIndex LOGINDEX_E3_S** (successor, 10:42:58). The signed
  payload is a 208–210-byte text file that states on its face that it is a research test fixture and is not software.
- **ToS.** One personal account plus organizations (GitHub Terms of Service §B). No shared logins.
- **Residual item.** The working token used for this run was passed to the authors' tooling; it has since expired.
