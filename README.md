# Independent release authority

This public repository is the separate trust boundary for Kindred release signing and Test-only application authorization. It is operational; it is not merely a template. The installer publisher and the application-only Test signer use different Ed25519 keys and different protected environments.

## Verified state — 2026-12-10

- `main` is protected by active repository ruleset `28617257`. The ruleset requires pull requests, blocks deletion and non-fast-forward updates, has no bypass actors, and currently requires zero approving reviews. This is a protected single-owner workflow, not two-person approval.
- The independent installer release-signing workflow completed successfully in run `47955970492` on 2026-12-08. Its publisher fingerprint is `b7d945f368c222bcf492dc01a8329cde72aecebf0a6e5eabaaefefedae7c5796`.
- The separate Test-only application authorization workflow completed successfully in run `47955974386` on 2026-12-08. Its application fingerprint is `1e16921f78404aad5ca41310eb7a3db7794cb4d0856c4be23c1dd0802658ea2a`, distinct from the release publisher fingerprint. The run log recorded `DEVELOPMENT_PUBLISH_ENABLED=true`.
- That application authorization was for frozen Development `0.20.2-dev1` at source `7da3acd0007e1c4dcba1d55fa95c14bd7c346447`, based on `0.20.1-dev2`. Application envelopes have a 12-hour lifetime; this authorization expired on 2026-12-08 and must not be reused.
- No current Test authorization for a newer candidate, NAS application-key pin/readback, or live Test installation has been verified. Successful publication by this repository does not establish any live NAS condition.
- The exact reviewer configuration of the two GitHub Environments could not be independently retrieved through the current API integration. Do not infer a second-person approval requirement from a successful job.
- The historical bootstrap-token deletion/revocation state has not been independently reconciled. Do not rerun provisioning or overwrite an existing key; verify token revocation through owner-controlled settings before any future rotation.

## Separate signing boundaries

- `kindred-release-publisher` is the installer/supervisor release-signing environment. Its release key and publisher fingerprint remain separate from application authorization.
- `kindred-development-application` signs only a bounded Development application authorization for destination `test`. It cannot sign an installer or supervisor image and must never contain the release private key or a provisioning token.
- The application signer validates the owner-reviewed record, exact current Development source/version, all three independent release gates, and the reviewed baseline source `VERSION`. It revalidates before signing and after building the data-only authorization image. The envelope expires after 12 hours.
- The NAS must independently verify the application signature, its pinned `application-development.pub`, Test-only policy, exact installed baseline, idle/recovery state, destination, backup and recovery checks. A valid signature is necessary but not sufficient.

## Next Test authorization

Do not reuse the expired `0.20.2-dev1` record. A newer candidate requires its own exact current source/version, three successful independent gates, current operator-confirmed Test baseline, and a new owner-reviewed private record. Only after the independent signer publishes a fresh Test-only envelope may the operator perform separate read-only NAS admission, verify/pin the application public key and Test policy, and explicitly authorize application-driven Test installation. Production remains a separate explicit decision.

## Security model

The private development repository never receives either private signing key. The authority does not check out or execute candidate application code or either image. Immutable registry identities are verified before release signing. Public workflow summaries disclose limited release metadata; never publish private owner-request comment IDs, checksums, source records, tokens, or secret values here.

The repository is public by design. Main protection is enforced through the active ruleset and normal pull requests. The sole owner remains the trust root; the ruleset does not provide a second independent human reviewer. GitHub, the account owner, the protected environments, and the reviewed build record remain explicit trust assumptions.

No NAS mutation, live installation, Production authorization, or new signing is implied by this status document.