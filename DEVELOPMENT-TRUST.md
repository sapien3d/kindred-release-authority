# Automatic Test-only application authorization

## Verified state — 2026-12-10

The separate application-only signing path is provisioned and has completed a successful Test-only authorization publication. Current independent authority `main` revision verified 2026-12-10 is `ace7708071166e9e7a1589d37c43f16cca2bccbb` (post-PR9). Active ruleset `28617257` requires a pull request, blocks deletion/non-fast-forward updates, and has no bypass actors. It requires zero approving reviews, consistent with the single-owner model.

Successful Test-only application authorization run: `47955974386` (2026-12-08). The run used application public fingerprint `1e16921f78404aad5ca41310eb7a3db7794cb4d0856c4be23c1dd0802658ea2a`, distinct from the existing release publisher fingerprint `b7d945f368c222bcf492dc01a8329cde72aecebf0a6e5eabaaefefedae7c5796`. The run log recorded `DEVELOPMENT_PUBLISH_ENABLED=true` and completed the protected application signer successfully.

The published authorization was for source `7da3acd0007e1c4dcba1d55fa95c14bd7c346447`, version `0.20.2-dev1`, with baseline `0.20.1-dev2` at `afe6ac5bf6a3c130068551c28c49f67c8ab46853`. It was bounded to channel `development`, destination `test`, and a 12-hour expiry. It expired on 2026-12-08; it is not valid for a current installation or a newer candidate.

No NAS pin/readback of `application-development.pub`, verification of the live Test policy/baseline, or actual application-driven Test installation is recorded here. Authority publication is not NAS admission.

## Trust boundaries

The application key is independent from the installer/supervisor release key. The application environment must contain only the application key, the public fingerprints, a read-only source credential, and the narrowly scoped registry publishing token. Never copy the installer release key or a bootstrap token into this environment.

The signer accepts only an owner-originated private record whose checksum matches, whose source/version is newer than the reviewed baseline, and whose three distinct exact-commit functional, recovery and supervisor gates pass. It checks the baseline source `VERSION`, signs a Test-only application envelope, revalidates the candidate around the data-image build, and publishes the immutable and moving Development authorization tags. It does not install anything.

The NAS must independently enforce the pinned application public key, Test-only destination, exact installed baseline, queue/idle state, recovery state, backup and rollback checks. The supervisor must continue to reject production/stable destinations from this application-only path.

## Future authorization procedure

1. Establish the exact current Development source/version and the operator-confirmed Test baseline through read-only evidence.
2. Complete the three existing independent exact-commit gates. Do not substitute historical PASS records for a different source.
3. Create a new owner-reviewed private application record with a fresh checksum. Do not reuse the expired `0.20.2-dev1` record.
4. Run the existing independent Test-only application signer once. Do not repeat signing for an unchanged record or candidate.
5. Separately perform read-only NAS admission, verify the pinned application key and Test policy, then require explicit approval for the application-driven Test installation.
6. Keep Production disabled; it requires a separate explicit owner decision.

## Outstanding provisioning audit

The application key's presence and use are verified by run `47955974386`. The exact one-time key-provisioning workflow run and deletion/revocation of its temporary bootstrap token were not independently retrieved in this reconciliation. Do not rerun the provisioning workflow or overwrite the key. The owner should verify that the temporary bootstrap secret is absent and its token revoked using the authority's settings/audit view before any future rotation.

The environment job completed successfully, but the current API integration did not expose the environment's required-reviewer list. Do not claim a second-person approval or infer the exact reviewer policy from the job result.

## v0.20.2 exact publisher gate contract — verified 2026-12-11

The signer code in `verify_publisher_gate.py` accepts a v0.20.2 Development candidate only when the exact candidate is the current head of `release/v0.20.2-integration` (maintenance/push path). An unmerged feature-branch PR head is not signer-eligible.

The owner-reviewed record must contain three distinct run IDs, all completed successfully for the same repository and exact candidate commit with `event=push`:

1. Functional: `.github/workflows/v018-functional-acceptance.yml`, job `Backend, Edge and Chromium in disposable Docker containers`, with the exact-commit, full isolated regression, browser/syntax and independent-gate enforcement steps.
2. Recovery: `.github/workflows/v018-two-sided-recovery-contract.yml`, job `recovery-gates`, including pinned historical archive restore, installer/supervisor image checks and real recovery transaction steps.
3. Supervisor: `.github/workflows/nas-supervisor-focused.yml`; the same run ID must contain both successful `focused` and `signed-handoff` jobs.

The focused `dev2-real-recovery-qualification.yml` workflow on a feature PR is useful supplemental evidence but is not a substitute for these independent publisher gates. The current PR227 feature head is not eligible until normal integration to `release/v0.20.2-integration` and exact push-triggered gate runs. The functional and recovery workflows use the existing bounded Windows Docker runner; supervisor qualification uses the existing hosted Linux runner. No new runner or live NAS operation is implied.

The application signer creates a source/run/attempt-specific immutable authorization-envelope image tag and updates only the Development authorization alias. The Test installer fetches the exact commit archive and verifies the archive's `VERSION`; it does not rely on moving a frozen application artifact tag. This preserves the frozen signed Dev1 source and artifacts. The previous application authorization remains expired; no new private record, signing or NAS admission is established by this documentation.
