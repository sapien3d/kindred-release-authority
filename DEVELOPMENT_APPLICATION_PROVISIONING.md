# One-time separate Test application authority setup

## Current verified provisioning and use status — 2026-12-10

The application-only authority key is present and was successfully used by the independent Test-only signer in run `47955974386` on 2026-12-08. The run log recorded application public fingerprint `1e16921f78404aad5ca41310eb7a3db7794cb4d0856c4be23c1dd0802658ea2a`, existing release publisher fingerprint `b7d945f368c222bcf492dc01a8329cde72aecebf0a6e5eabaaefefedae7c5796`, and `DEVELOPMENT_PUBLISH_ENABLED=true`. The fingerprints differ as required.

This proves that the application key secret and the separate application publishing path were available to the protected workflow. It does not prove that the one-time provisioning workflow itself was the mechanism used, that the temporary bootstrap token was deleted/revoked, or that the public key was pinned on the NAS.

Do not rerun key creation, overwrite the existing key, rotate either key, or repeat signing merely to refresh documentation. The provisioning workflow refuses to overwrite an existing key/pin for this reason. The owner should verify that `KINDRED_APPLICATION_BOOTSTRAP_TOKEN` is absent and its temporary token revoked through owner-controlled settings/audit before any future key rotation.

## Existing Test-only authorization

The successful signer run authorized only source `7da3acd0007e1c4dcba1d55fa95c14bd7c346447`, version `0.20.2-dev1`, against baseline `0.20.1-dev2` at `afe6ac5bf6a3c130068551c28c49f67c8ab46853`. The application envelope has a 12-hour lifetime and expired on 2026-12-08. It is not a current authorization and must not be replayed for a different candidate.

## Future provisioning or rotation

Only if the owner explicitly authorizes key rotation, use a short-lived fine-grained token scoped solely to this authority repository with Environments read/write and Metadata read. Store it only as `KINDRED_APPLICATION_BOOTSTRAP_TOKEN` in `kindred-development-application`, run the reviewed one-time workflow on protected `main`, approve its environment gate, verify the public key out of band, then immediately delete the temporary secret and revoke the token. Never place private key bytes or the bootstrap token in the private Kindred repository, a laptop, chat, workflow input, or log. Never replace an existing key/pin without explicit rotation and verification.

## NAS activation remains separate

Before any Test installation, the operator must independently pin the raw 32-byte application public key in the supervisor's `application-development.pub`, verify the existing Test-only policy, read the actual installed version/commit and queue/recovery state, and qualify the exact baseline, backup and rollback conditions. A successful authority workflow or signature is not proof of those live NAS conditions. Production/Stable remain outside this path and require a separate explicit owner decision.

## v0.20.2 exact candidate and gate contract — verified 2026-12-11

For v0.20.2, the signer accepts only the exact current head of `release/v0.20.2-integration` through the maintenance/push path. A feature-branch PR head is not eligible. The owner record must identify three distinct successful exact-commit push runs:

- Functional: `.github/workflows/v018-functional-acceptance.yml`, job `Backend, Edge and Chromium in disposable Docker containers`.
- Recovery: `.github/workflows/v018-two-sided-recovery-contract.yml`, job `recovery-gates`.
- Supervisor: `.github/workflows/nas-supervisor-focused.yml`, with both `focused` and `signed-handoff` jobs successful in the same run.

The current feature-PR `dev2-real-recovery-qualification.yml` result is supplemental evidence only. Do not substitute it for the independent publisher gates or replay the expired envelope. After exact branch integration and all three gate runs, the existing independent signer may run once using a fresh owner-reviewed private record; read-only NAS admission and explicit Test installation approval remain separate.

The application signer publishes an immutable authorization envelope keyed by exact source SHA/run/attempt plus a moving Development alias. The installer fetches the exact source archive by commit and checks `VERSION`; this does not overwrite the frozen signed Dev1 artifact. No application image publication, NAS mutation or installation is performed by this document.
