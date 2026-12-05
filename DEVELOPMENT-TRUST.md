# Automatic Test-only application authorization

The shared installer and supervisor are privileged NAS infrastructure. Their
release key and existing protected kindred-release-publisher environment remain
unchanged and require human approval. A Development version alone is not a
sufficient reason to grant unattended access to that key.

This separate application-only path uses kindred-development-application.
Before activation, the owner must restrict its deployment branches to main,
establish repository protection and trusted workflow review, configure its
own independently generated Ed25519 application key, a read-only private
source credential, the application public fingerprint and the existing release
public fingerprint (which must differ). No installer release private key or
provisioning token may be placed in this environment. Keep
KINDRED_DEVELOPMENT_PUBLISH_ENABLED unset or false until all controls pass.
Never replace an existing trust key without explicit rotation and verification.

Pin only the application public key in the NAS supervisor's protected
application-development.pub, verify the existing Test-only policy, confirm
the actual installed version and commit from the live worker, and qualify
the exact-baseline and one-shot queue behavior. The independent signer
requires all three existing exact-commit release gates. The NAS must enforce
its own actual baseline, idle/recovery state, destination, backup and recovery
checks. A successful signature does not establish any live NAS condition.

The owner request contains only a private comment ID and checksum; the
reviewed application record stays in the private source repository. Reject
non-owner requests, invalid records, stable versions and production
destinations. No automatic production authorization or shared privileged
installer upgrade is introduced.

Activation is a separate operator action after qualification of repository,
environment and NAS trust configuration. Do not copy the existing installer
private key or remove its required reviewer. If a distinct environment or
key is unavailable, stop and retain the current manual approval route.
