# One-time separate Test application authority setup

The existing release key remains unchanged. This workflow must be reviewed and
merged by the owner under protected main; the application environment must
retain its required owner review, main-only deployment restriction and no
bypass. Configure KINDRED_RELEASE_PUBLIC_SHA256 with the independently
verified existing release publisher fingerprint, and explicitly set
KINDRED_DEVELOPMENT_PUBLISH_ENABLED=false before provisioning.

Use a short-lived fine-grained token scoped only to this authority repository
with Environments read/write and Metadata read, stored as
KINDRED_APPLICATION_BOOTSTRAP_TOKEN in kindred-development-application.
Dispatch the new workflow on main with CREATE_TEST_APPLICATION_KEY and the
existing verified release fingerprint. Approve the protected environment.
It refuses to overwrite an existing application key or pin. On partial
failure, review existing state before retrying. No private bytes are printed,
written to disk, passed as arguments or exposed to the source repository.
Only the public key and its fingerprint appear in the summary.
Delete the temporary secret and revoke its token immediately afterward.
Verify the public identity out of band and pin raw 32-byte application
public key on NAS, without replacing release.pub. Only then enable
KINDRED_DEVELOPMENT_PUBLISH_ENABLED=true and rerun the previously approved
application signing request if still current. Do not enable the NAS policy
until the exact signed candidate and current Test baseline are independently
verified. Production and Stable selection remain untouched.
