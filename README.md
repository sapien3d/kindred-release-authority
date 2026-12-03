# Independent release authority (GitHub Free design; not activated)

**Do not place a release key or bootstrap token in the private development
repository.** Its branch protections are not enforced. The private workflow
builds and publishes unsigned images, never signs. This directory is a
template only, not a deployed authority.

With explicit owner approval, create a separate PUBLIC repository named
sapien3d/kindred-release-authority and copy only this directory's reviewed
files to its root, including the hidden .github directory. Do not copy
Kindred application files, history, private data, CI logs or credentials.
Public dispatch inputs and summaries reveal the selected source SHA,
version, run IDs and immutable registry image IDs/digests. Obtain owner
consent to this limited metadata disclosure first.

Exclude development automation/apps and collaborators from write/admin
access to the authority; the account owner retains control. Verify that
main protection is enforced (PR requirement, block deletion and force push,
no bypass), and protect the main-only kindred-release-publisher environment
with a required owner reviewer and no administrator bypass. A sole owner
can dispatch and separately approve, so this is not two-human approval.
If these controls are unavailable or the development integration still
has write access, stop. A public repo alone is not independence.

Grant the authority repository Write under Manage Actions access for the
existing PRIVATE kindred-installer GHCR package. Do not change visibility
or remove the NAS registry reader. Use a fine-grained read-only source
token scoped to private Kindred only, Actions/Contents/Pull requests Read
(and Metadata Read), as environment secret KINDRED_SOURCE_READER. No token
values in chat, code, inputs or logs. Rotate it before expiry.

One-time provision-key workflow requires a temporary fine-grained token
scoped ONLY to the authority repository with Environments Read/write and
Metadata Read. Put it in the authority environment as
KINDRED_PUBLISHER_BOOTSTRAP_TOKEN, dispatch main with
CREATE_INDEPENDENT_PUBLISHER_KEY and approve the job. Verify the public
identity; immediately delete the temporary secret and revoke its token.
Never export the private key to the NAS or laptop. Existing secret/pin
prevents re-provisioning. Partial failure requires owner review.

For each release, run the private unsigned builder from main against
the exact successful candidate gates. Review private source, CI and build
logs and copy the exact unsigned JSON record and checksum from its summary
into the authority manual dispatch. Independently confirm both immutable
image identities and approve signing through the protected environment.
The signer checks exact current source/version, CI and build job results,
the reviewed record digest, fixed registry scope, AMD64 config IDs,
digest references and labels. It never checks out or executes private
application code or either image. Only the detached signed installer
envelope is published into private GHCR; supervisor signed identity is
reported for initial operator provisioning. NAS still verifies signatures
and local operator policy before allowing an application installation.

Threat model: private repo/build writer cannot obtain the signing key
or automatically invoke the separately protected environment. GitHub
CI metadata and OCI labels alone do NOT prove a compromised private
builder built the reviewed source. Owner review of source and exact
artifact identities is a required trust decision; for protection
against a malicious builder, additionally require independent trusted
rebuild/provenance or separate owner-controlled build infrastructure.
The GitHub account owner/platform remain trust roots. Do not enable
automatic signing based solely on mutable private workflows.
No independent second person is assumed.

No extra paid subscription or laptop signing software is intended.
Actual environment enforcement, authority permissions, key creation,
real GITHUB_TOKEN publishing, private NAS readback and initial supervisor
pinning are unvalidated until performed by the owner. GitHub usage and
storage limits still apply. Preserve existing reader and temporary
publisher PAT until replacement publication/acceptance; revoke temporary
credentials after the corresponding successful steps.
