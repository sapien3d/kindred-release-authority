"""Owner-only preparation and future exact Dev5 signing/private envelope handoff.

Preparation never receives signing or registry credentials. The signing branch
requires separate explicit owner confirmations for both signing and private
handoff, plus protected environment approval. No stable/candidate tags,
retained image rebuild, public signed output, or host operations.
"""
import base64
import gzip
import hashlib
import io
import json
import os
import re
import sys
import tarfile
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone

from retained_dev5_signing import (
    AUTHORITY_REPO, ORIGINAL, REVIEW_PATH, REVIEW_STEP, blob, canonical,
    record_digest, sign_exact_retained, prepare as prepare_record,
)
from retained_admission_review import BLOCKED, require
from retained_exact_policy import authority_api, require_run
from retained_final_review import exact_record
from verify_publisher_gate import api

REVIEW_RUN = 49882427989
REVIEW_HEAD = "e3582a67e8c7a63e21c6e425de081ff0f123f22f"
REVIEW_BLOB = "a713d281b5acc11a8352c2cd2f2d179158814e0f"
ADAPTER_BLOB = "00740bc97b87765160f1d1693dfbcd9ff5f8d70e"
INPUT_DIGEST = "9cc540340bf5f6020fc4e29a33d4822d24c62fcce9195f556b9d568c05f25842"
RESULT_COMMIT = "1152071146afacd427782dd3709c729d9fb017ae"
RESULT_SHA = "51981b89221507a94d077f6b407910ef470f5e81f11e60b6ae868c2cd5fef703"
SIGN_CONFIRM = "SIGN EXACT RETAINED DEV5 TEST ONLY " + INPUT_DIGEST
HANDOFF_CONFIRM = "DELIVER SIGNED ENVELOPES TO EXISTING PRIVATE GHCR ONLY"
SPEND_CONFIRM = "NO ADDITIONAL BILLABLE COST"
PACKAGE = "sapien3d/kindred-installer"
PACKAGE_ID = 17529795
REGISTRY = "https://ghcr.io"
REG = REGISTRY + "/v2/" + PACKAGE
MAX_BYTES = 1_000_000
OCI_MANIFEST = "application/vnd.oci.image.manifest.v1+json"
OCI_CONFIG = "application/vnd.oci.image.config.v1+json"
OCI_LAYER = "application/vnd.oci.image.layer.v1.tar+gzip"
REPO_API = "https://api.github.com/users/sapien3d/packages/container/kindred-installer"
FAILED_RUN = 49887963469
FAILED_TAG = "dev5-retained-signed-envelopes-" + INPUT_DIGEST[:12] + "-" + str(FAILED_RUN)
DIAG_PATH = ".github/workflows/diagnose-retained-dev5-signing.yml"
DIAG_STEP = "Diagnose exact private registry and signer prerequisites without signing"
PHASE = "startup"


def phase(name):
    global PHASE
    PHASE = name
    print("DEV5_PHASE=" + name, flush=True)


class RegistryRefusal(ValueError):
    def __init__(self, status):
        super().__init__("Fixed registry operation refused")
        self.status = status


def verify_preparation(get=api, get_authority=authority_api):
    p = exact_record("review-evidence/dev5-protected-exact-retained-signing-integration-result.json",
                     RESULT_COMMIT, RESULT_SHA, get)
    review = p["review"]
    require(p["status"] == "PROTECTED_EXACT_RETAINED_TEST_SIGNING_INTEGRATION_REVIEW_PASS_NOT_SIGNED_NOT_ADMITTED"
            and review["run"] == REVIEW_RUN and review["head"] == REVIEW_HEAD
            and review["workflow_blob"] == REVIEW_BLOB and review["adapter_blob"] == ADAPTER_BLOB
            and review["cleanup"] == "PASS" and review["actual_verdict"]["authorization"] == BLOCKED
            and review["actual_verdict"]["record_sha256"] == INPUT_DIGEST
            and review["actual_verdict"]["destination"] == "test"
            and review["actual_verdict"]["exact_retained_signing_inputs_verified"] is True
            and review["actual_verdict"]["registry_byte_readback_reused"] is True
            and review["actual_verdict"]["original_signer_unchanged"] is True
            and review["actual_verdict"]["supervisor_requires_separate_host_plan_approval"] is True
            and p["preserved"]["successes"] == 345
            and p["preserved"]["supplementary_compatibility_checks"] == 5
            and p["preserved"]["retained_images"] == 4
            and p["authorization"]["release_signing"] is False
            and p["authorization"]["release_publication"] is False
            and p["authorization"]["nas_transition"] is False)
    head, _ = require_run(get_authority, AUTHORITY_REPO, REVIEW_RUN, 1, 456960006,
                          "main", REVIEW_PATH, REVIEW_BLOB, "review", (REVIEW_STEP,), 153721353286)
    require(head == REVIEW_HEAD)
    require(blob("retained_dev5_signing.py") == ADAPTER_BLOB
            and blob(REVIEW_PATH) == REVIEW_BLOB
            and all(get_authority("contents/" + path + "?ref=main")["sha"] == digest
                    for path, digest in ORIGINAL.items()))
    return {"record_sha256": INPUT_DIGEST, "destination": "test", "review_run": REVIEW_RUN,
            "original_signer_unchanged": True, "preserved_successes": 345,
            "supplementary_compatibility_checks": 5, "retained_images": 4,
            "protected_review_reused": True, "authorization": dict(BLOCKED)}


def authorized_inputs(e):
    require(e.get("OPERATION") == "sign_and_private_handoff"
            and e.get("SIGN_CONFIRMATION") == SIGN_CONFIRM
            and e.get("HANDOFF_CONFIRMATION") == HANDOFF_CONFIRM
            and e.get("SPEND_CONFIRMATION") == SPEND_CONFIRM
            and e.get("GITHUB_REPOSITORY") == AUTHORITY_REPO
            and e.get("GITHUB_REF") == "refs/heads/main"
            and e.get("GITHUB_ACTOR") == e.get("GITHUB_TRIGGERING_ACTOR") == "sapien3d"
            and e.get("GITHUB_EVENT_NAME") == "workflow_dispatch"
            and e.get("GITHUB_RUN_ATTEMPT") == "1"
            and e.get("GITHUB_WORKFLOW_REF") == AUTHORITY_REPO + "/.github/workflows/sign-retained-dev5.yml@refs/heads/main")
    capacity = e.get("AVAILABLE_BYTES", "")
    require(re.fullmatch(r"[1-9][0-9]{0,9}", capacity) and MAX_BYTES <= int(capacity) <= 2_000_000_000)
    require(re.fullmatch(r"[1-9][0-9]{0,19}", e.get("GITHUB_RUN_ID", "")))
    return int(capacity)


def digest(data):
    return "sha256:" + hashlib.sha256(data).hexdigest()


def descriptor(data, media):
    return {"mediaType": media, "digest": digest(data), "size": len(data)}


def bundle(signed):
    # A tiny data-only OCI image, no Docker build or executable content.
    require(set(signed) == {"installer", "supervisor"})
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w", format=tarfile.USTAR_FORMAT) as tar:
        for role in ("installer", "supervisor"):
            content = canonical(signed[role]) + b"\n"
            info = tarfile.TarInfo(role + ".json")
            info.size, info.mode = len(content), 0o400
            tar.addfile(info, io.BytesIO(content))
    raw = buf.getvalue()
    layer = gzip.compress(raw, mtime=0)
    config = canonical({"architecture": "amd64", "os": "linux", "config": {},
                        "rootfs": {"type": "layers", "diff_ids": [digest(raw)]}})
    manifest = canonical({"schemaVersion": 2, "mediaType": OCI_MANIFEST,
                          "config": descriptor(config, OCI_CONFIG),
                          "layers": [descriptor(layer, OCI_LAYER)]})
    require(sum(map(len, (config, layer, manifest))) <= MAX_BYTES)
    return config, layer, manifest


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


OPENER = urllib.request.build_opener(NoRedirect)


def request(url, method="GET", headers=None, data=None, allowed=(200,)):
    req = urllib.request.Request(url, data=data, headers=headers or {}, method=method)
    try:
        response = OPENER.open(req, timeout=30)
    except urllib.error.HTTPError as error:
        response = error
    if response.status not in allowed:
        response.close()
        raise RegistryRefusal(response.status)
    return response


def upload_url(location, sha):
    require(isinstance(location, str) and 0 < len(location) <= 8192
            and not any(ord(c) <= 32 or ord(c) == 127 for c in location))
    raw = urllib.parse.urlsplit(location).path
    require("%" not in raw and "\\" not in raw
            and not any(x in (".", "..") for x in raw.split("/")))
    p = urllib.parse.urlsplit(urllib.parse.urljoin(REGISTRY + "/", location))
    require(p.scheme == "https" and p.netloc in ("ghcr.io", "ghcr.io:443") and not p.fragment
            and re.fullmatch(r"/v2/" + re.escape(PACKAGE) + r"/blobs/(upload|uploads)/[A-Za-z0-9._~-]{1,512}", p.path))
    require(not any(k == "digest" for k, _ in urllib.parse.parse_qsl(p.query, keep_blank_values=True)))
    return urllib.parse.urlunsplit(p._replace(query=p.query + ("&" if p.query else "") +
                                               urllib.parse.urlencode({"digest": sha})))


class PrivateHandoff:
    def __init__(self, token, tag):
        self.token, self.tag = token, tag
        phase("private_package_identity")
        self.private()
        phase("registry_token_exchange")
        basic = base64.b64encode(("sapien3d:" + token).encode()).decode()
        query = urllib.parse.urlencode({"service": "ghcr.io", "scope": "repository:" + PACKAGE + ":pull,push"})
        with request(REGISTRY + "/token?" + query, headers={"Authorization": "Basic " + basic}) as r:
            self.headers = {"Authorization": "Bearer " + json.loads(r.read(MAX_BYTES))["token"]}
        phase("retention_tag_absence")
        self.absent()

    def private(self):
        with request(REPO_API, headers={"Authorization": "Bearer " + self.token,
                    "Accept": "application/vnd.github+json", "User-Agent": "kindred-exact-private-envelope-handoff",
                    "X-GitHub-Api-Version": "2022-11-28"}) as r:
            package = json.loads(r.read(MAX_BYTES))
        require(package["id"] == PACKAGE_ID and package["visibility"] == "private"
                and package["name"] == "kindred-installer" and package["package_type"] == "container"
                and package["owner"]["login"] == "sapien3d")

    def absent(self):
        with request(REG + "/manifests/" + self.tag,
                     headers={**self.headers, "Accept": OCI_MANIFEST + ",application/vnd.docker.distribution.manifest.v2+json"},
                     allowed=(200, 404)) as r:
            require(r.status == 404)

    def read_blob(self, sha, limit=MAX_BYTES):
        # Same bounded read-only redirect policy as the successful retained
        # unsigned delivery. Do not follow redirects on writes and never
        # forward the registry bearer token to CDN/blob storage.
        require(re.fullmatch(r"sha256:[a-f0-9]{64}", sha)
                and type(limit) is int and 0 < limit <= MAX_BYTES)
        url, headers = REG + "/blobs/" + sha, self.headers
        for _ in range(4):
            with request(url, headers=headers, allowed=(200,301,302,303,307,308)) as r:
                if r.status == 200:
                    data = r.read(limit + 1)
                    require(len(data) <= limit and digest(data) == sha)
                    return data
                location = r.headers.get("Location")
                require(bool(location))
                url = urllib.parse.urljoin(url, location)
                p = urllib.parse.urlsplit(url)
                host = p.hostname or ""
                require(p.scheme == "https" and p.port in (None,443)
                        and not p.username and not p.password and not p.fragment
                        and (host == "ghcr.io" or host == "pkg-containers.githubusercontent.com"
                             or host.endswith(".blob.core.windows.net")))
                headers = self.headers if p.netloc == "ghcr.io" else {}
        raise ValueError("Registry blob redirect limit")

    def verify_bytes(self, path, data, extra=None):
        if path.startswith("/blobs/"):
            require(path == "/blobs/" + digest(data) and bool(data))
            require(self.read_blob(digest(data), len(data)) == data)
        else:
            with request(REG + path, headers={**self.headers, **(extra or {})}) as r:
                require(r.read(len(data)+1) == data)

    def put_blob(self, data):
        sha = digest(data)
        path = "/blobs/" + sha
        with request(REG + path, "HEAD", self.headers, allowed=(200, 404)) as r:
            exists = r.status == 200
        if not exists:
            self.private()
            with request(REG + "/blobs/uploads/", "POST",
                         {**self.headers, "Content-Length": "0"}, b"", (202,)) as r:
                loc = r.headers["Location"]
            with request(upload_url(loc, sha), "PUT",
                         {**self.headers, "Content-Type": "application/octet-stream",
                          "Content-Length": str(len(data))}, data, (201,)) as r:
                require(r.headers.get("Docker-Content-Digest") in (None, sha))
        self.verify_bytes(path, data)

    def deliver(self, signed, capacity):
        config, layer, manifest = bundle(signed)
        require(sum(map(len, (config, layer, manifest))) <= capacity)
        self.private()
        self.absent()
        phase("envelope_config_blob_upload_and_readback")
        self.put_blob(config)
        phase("envelope_layer_blob_upload_and_readback")
        self.put_blob(layer)
        self.private()
        self.absent()
        phase("private_retention_manifest_upload")
        # One unique run-scoped retention tag; never an auto-selection tag.
        with request(REG + "/manifests/" + self.tag, "PUT",
                     {**self.headers, "Content-Type": OCI_MANIFEST,
                      "Content-Length": str(len(manifest))}, manifest, (201,)) as r:
            require(r.headers.get("Docker-Content-Digest") in (None, digest(manifest)))
        phase("private_manifest_tag_and_digest_readback")
        for ref in (self.tag, digest(manifest)):
            self.verify_bytes("/manifests/" + ref, manifest, {"Accept": OCI_MANIFEST})
        self.private()
        return digest(manifest)


def diagnose(e):
    require("RELEASE_KEY" not in e and e.get("GITHUB_REPOSITORY") == AUTHORITY_REPO
            and e.get("GITHUB_REF") == "refs/heads/main"
            and e.get("GITHUB_ACTOR") == e.get("GITHUB_TRIGGERING_ACTOR") == "sapien3d"
            and e.get("GITHUB_EVENT_NAME") == "workflow_dispatch"
            and e.get("GITHUB_RUN_ATTEMPT") == "1"
            and e.get("GITHUB_WORKFLOW_REF") == AUTHORITY_REPO + "/" + DIAG_PATH + "@refs/heads/main")
    phase("protected_preparation_evidence")
    verify_preparation()
    phase("exact_signer_input_prerequisites")
    record = prepare_record()
    require(record_digest(record) == INPUT_DIGEST)
    # Only GET requests are made. Auth matches the signing job; the
    # diagnostic has no signing credential and cannot enter the write path.
    handoff = PrivateHandoff(e["REGISTRY_TOKEN"], FAILED_TAG)
    phase("existing_exact_config_readback")
    config = handoff.read_blob(record["installer_id"])
    cfg = json.loads(config)
    require(cfg["architecture"] == "amd64" and cfg["os"] == "linux")
    phase("diagnosis_complete")
    return {"read_only_diagnosis_pass": True, "failed_attempt_run": FAILED_RUN,
            "failed_attempt_tag_absent": True, "private_package_and_registry_token_verified": True,
            "existing_exact_config_readback_verified": True, "signing_input_prerequisites_verified": True,
            "record_sha256": INPUT_DIGEST, "signing_key_accessed": False, "signature_generated": False,
            "registry_write": False, "nas_transition": False}


def require_diagnostic(e, get_authority=authority_api):
    run_id = e.get("DIAGNOSTIC_RUN", "")
    require(re.fullmatch(r"[1-9][0-9]{0,19}", run_id))
    workflow = get_authority("actions/workflows/diagnose-retained-dev5-signing.yml")
    head, _ = require_run(get_authority, AUTHORITY_REPO, int(run_id), 1, workflow["id"],
                          "main", DIAG_PATH, blob(DIAG_PATH), "diagnose", (DIAG_STEP,))
    require(get_authority("contents/retained_dev5_activation.py?ref=" + head)["sha"]
            == blob("retained_dev5_activation.py"))


def main():
    e = os.environ
    try:
        if e.get("OPERATION") == "prepare":
            require("RELEASE_KEY" not in e and "REGISTRY_TOKEN" not in e)
            print(json.dumps(verify_preparation(), sort_keys=True))
            return 0
        if e.get("OPERATION") == "diagnose_readonly":
            print(json.dumps(diagnose(e), sort_keys=True))
            return 0
        phase("owner_dispatch_inputs")
        capacity = authorized_inputs(e)
        phase("successful_corrected_diagnosis_required")
        require_diagnostic(e)
        phase("protected_preparation_evidence")
        verify_preparation()
        # Sign only after separately authorized private destination is verified.
        handoff = PrivateHandoff(e["REGISTRY_TOKEN"], "dev5-retained-signed-envelopes-" +
                                 INPUT_DIGEST[:12] + "-" + e["GITHUB_RUN_ID"])
        phase("protected_key_load")
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        key = Ed25519PrivateKey.from_private_bytes(base64.b64decode(e["RELEASE_KEY"], validate=True))
        approval = {"format": "kindred-dev5-exact-retained-signing-approval-1", "destination": "test",
                    "record_sha256": INPUT_DIGEST, "review_run": REVIEW_RUN, "review_attempt": 1,
                    "release_signing": True, "registry_publication": False, "nas_transition": False}
        phase("exact_signing_authority")
        signed = sign_exact_retained(approval, key, e["PUBLIC_FINGERPRINT"], datetime.now(timezone.utc))
        phase("both_signatures_generated_and_verified")
        artifact = handoff.deliver(signed, capacity)
        phase("private_handoff_complete")
        print(json.dumps({"exact_retained_signing": True, "destination": "test",
                          "private_envelope_handoff_verified": True, "envelope_artifact_digest": artifact,
                          "release_catalogue_publication": False, "nas_transition": False,
                          "supervisor_requires_separate_host_plan_approval": True}, sort_keys=True))
        return 0
    except Exception as error:
        # Fixed stage and numeric HTTP status only; no response body, token,
        # signed document or private metadata may reach public logs.
        refusal = {"phase": PHASE, "refused": True}
        if isinstance(error, RegistryRefusal):
            refusal["http_status"] = error.status
        print(json.dumps(refusal, sort_keys=True), file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
