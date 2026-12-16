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
    record_digest, sign_exact_retained,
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
        raise ValueError("Fixed registry operation refused")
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
        self.private()
        basic = base64.b64encode(("sapien3d:" + token).encode()).decode()
        query = urllib.parse.urlencode({"service": "ghcr.io", "scope": "repository:" + PACKAGE + ":pull,push"})
        with request(REGISTRY + "/token?" + query, headers={"Authorization": "Basic " + basic}) as r:
            self.headers = {"Authorization": "Bearer " + json.loads(r.read(MAX_BYTES))["token"]}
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

    def verify_bytes(self, path, data, extra=None):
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
        self.put_blob(config)
        self.put_blob(layer)
        self.private()
        self.absent()
        # One unique run-scoped retention tag; never an auto-selection tag.
        with request(REG + "/manifests/" + self.tag, "PUT",
                     {**self.headers, "Content-Type": OCI_MANIFEST,
                      "Content-Length": str(len(manifest))}, manifest, (201,)) as r:
            require(r.headers.get("Docker-Content-Digest") in (None, digest(manifest)))
        for ref in (self.tag, digest(manifest)):
            self.verify_bytes("/manifests/" + ref, manifest, {"Accept": OCI_MANIFEST})
        self.private()
        return digest(manifest)


def main():
    e = os.environ
    try:
        if e.get("OPERATION") == "prepare":
            require("RELEASE_KEY" not in e and "REGISTRY_TOKEN" not in e)
            print(json.dumps(verify_preparation(), sort_keys=True))
            return 0
        capacity = authorized_inputs(e)
        verify_preparation()
        # Sign only after separately authorized private destination is verified.
        handoff = PrivateHandoff(e["REGISTRY_TOKEN"], "dev5-retained-signed-envelopes-" +
                                 INPUT_DIGEST[:12] + "-" + e["GITHUB_RUN_ID"])
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        key = Ed25519PrivateKey.from_private_bytes(base64.b64decode(e["RELEASE_KEY"], validate=True))
        approval = {"format": "kindred-dev5-exact-retained-signing-approval-1", "destination": "test",
                    "record_sha256": INPUT_DIGEST, "review_run": REVIEW_RUN, "review_attempt": 1,
                    "release_signing": True, "registry_publication": False, "nas_transition": False}
        signed = sign_exact_retained(approval, key, e["PUBLIC_FINGERPRINT"], datetime.now(timezone.utc))
        artifact = handoff.deliver(signed, capacity)
        print(json.dumps({"exact_retained_signing": True, "destination": "test",
                          "private_envelope_handoff_verified": True, "envelope_artifact_digest": artifact,
                          "release_catalogue_publication": False, "nas_transition": False,
                          "supervisor_requires_separate_host_plan_approval": True}, sort_keys=True))
        return 0
    except Exception:
        # Never disclose tokens, signed documents or private API responses.
        print("Exact retained signing preparation or separately authorized handoff refused.", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
