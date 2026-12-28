"""Protected exact Supervisor-only signature and private data-only handoff."""
import base64
import gzip
import io
import json
import os
import re
import sys
import tarfile

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from retained_dev5_activation import (
    PrivateHandoff, REG, MAX_BYTES, OCI_CONFIG, OCI_LAYER, OCI_MANIFEST,
    descriptor, digest, request,
)
from retained_exact_policy import authority_api
from verify_publisher_gate import api
from wait_supervisor_review import canonical, RECORD_SHA256, require
from wait_supervisor_signing import sign_supervisor


AUTHORITY = "sapien3d/kindred-release-authority"
WORKFLOW = ".github/workflows/sign-wait-supervisor.yml"
RECORD_COMMIT = "d62dcc2d116d52ebf4a326602cbf344fe5052045"
RECORD_PATH = "review-evidence/manual-wait-supervisor-unsigned-delivery-result.json"
CONFIRMATION = "AUTHORIZE EXACT MANUAL WAIT SUPERVISOR ONLY"
SPEND_CONFIRMATION = "NO ADDITIONAL BILLABLE COST"
ACCEPT = "application/vnd.oci.image.index.v1+json," + OCI_MANIFEST


def guard(env, get_authority):
    require(env.get("GITHUB_REPOSITORY") == AUTHORITY
            and env.get("GITHUB_REF") == "refs/heads/main"
            and env.get("GITHUB_ACTOR") == env.get("GITHUB_TRIGGERING_ACTOR") == "sapien3d"
            and env.get("GITHUB_EVENT_NAME") == "workflow_dispatch"
            and env.get("GITHUB_RUN_ATTEMPT") == "1"
            and env.get("GITHUB_WORKFLOW_REF") == AUTHORITY + "/" + WORKFLOW + "@refs/heads/main"
            and env.get("CONFIRMATION") == CONFIRMATION
            and env.get("SPEND_CONFIRMATION") == SPEND_CONFIRMATION
            and env.get("APPROVED_RECORD_SHA256") == RECORD_SHA256,
            "Protected owner dispatch required")
    capacity = env.get("AVAILABLE_BYTES", "")
    require(re.fullmatch(r"[1-9][0-9]{0,9}", capacity)
            and 2 * MAX_BYTES <= int(capacity) <= 2_000_000_000, "Insufficient included storage")
    run_id = env.get("GITHUB_RUN_ID", "")
    require(re.fullmatch(r"[1-9][0-9]{0,19}", run_id), "Invalid run identity")
    run = get_authority("actions/runs/" + run_id)
    require(run["actor"]["login"] == run["triggering_actor"]["login"] == "sapien3d"
            and run["id"] == int(run_id) and run["head_branch"] == "main"
            and run["event"] == "workflow_dispatch" and run["run_attempt"] == 1
            and run["head_sha"] == env.get("GITHUB_SHA")
            and run["repository"]["full_name"] == run["head_repository"]["full_name"] == AUTHORITY
            and run["path"].split("@")[0] == WORKFLOW, "Protected run differs")
    return int(capacity), run_id


def read_record(get):
    raw = get("contents/" + RECORD_PATH + "?ref=" + RECORD_COMMIT, raw=True)
    require(isinstance(raw, str) and 0 < len(raw) <= 65536, "Missing bounded private record")

    def unique(pairs):
        fields = {}
        for key, value in pairs:
            require(key not in fields, "Duplicate record field")
            fields[key] = value
        return fields

    return json.loads(raw, object_pairs_hook=unique)


def registry_reader(transport):
    def read(sha, is_blob):
        require(re.fullmatch(r"sha256:[a-f0-9]{64}", sha), "Invalid registry digest")
        if is_blob:
            return transport.read_blob(sha)
        with request(REG + "/manifests/" + sha,
                     headers={**transport.headers, "Accept": ACCEPT}) as response:
            raw = response.read(MAX_BYTES + 1)
        require(0 < len(raw) <= MAX_BYTES and digest(raw) == sha, "Registry manifest differs")
        return raw
    return read


def bundle(envelope):
    require(set(envelope) == {"document", "signature"}
            and envelope["document"]["format"] == "kindred-supervisor-release-1",
            "Require standalone Supervisor envelope")
    stream = io.BytesIO()
    content = canonical(envelope) + b"\n"
    with tarfile.open(fileobj=stream, mode="w", format=tarfile.USTAR_FORMAT) as tar:
        info = tarfile.TarInfo("supervisor.json")
        info.size, info.mode = len(content), 0o400
        tar.addfile(info, io.BytesIO(content))
    raw = stream.getvalue()
    layer = gzip.compress(raw, mtime=0)
    config = canonical({"architecture": "amd64", "os": "linux", "config": {},
                        "rootfs": {"type": "layers", "diff_ids": [digest(raw)]}})
    manifest = canonical({"schemaVersion": 2, "mediaType": OCI_MANIFEST,
                          "config": descriptor(config, OCI_CONFIG),
                          "layers": [descriptor(layer, OCI_LAYER)]})
    require(sum(map(len, (config, layer, manifest))) <= MAX_BYTES, "Envelope exceeds bound")
    return config, layer, manifest


def deliver(transport, signed, capacity):
    config, layer, manifest = bundle(signed)
    require(sum(map(len, (config, layer, manifest))) <= capacity, "Owner capacity exceeded")
    transport.private()
    transport.absent()
    transport.put_blob(config)
    transport.put_blob(layer)
    transport.private()
    transport.absent()
    with request(REG + "/manifests/" + transport.tag, "PUT",
                 {**transport.headers, "Content-Type": OCI_MANIFEST,
                  "Content-Length": str(len(manifest))}, manifest, (201,)) as response:
        require(response.headers.get("Docker-Content-Digest") in (None, digest(manifest)),
                "Registry manifest write differs")
    for ref in (transport.tag, digest(manifest)):
        transport.verify_bytes("/manifests/" + ref, manifest, {"Accept": OCI_MANIFEST})
    transport.private()
    return digest(manifest)


def activate(env, *, get=api, get_authority=authority_api, transport_factory=PrivateHandoff):
    capacity, run_id = guard(env, get_authority)
    record = read_record(get)
    tag = "wait-exact-supervisor-envelope-" + RECORD_SHA256[:12] + "-" + run_id
    transport = transport_factory(env["REGISTRY_TOKEN"], tag)
    transport.private()
    key = Ed25519PrivateKey.from_private_bytes(base64.b64decode(env["SIGNING_KEY"], validate=True))
    signed = sign_supervisor(record, approved_record_sha256=env["APPROVED_RECORD_SHA256"],
                             get=get, read_registry=registry_reader(transport),
                             private_package={"id": 17529795, "visibility": "private",
                                              "name": "kindred-installer", "owner": "sapien3d"},
                             key=key, publisher_pin=env["PUBLIC_FINGERPRINT"])
    artifact = deliver(transport, signed, capacity)
    return {"supervisor_signed": True, "private_immutable_readback": True,
            "envelope_artifact_digest": artifact, "tag": tag,
            "installer_signed": False, "application_signed": False,
            "nas_transition": False, "stable_alias_changed": False}


if __name__ == "__main__":
    try:
        print(json.dumps(activate(os.environ), sort_keys=True))
    except Exception as error:
        # Public log: no network body, exception text, private evidence or credentials.
        print(json.dumps({"refused": True, "error_type": type(error).__name__}), file=sys.stderr)
        sys.exit(1)
