"""Exact Dev5 transition envelopes; separate existing signer environments.

Only the already reviewed, retained Dev5 pair and exact private Test source
are eligible. The old role signatures are reused, never reissued. No general
release, catalogue alias, image build or live NAS operation is performed.
"""
import base64
from datetime import datetime, timedelta, timezone
import gzip
import hashlib
import io
import json
import os
import re
import sys
import tarfile

from retained_admission_review import require
from retained_exact_policy import authority_api, require_run, DECISION_SHA256
from retained_dev5_signing import (
    prepare, DECISION, DECISION_PATH, POLICY_RESULT_SHA256, canonical, IMAGE,
)
from retained_final_review import exact_record
from retained_dev5_activation import (
    PrivateHandoff, REG, MAX_BYTES, OCI_CONFIG, OCI_LAYER, OCI_MANIFEST,
    descriptor, digest, request,
)
from verify_publisher_gate import api, REPO

AUTHORITY = "sapien3d/kindred-release-authority"
WORKFLOW = ".github/workflows/sign-dev5-transition.yml"
VERSION = "0.20.2-dev5"
BASELINE = {"version": "0.20.1-dev2", "commit": "afe6ac5bf6a3c130068551c28c49f67c8ab46853"}
SIGNED_RUN = 49894688193
SIGNED_TAG = "dev5-retained-signed-envelopes-9cc540340bf5-49894688193"
SIGNED_DIGEST = "sha256:fab912806ba411880285edcb70cdd544750b5c82b2a96ea70dc35be10c764ca2"
SIGN_CONFIRM = "AUTHORIZE EXACT DEV5 MAINTENANCE AND TEST ONLY"
SPEND_CONFIRM = "NO ADDITIONAL BILLABLE COST"


def guard(e):
    require(e.get("GITHUB_REPOSITORY") == AUTHORITY and e.get("GITHUB_REF") == "refs/heads/main"
            and e.get("GITHUB_ACTOR") == e.get("GITHUB_TRIGGERING_ACTOR") == "sapien3d"
            and e.get("GITHUB_EVENT_NAME") == "workflow_dispatch"
            and e.get("GITHUB_RUN_ATTEMPT") == "1"
            and e.get("GITHUB_WORKFLOW_REF") == AUTHORITY + "/" + WORKFLOW + "@refs/heads/main"
            and e.get("CONFIRMATION") == SIGN_CONFIRM and e.get("SPEND_CONFIRMATION") == SPEND_CONFIRM
            and e.get("OPERATION") in ("pair", "application"))
    cap = e.get("AVAILABLE_BYTES", "")
    require(re.fullmatch(r"[1-9][0-9]{0,9}", cap) and 2 * MAX_BYTES <= int(cap) <= 2_000_000_000)
    require(re.fullmatch(r"[1-9][0-9]{0,19}", e.get("GITHUB_RUN_ID", "")))
    run = authority_api("actions/runs/" + e["GITHUB_RUN_ID"])
    require(run["actor"]["login"] == run["triggering_actor"]["login"] == "sapien3d"
            and run["head_branch"] == "main" and run["event"] == "workflow_dispatch"
            and run["run_attempt"] == 1 and run["head_sha"] == e["GITHUB_SHA"]
            and run["repository"]["full_name"] == run["head_repository"]["full_name"] == AUTHORITY
            and run["path"].split("@")[0] == WORKFLOW)


def signing_key(e):
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
    key = Ed25519PrivateKey.from_private_bytes(base64.b64decode(e["SIGNING_KEY"], validate=True))
    raw = key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    require(hashlib.sha256(raw).hexdigest() == e["PUBLIC_FINGERPRINT"])
    if e["OPERATION"] == "application":
        require(e["PUBLIC_FINGERPRINT"] != e["RELEASE_FINGERPRINT"]
                and e.get("DEVELOPMENT_PUBLISH_ENABLED") == "true")
    return key


def signed_document(doc, key, domain):
    message = domain + canonical(doc)
    signature = key.sign(message)
    key.public_key().verify(signature, message)
    return {"document": doc, "signature": signature.hex()}


def original_roles(transport, key, record, now):
    # Existing successful protected job and immutable registry readback.
    head, _ = require_run(authority_api, AUTHORITY, SIGNED_RUN, 1, 456985462, "main",
                          ".github/workflows/sign-retained-dev5.yml",
                          "55a34ed7b556a9c7c66b01510fb8fa03068f8944", "sign-exact-retained",
                          ("Separately authorized exact signing and private envelope handoff",),
                          153764651459)
    require(head == "e9f3a74e6428fd34cd432d61a34b73d065801a0a")
    headers = {**transport.headers, "Accept": OCI_MANIFEST}
    with request(REG + "/manifests/" + SIGNED_DIGEST, headers=headers) as response:
        manifest = response.read(MAX_BYTES + 1)
    require(len(manifest) <= MAX_BYTES and digest(manifest) == SIGNED_DIGEST)
    transport.verify_bytes("/manifests/" + SIGNED_TAG, manifest, {"Accept": OCI_MANIFEST})
    parsed = json.loads(manifest)
    require(parsed["schemaVersion"] == 2 and parsed["mediaType"] == OCI_MANIFEST
            and len(parsed["layers"]) == 1)
    layer = parsed["layers"][0]
    require(layer["mediaType"] == OCI_LAYER and 0 < layer["size"] <= MAX_BYTES)
    raw = transport.read_blob(layer["digest"], layer["size"])
    require(len(raw) == layer["size"])
    docs = {}
    with tarfile.open(fileobj=io.BytesIO(raw), mode="r:gz") as tar:
        members = tar.getmembers()
        require(len(members) == 2 and {m.name for m in members} == {"installer.json", "supervisor.json"})
        for item in members:
            require(item.isfile() and 0 < item.size <= 16384)
            role = item.name[:-5]
            envelope = json.loads(tar.extractfile(item).read())
            require(set(envelope) == {"document", "signature"})
            doc = envelope["document"]
            require(set(doc) == {"format","repository","source_commit","version","image_ref",
                                 "image_id","issued_at","expires_at"})
            require(doc["format"] == "kindred-" + role + "-release-1"
                    and doc["repository"] == REPO and doc["source_commit"] == record["source"]
                    and doc["version"] == VERSION and doc["image_ref"] == record[role + "_ref"]
                    and doc["image_id"] == record[role + "_id"])
            issued, expires = (datetime.fromisoformat(doc[k]) for k in ("issued_at", "expires_at"))
            require(issued <= now < expires and timedelta(0) < expires-issued <= timedelta(days=30))
            key.public_key().verify(bytes.fromhex(envelope["signature"]),
                ("kindred-" + role + "-release-v1\0").encode("ascii") + canonical(doc))
            docs[role] = doc
    return min(datetime.fromisoformat(doc["expires_at"]) for doc in docs.values())


def handoff(transport, filename, envelope):
    # Reuse the corrected bounded GHCR transfer methods. Separate immutable
    # tag; no existing image, role envelope, or moving alias is overwritten.
    require(filename in ("pair.json", "application.json"))
    buf = io.BytesIO()
    data = canonical(envelope) + b"\n"
    with tarfile.open(fileobj=buf, mode="w", format=tarfile.USTAR_FORMAT) as tar:
        info = tarfile.TarInfo(filename)
        info.size, info.mode = len(data), 0o400
        tar.addfile(info, io.BytesIO(data))
    raw = buf.getvalue()
    layer = gzip.compress(raw, mtime=0)
    config = canonical({"architecture": "amd64", "os": "linux", "config": {},
                        "rootfs": {"type": "layers", "diff_ids": [digest(raw)]}})
    manifest = canonical({"schemaVersion": 2, "mediaType": OCI_MANIFEST,
                          "config": descriptor(config, OCI_CONFIG),
                          "layers": [descriptor(layer, OCI_LAYER)]})
    require(sum(map(len, (config, layer, manifest))) <= MAX_BYTES)
    transport.private()
    transport.absent()
    transport.put_blob(config)
    transport.put_blob(layer)
    transport.private()
    transport.absent()
    with request(REG + "/manifests/" + transport.tag, "PUT",
                 {**transport.headers, "Content-Type": OCI_MANIFEST,
                  "Content-Length": str(len(manifest))}, manifest, (201,)) as response:
        require(response.headers.get("Docker-Content-Digest") in (None, digest(manifest)))
    for ref in (transport.tag, digest(manifest)):
        transport.verify_bytes("/manifests/" + ref, manifest, {"Accept": OCI_MANIFEST})
    transport.private()
    return digest(manifest)


def main():
    e = os.environ
    guard(e)
    record = prepare()
    decision = exact_record(DECISION_PATH, DECISION, DECISION_SHA256, api)
    require(record["source"] == decision["source"]
            and re.fullmatch(r"[a-f0-9]{40}", decision["source"])
            and re.fullmatch(r"[a-f0-9]{40}", decision["tree"])
            and record["version"] == decision["version"] == VERSION)
    source_commit, source_tree = decision["source"], decision["tree"]
    # Exact protected private source, not a new release/tag. A private Git
    # commit source is sufficient for the retained manual Development route.
    source = api("git/commits/" + source_commit)
    require(source["sha"] == source_commit and source["tree"]["sha"] == source_tree
            and api("contents/VERSION?ref=" + source_commit, raw=True).strip() == VERSION)
    available_at = datetime.now(timezone.utc)
    op = e["OPERATION"]
    tag = "dev5-exact-transition-" + op + "-" + e["GITHUB_RUN_ID"]
    transport = PrivateHandoff(e["REGISTRY_TOKEN"], tag)
    key = signing_key(e)
    now = datetime.now(timezone.utc)
    if op == "pair":
        until = original_roles(transport, key, record, now)
        images = {role: {k: decision["images"][role][k] for k in ("index", "manifest", "config")}
                  | {"registry_ref": record[role + "_ref"]} for role in ("installer", "supervisor")}
        doc = {"format": "kindred-dev5-pair-admission-1", "repository": REPO, "version": VERSION,
               "source": source_commit, "tree": source_tree, "images": images,
               "provenance_sha256": DECISION_SHA256, "qualification_sha256": POLICY_RESULT_SHA256,
               "issued_at": now.isoformat(), "expires_at": min(until, now+timedelta(days=30)).isoformat()}
        envelope = signed_document(doc, key, b"kindred-dev5-pair-admission-v1\x00")
    else:
        # Private source availability was verified above before authorization.
        # This timestamp is not a claim of a general GitHub release.
        doc = {"format": "kindred-application-development-manual-1", "repository": REPO,
               "channel": "development", "destination": "test", "commit": source_commit, "tag": "v"+VERSION,
               "baseline": BASELINE, "qualification": "incomplete",
               "published_at": available_at.isoformat(), "issued_at": now.isoformat(),
               "expires_at": (now+timedelta(hours=12)).isoformat()}
        envelope = signed_document(doc, key, b"kindred-application-development-manual-v1\x00")
    result = handoff(transport, op + ".json", envelope)
    print("\n\n==== RESULT ====")
    print(json.dumps({"operation": op, "signature_verified": True,
                      "private_immutable_readback": True, "artifact_digest": result,
                      "tag": tag, "general_release_publication": False,
                      "nas_transition": False, "original_role_signatures_reissued": False}, sort_keys=True))
    print("==== END RESULT ====\n\n")


if __name__ == "__main__":
    try:
        main()
    except Exception as exc:
        # Do not expose private evidence paths, API bodies or secret material.
        print("\n\n==== RESULT ====")
        print("BLOCKED: " + type(exc).__name__)
        print("==== END RESULT ====\n\n")
        sys.exit(1)
