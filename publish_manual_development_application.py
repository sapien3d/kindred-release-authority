"""Protected manual-Development publisher. Never executes candidate source.

This is a separate application-only route. The existing Stable/maintenance
signers and their qualification requirements are not imported or changed.
The private owner record is checksum-bound, never printed in the public run.
"""
import base64
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import tempfile

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from manual_development_application_review import prepare_document, DOMAIN
from sign_approved import canonical, docker, IMAGE
from sign_application_owner_request import fetch

COMMAND = re.compile(r"/kindred-manual-test-sign ([1-9][0-9]{0,19}) ([a-f0-9]{64})\Z")
PREFIX = "/kindred-manual-test-record "

def records(body, reader=fetch):
    match=COMMAND.fullmatch(body)
    if not match:
        raise ValueError("Invalid manual Test signing request")
    ident, checksum=match.groups()
    comment=reader(ident)
    if (str(comment.get("id"))!=ident or comment.get("user",{}).get("login")!="sapien3d"
            or comment.get("author_association")!="OWNER"
            or comment.get("issue_url")!="https://api.github.com/repos/sapien3d/kindred/issues/99"):
        raise ValueError("Require owner private record")
    raw=comment.get("body","")
    if not raw.startswith(PREFIX):
        raise ValueError("Missing private manual Test record")
    raw=raw[len(PREFIX):]
    if len(raw)>16384 or hashlib.sha256(raw.encode("utf-8")).hexdigest()!=checksum:
        raise ValueError("Private record checksum differs")
    values=json.loads(raw)
    if not isinstance(values,list) or not 1<=len(values)<=8:
        raise ValueError("Require one to eight owner-reviewed releases")
    return values

def documents(values, now, prepare=prepare_document):
    result=[]
    for value in values:
        raw=canonical(value).decode("utf-8")
        result.append(prepare(raw,hashlib.sha256(canonical(value)).hexdigest(),now=now))
    if (len({d["tag"] for d in result})!=len(result)
            or len({d["commit"] for d in result})!=len(result)
            or len({canonical(d["baseline"]) for d in result})!=1):
        raise ValueError("Conflicting catalogue identities or baselines")
    return result

def signed_documents(docs,key):
    result=[]
    for doc in docs:
        message=DOMAIN+canonical(doc)
        signature=key.sign(message)
        key.public_key().verify(signature,message)
        result.append({"document":doc,"signature":signature.hex()})
    return result

def publish_data(value, suffixes, recheck, env):
    raw=canonical(value)+b"\n"
    if len(raw)>16384:
        raise ValueError("Catalogue exceeds bounded reader limit")
    with tempfile.TemporaryDirectory(prefix="kindred-manual-test-") as name:
        folder=Path(name)
        (folder/"release.json").write_bytes(raw)
        (folder/"Dockerfile").write_text("FROM scratch\nCOPY release.json /release.json\n")
        tag=IMAGE+":manual-data-"+hashlib.sha256(raw).hexdigest()+"-"+env["GITHUB_RUN_ID"]+"-"+env["GITHUB_RUN_ATTEMPT"]
        docker("build","--platform","linux/amd64","-t",tag,name)
        docker("push",tag)
        recheck()
        for suffix in suffixes:
            alias=IMAGE+":"+suffix
            docker("tag",tag,alias)
            docker("push",alias)

def publish_authorizations(docs,recheck,e):
    # The caller binds the exact authorized source, scope, validity and event.
    # No key or write token reaches candidate code.
    key=Ed25519PrivateKey.from_private_bytes(base64.b64decode(e["APPLICATION_KEY"],validate=True))
    public=key.public_key().public_bytes(Encoding.Raw,PublicFormat.Raw)
    pin=hashlib.sha256(public).hexdigest()
    if (pin!=e["APPLICATION_PUBLIC_FINGERPRINT"] or pin==e["RELEASE_PUBLIC_FINGERPRINT"]
            or not re.fullmatch(r"[a-f0-9]{64}",e["RELEASE_PUBLIC_FINGERPRINT"])):
        raise ValueError("Distinct pinned application key required")
    recheck()
    entries=signed_documents(docs,key)
    docker("login","ghcr.io","-u",e["GITHUB_ACTOR"],"--password-stdin",stdin=e["REGISTRY_TOKEN"].encode())
    try:
        # Exact aliases first. Catalogue becomes discoverable only last.
        for envelope in entries:
            doc=envelope["document"]
            publish_data(envelope,["authorization-application-manual-"+doc["commit"],
                                   "authorization-application-manual-"+doc["tag"]],recheck,e)
        publish_data({"format":"kindred-development-catalogue-1","entries":entries},
                     ["authorization-application-development-catalogue"],recheck,e)
    finally:
        docker("logout","ghcr.io")

def main():
    e=os.environ
    if (e.get("GITHUB_REPOSITORY")!="sapien3d/kindred-release-authority"
            or e.get("GITHUB_REF")!="refs/heads/main" or e.get("RUNNER_ENVIRONMENT")!="github-hosted"
            or e.get("EVENT_NAME")!="issue_comment" or e.get("MANUAL_TEST_PUBLISH_ENABLED")!="true"):
        raise ValueError("Protected manual Test publishing disabled")
    values=records(e["OWNER_REQUEST"])
    now=datetime.now(timezone.utc)
    docs=documents(values,now)
    def recheck():
        if canonical(documents(values,now))!=canonical(docs):
            raise ValueError("Reviewed publication identity changed")
        if (datetime.now(timezone.utc)-now).total_seconds()>900:
            raise ValueError("Publication review expired")
    publish_authorizations(docs,recheck,e)

if __name__=="__main__":
    try:
        main()
    except Exception as exc:
        raise SystemExit("Manual Test publication refused: "+type(exc).__name__) from None
