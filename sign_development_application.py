"""Protected independent application authorization; never execute candidate code.

The owner reviews the exact current integration commit and baseline. This
uses every existing release gate (stronger than the proposed fast gate)
until an independently qualified fast-gate policy exists.
"""
import base64
from datetime import datetime, timezone, timedelta
import hashlib
import json
import os
from pathlib import Path
import re
import tempfile

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from verify_publisher_gate import api, verify_candidate, REPO, SHA, RUN
from sign_approved import canonical, docker, IMAGE
from private_read_diagnostics import PrivateReadError

DEV = re.compile(r"0\.20\.(0|1|2)-dev([1-9][0-9]{0,8})\Z")
BASE = DEV
FIELDS = {"format","source","version","functional_run","recovery_run",
          "supervisor_run","baseline_commit","baseline_version"}
DOMAIN = b"kindred-application-development-v1\x00"


def validate_record(raw, expected):
    if not isinstance(raw,str) or len(raw)>2048 or not isinstance(expected,str) or not re.fullmatch(r"[a-f0-9]{64}",expected):
        raise ValueError("Invalid bounded approval record")
    def unique(pairs):
        result={}
        for k,v in pairs:
            if k in result: raise ValueError("Duplicate approval field")
            result[k]=v
        return result
    record=json.loads(raw,object_pairs_hook=unique)
    if not isinstance(record,dict) or set(record)!=FIELDS or any(not isinstance(v,str) for v in record.values()):
        raise ValueError("Unexpected approval fields")
    if hashlib.sha256(canonical(record)).hexdigest()!=expected:
        raise ValueError("Reviewed record checksum differs")
    version=DEV.fullmatch(record["version"])
    baseline=BASE.fullmatch(record["baseline_version"])
    if (record["format"]!="kindred-development-application-approval-1"
            or not SHA.fullmatch(record["source"]) or not SHA.fullmatch(record["baseline_commit"])
            or record["source"]==record["baseline_commit"]
            or not version or not baseline or tuple(map(int,version.groups()))<=tuple(map(int,baseline.groups()))
            or not all(RUN.fullmatch(record[k]) and int(record[k])>0 for k in ("functional_run","recovery_run","supervisor_run"))
            or len({record[k] for k in ("functional_run","recovery_run","supervisor_run")})!=3):
        raise ValueError("Require newer exact Development candidate and independent gates")
    return record


def qualify(record,get=api):
    accepted=verify_candidate(record["source"],record["functional_run"],
        record["recovery_run"],record["supervisor_run"],get=get)
    if accepted!={"source":record["source"],"version":record["version"],"channel":"development"}:
        raise ValueError("Exact Development gate not qualified")
    # The baseline is operator-confirmed NAS state, not inferred from a
    # mutable tag. Require its source VERSION to match the reviewed input.
    raw=get("contents/VERSION?ref="+record["baseline_commit"],raw=True)
    if raw.strip()!=record["baseline_version"]:
        raise ValueError("Baseline source version differs")
    return accepted


def envelope(record,key,now):
    if now.tzinfo is None: raise ValueError("Timezone-aware clock required")
    document=dict(format="kindred-application-development-1",repository=REPO,
        channel="development",destination="test",commit=record["source"],tag="v"+record["version"],
        baseline=dict(version=record["baseline_version"],commit=record["baseline_commit"]),
        fast_gate="passed",issued_at=now.isoformat(),expires_at=(now+timedelta(hours=12)).isoformat())
    message=DOMAIN+canonical(document)
    signature=key.sign(message)
    key.public_key().verify(signature,message)
    return dict(document=document,signature=signature.hex())


def main():
    e=os.environ
    if e.get("GITHUB_REPOSITORY")!="sapien3d/kindred-release-authority" or e.get("GITHUB_REF")!="refs/heads/main" or e.get("RUNNER_ENVIRONMENT")!="github-hosted":
        raise ValueError("Independent protected hosted publisher required")
    record=validate_record(e["APPROVED_RECORD"],e["APPROVED_SHA256"])
    if e.get("DEVELOPMENT_PUBLISH_ENABLED")!="true":
        raise ValueError("Development publishing disabled")
    qualify(record)
    key=Ed25519PrivateKey.from_private_bytes(base64.b64decode(e["APPLICATION_KEY"],validate=True))
    public=key.public_key().public_bytes(Encoding.Raw,PublicFormat.Raw)
    if hashlib.sha256(public).hexdigest()!=e["APPLICATION_PUBLIC_FINGERPRINT"]:
        raise ValueError("Application publisher pin differs")
    if e.get("RELEASE_PUBLIC_FINGERPRINT")==e["APPLICATION_PUBLIC_FINGERPRINT"] or not re.fullmatch(r"[a-f0-9]{64}",e.get("RELEASE_PUBLIC_FINGERPRINT","")):
        raise ValueError("Separate established installer release key required")
    docker("login","ghcr.io","-u",e["GITHUB_ACTOR"],"--password-stdin",stdin=e["REGISTRY_TOKEN"].encode())
    try:
        # Revalidate immediately before signing; mutable discovery is never
        # a trust anchor. No candidate repository checkout or execution.
        qualify(record)
        signed=envelope(record,key,datetime.now(timezone.utc))
        with tempfile.TemporaryDirectory(prefix="kindred-development-authority-") as name:
            folder=Path(name)
            (folder/"release.json").write_bytes(canonical(signed)+b"\n")
            (folder/"Dockerfile").write_text("FROM scratch\nCOPY release.json /release.json\n")
            tag=IMAGE+":authorization-application-"+record["source"]+"-"+e["GITHUB_RUN_ID"]+"-"+e["GITHUB_RUN_ATTEMPT"]
            docker("build","--platform","linux/amd64","-t",tag,name)
            docker("push",tag)
            # Do not publish a candidate superseded while its data image built.
            qualify(record)
            alias=IMAGE+":authorization-application-development"
            docker("tag",tag,alias)
            docker("push",alias)
        with open(e["GITHUB_STEP_SUMMARY"],"a") as out:
            out.write("Development application authorization published for "+record["version"]+" at "+record["source"]+". Test only. NAS baseline must still match.\n")
    finally:
        docker("logout","ghcr.io")


if __name__=="__main__":
    try:
        main()
    except PrivateReadError as error:
        raise SystemExit("Independent application signing refused: "+str(error)) from None
    except Exception as error:
        raise SystemExit("Independent application signing refused: "+type(error).__name__) from None
