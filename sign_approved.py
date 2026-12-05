"""Independent signing authority. No private source checkout or execution.

Owner-approved dispatch record is an explicit trust input, not a proof of
reproducible build. The private development repository is never given the
publisher key. Only fixed GHCR immutable identities may be signed.
"""
import base64
from datetime import datetime, timezone, timedelta
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from verify_publisher_gate import api, verify_candidate, REPO, SHA, RUN, STABLE, DEV

IMAGE = "ghcr.io/sapien3d/kindred-installer"
REF = re.compile(re.escape(IMAGE)+r"@sha256:[a-f0-9]{64}\Z")
ID = re.compile(r"sha256:[a-f0-9]{64}\Z")
FIELDS = {"format","source","version","functional_run","recovery_run","supervisor_run",
          "build_run","build_attempt","installer_ref","installer_id","supervisor_ref","supervisor_id"}
BUILD_PATH = ".github/workflows/trusted-installer-publisher.yml"
BUILD_STEPS = (
    "Require exact current candidate and successful independent gate steps",
    "Build and verify exact candidate without signing credentials",
    "Build and publish exact independent supervisor without signing credentials",
    "Record exact unsigned artifact identities for owner review",
)


def canonical(doc):
    return json.dumps(doc,sort_keys=True,separators=(",",":"),ensure_ascii=True,allow_nan=False).encode("ascii")


def validate_record(raw, expected):
    if not isinstance(raw,str) or len(raw)>4096 or not isinstance(expected,str) or not re.fullmatch("[a-f0-9]{64}",expected):
        raise ValueError("Invalid bounded approval record")
    def unique(pairs):
        d={}
        for k,v in pairs:
            if k in d: raise ValueError("Duplicate field")
            d[k]=v
        return d
    r=json.loads(raw,object_pairs_hook=unique)
    if not isinstance(r,dict) or set(r)!=FIELDS or any(not isinstance(v,str) for v in r.values()):
        raise ValueError("Unexpected approval record fields")
    if hashlib.sha256(canonical(r)).hexdigest()!=expected:
        raise ValueError("Owner-reviewed record digest mismatch")
    if (r["format"]!="kindred-unsigned-build-1" or not SHA.fullmatch(r["source"])
            or not (STABLE.fullmatch(r["version"]) or DEV.fullmatch(r["version"]))
            or not all(RUN.fullmatch(r[k]) and int(r[k])>0 for k in ("functional_run","recovery_run","supervisor_run","build_run","build_attempt"))
            or len({r[k] for k in ("functional_run","recovery_run","supervisor_run","build_run")})!=4):
        raise ValueError("Unexpected source or workflow identity")
    for role in ("installer","supervisor"):
        if not REF.fullmatch(r[role+"_ref"]) or not ID.fullmatch(r[role+"_id"]):
            raise ValueError("Require fixed registry immutable identities")
    if r["installer_ref"]==r["supervisor_ref"] or r["installer_id"]==r["supervisor_id"]:
        raise ValueError("Distinct installer and supervisor required")
    return r


def verify_build(r,get=api):
    run=get("actions/runs/"+r["build_run"])
    if (run.get("id")!=int(r["build_run"]) or run.get("run_attempt")!=int(r["build_attempt"])
            or run.get("status")!="completed" or run.get("conclusion")!="success"
            or run.get("event") not in ("workflow_dispatch", "issue_comment") or run.get("head_branch")!="main"
            or run.get("repository",{}).get("full_name")!=REPO
            or run.get("head_repository",{}).get("full_name")!=REPO
            or run.get("path","").split("@")[0]!=BUILD_PATH
            or not SHA.fullmatch(run.get("head_sha",""))):
        raise ValueError("Private build run did not pass")
    event_request = run.get("event") == "issue_comment"
    if event_request and (not DEV.fullmatch(r["version"]) or run.get("actor", {}).get("login") != "sapien3d"):
        raise ValueError("Require owner development publication request")
    inventory=get("actions/runs/"+r["build_run"]+"/attempts/"+r["build_attempt"]+"/jobs?per_page=100")
    jobs=inventory.get("jobs",[])
    if inventory.get("total_count")!=len(jobs):
        raise ValueError("Incomplete private build inventory")
    matches=[j for j in jobs if j.get("name")=="build"]
    if len(matches)!=1:
        raise ValueError("Missing unique private build job")
    job=matches[0]
    if (job.get("head_sha")!=run["head_sha"] or job.get("run_id")!=run["id"]
            or job.get("status")!="completed" or job.get("conclusion")!="success"):
        raise ValueError("Private build job did not pass")
    required = BUILD_STEPS + (("Parse authorized request without executing comment content", "Restrict comment requests to development channel") if event_request else ())
    for step in required:
        matches=[s for s in job.get("steps",[]) if s.get("name")==step]
        if len(matches)!=1 or matches[0].get("status")!="completed" or matches[0].get("conclusion")!="success":
            raise ValueError("Mandatory private build step did not pass")


def verify_image(record,role,image):
    config=image.get("Config") or {}
    labels=config.get("Labels") or {}
    if (image.get("Id")!=record[role+"_id"] or image.get("Os")!="linux"
            or image.get("Architecture")!="amd64"
            or record[role+"_ref"] not in (image.get("RepoDigests") or [])
            or labels.get("org.opencontainers.image.source")!="https://github.com/"+REPO
            or labels.get("org.opencontainers.image.revision")!=record["source"]
            or labels.get("org.kindred.artifact")!=role):
        raise ValueError("Immutable registry image identity differs from approved record")


def envelopes(record,key,now):
    common=dict(repository=REPO,source_commit=record["source"],version=record["version"],
                issued_at=now.isoformat(),expires_at=(now+timedelta(days=30)).isoformat())
    out={}
    for role in ("installer","supervisor"):
        name="installer" if role=="installer" else "supervisor"
        doc=dict(common,format="kindred-"+name+"-release-1",image_ref=record[role+"_ref"],image_id=record[role+"_id"])
        message=("kindred-"+name+"-release-v1\0").encode("ascii")+canonical(doc)
        signature=key.sign(message)
        key.public_key().verify(signature,message)
        out[role]=dict(document=doc,signature=signature.hex())
    return out


def docker(*args,stdin=None):
    # Do not let subprocesses inherit the source token or signing key.
    env={k:v for k,v in os.environ.items() if k in ("PATH","HOME","TMPDIR","LANG","LC_ALL","DOCKER_CONFIG")}
    result=subprocess.run(["docker",*args],input=stdin,capture_output=True,timeout=240,env=env)
    if result.returncode:
        raise RuntimeError("Fixed registry operation failed")
    if len(result.stdout)>2_000_000:
        raise RuntimeError("Registry metadata exceeds bound")
    return result.stdout


def main():
    e=os.environ
    r=validate_record(e["APPROVED_RECORD"],e["APPROVED_SHA256"])
    # Private source API calls use a separately scoped read-only token. No
    # returned source, job logs, response bodies or token are printed.
    accepted=verify_candidate(r["source"],r["functional_run"],r["recovery_run"],r["supervisor_run"])
    if accepted["version"]!=r["version"]:
        raise ValueError("Approved version differs from current candidate")
    verify_build(r)
    key=Ed25519PrivateKey.from_private_bytes(base64.b64decode(e["RELEASE_KEY"],validate=True))
    public=key.public_key().public_bytes(Encoding.Raw,PublicFormat.Raw)
    if hashlib.sha256(public).hexdigest()!=e["PUBLIC_FINGERPRINT"]:
        raise ValueError("Independent public pin mismatch")
    docker("login","ghcr.io","-u",e["GITHUB_ACTOR"],"--password-stdin",stdin=e["REGISTRY_TOKEN"].encode())
    try:
        for role in ("installer","supervisor"):
            ref=r[role+"_ref"]
            docker("pull","--platform","linux/amd64",ref)
            images=json.loads(docker("image","inspect",ref))
            if len(images)!=1: raise ValueError("Missing unique immutable image")
            verify_image(r,role,images[0])
        signed=envelopes(r,key,datetime.now(timezone.utc))
        # Never checkout private code, execute either image, or publish a
        # public artifact. The only Docker build is a generated data image.
        with tempfile.TemporaryDirectory(prefix="kindred-authority-") as name:
            folder=Path(name)
            (folder/"release.json").write_bytes(canonical(signed["installer"])+b"\n")
            (folder/"Dockerfile").write_text("FROM scratch\nCOPY release.json /release.json\n")
            tag=IMAGE+":authorization-"+r["source"]
            docker("build","-t",tag,name)
            docker("push",tag)
            if accepted["channel"]=="stable":
                docker("tag",tag,IMAGE+":authorization-stable")
                docker("push",IMAGE+":authorization-stable")
        with open(e["GITHUB_STEP_SUMMARY"],"a") as out:
            out.write("## Signed release identities (public metadata only)\n\n")
            out.write("Publisher public key: "+public.hex()+"\n\n")
            out.write("Publisher SHA-256: "+hashlib.sha256(public).hexdigest()+"\n\n")
            out.write("Supervisor signed envelope:\n\n    "+canonical(signed["supervisor"]).decode()+"\n\n")
            out.write("Installer signed envelope:\n\n    "+canonical(signed["installer"]).decode()+"\n")
    finally:
        docker("logout","ghcr.io")


if __name__=="__main__":
    try:
        main()
    except Exception as error:
        # Public logs must not include private API responses, exceptions
        # containing credentials, source contents or command output.
        raise SystemExit("Independent signing refused: "+type(error).__name__) from None
