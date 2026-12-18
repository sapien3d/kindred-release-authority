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


# Narrow v0.20.2 retained-artifact policy. No other version or packaging
# recipe can enter this path; the legacy publisher gate remains unchanged.
RETAINED_FIXED = {"format":"kindred-retained-stable-build-1","source":"73a057ac29a52dd79113e06356929ebd32f588ec","version":"0.20.2","functional_run":"50247008127","recovery_run":"50247008091","supervisor_run":"50247008112","installer_build_run":"50257658335","installer_build_attempt":"1","installer_ref":"ghcr.io/sapien3d/kindred-installer@sha256:5727b5f81241f9adbf29c299d0315da0bde67bdb3a2bca1ae97590c39f5a3730","installer_id":"sha256:6c461da041cb44008924df1ef11830f93a3382b19c569e8c938358997ae6e037","packaging_sha256":"6bd66d192ed1efa889479f3d0ee995a5415cb70a3fae0d91da6b3a1145146a65","packaging_source":"ee4bddb6f46fee8513041de3616078996309b9a9"}
RETAINED_BRANCH = "review/v0202-stable-retained-packaging"
RETAINED_WORKFLOW_BLOB = "810b7760dac91436ab9314671246431c65dc0e82"
RETAINED_STEPS = (
    "Checkout frozen Stable source",
    "Admit exact Stable qualification and immutable release",
    "Verify retained Installer without rebuilding or executing it",
    "Derive and verify exact security-only packaging recipe",
    "Build and verify only corrected Supervisor",
    "Record retained Stable pair and separate packaging provenance",
    "Remove registry authentication",
)


def validate_retained_record(raw, expected):
    if not isinstance(raw, str) or len(raw)>4096 or not isinstance(expected,str) or not re.fullmatch("[a-f0-9]{64}",expected):
        raise ValueError("Invalid bounded retained approval")
    def unique(pairs):
        d={}
        for k,v in pairs:
            if k in d: raise ValueError("Duplicate field")
            d[k]=v
        return d
    r=json.loads(raw,object_pairs_hook=unique)
    fields=set(RETAINED_FIXED)|{"build_run","build_attempt","supervisor_ref","supervisor_id"}
    if (not isinstance(r,dict) or set(r)!=fields or any(not isinstance(v,str) for v in r.values())
            or any(r[k]!=v for k,v in RETAINED_FIXED.items())
            or hashlib.sha256(canonical(r)).hexdigest()!=expected
            or not RUN.fullmatch(r["build_run"]) or int(r["build_run"])<1
            or r["build_attempt"]!="1"
            or r["build_run"] in {r[k] for k in ("functional_run","recovery_run","supervisor_run","installer_build_run")}
            or not REF.fullmatch(r["supervisor_ref"]) or not ID.fullmatch(r["supervisor_id"])
            or r["supervisor_ref"]==r["installer_ref"] or r["supervisor_id"]==r["installer_id"]):
        raise ValueError("Retained approval identity differs")
    return r


def retained_run(get, run_id, attempt, head, branch, conclusion, job_name, steps, job_id=None):
    run=get("actions/runs/"+run_id)
    if (run.get("id")!=int(run_id) or run.get("run_attempt")!=int(attempt)
            or run.get("status")!="completed" or run.get("conclusion")!=conclusion
            or run.get("event")!="workflow_dispatch" or run.get("head_branch")!=branch
            or run.get("head_sha")!=head or run.get("actor",{}).get("login")!="sapien3d"
            or run.get("repository",{}).get("full_name")!=REPO
            or run.get("head_repository",{}).get("full_name")!=REPO
            or run.get("path","").split("@")[0]!=BUILD_PATH):
        raise ValueError("Retained build identity differs")
    inventory=get("actions/runs/"+run_id+"/attempts/"+attempt+"/jobs?per_page=100")
    jobs=inventory.get("jobs",[])
    matches=[j for j in jobs if j.get("name")==job_name]
    if inventory.get("total_count")!=len(jobs) or len(matches)!=1:
        raise ValueError("Incomplete retained build inventory")
    job=matches[0]
    if (job.get("head_sha")!=head or job.get("run_id")!=int(run_id)
            or job.get("status")!="completed" or job.get("conclusion")!=conclusion
            or (job_id is not None and job.get("id")!=job_id)):
        raise ValueError("Retained build job differs")
    for name, result in steps:
        matched=[s for s in job.get("steps",[]) if s.get("name")==name]
        if len(matched)!=1 or matched[0].get("status")!="completed" or matched[0].get("conclusion")!=result:
            raise ValueError("Retained build step differs")


def verify_retained_build(r,get=api):
    if get("releases/tags/v0.20.2").get("immutable") is not True:
        raise ValueError("Require immutable Stable release")
    if get("contents/"+BUILD_PATH+"?ref="+r["packaging_source"]).get("sha")!=RETAINED_WORKFLOW_BLOB:
        raise ValueError("Packaging workflow differs from reviewed exact blob")
    raw=get("contents/Dockerfile.supervisor?ref="+r["source"],raw=True).encode("utf-8")
    old=b"sqlite-libs=3.49.2-r1"
    if raw.count(old)!=1 or hashlib.sha256(raw.replace(old,b"sqlite-libs=3.49.2-r2")).hexdigest()!=r["packaging_sha256"]:
        raise ValueError("Packaging recipe differs from security-only correction")
    old_steps=(
        ("Parse authorized request without executing comment content","success"),
        (BUILD_STEPS[0],"success"),(BUILD_STEPS[1],"success"),
        (BUILD_STEPS[2],"failure"),(BUILD_STEPS[3],"skipped"),
    )
    retained_run(get,r["installer_build_run"],r["installer_build_attempt"],r["source"],"main","failure","build",old_steps,155008199440)
    retained_run(get,r["build_run"],r["build_attempt"],r["packaging_source"],RETAINED_BRANCH,"success","retained-stable-supervisor",tuple((s,"success") for s in RETAINED_STEPS))


def verify_retained_image(r,role,image):
    verify_image(r,role,image)
    if role=="supervisor":
        labels=image["Config"]["Labels"]
        for k,v in {"org.kindred.packaging.revision":r["packaging_source"],
                    "org.kindred.packaging.sha256":r["packaging_sha256"],
                    "org.kindred.build.run":r["build_run"],
                    "org.kindred.build.attempt":r["build_attempt"]}.items():
            if labels.get(k)!=v:
                raise ValueError("Supervisor packaging provenance differs")


def retained_provenance(r,key,signed):
    doc=dict(format="kindred-retained-stable-packaging-provenance-1",record=r,
             installer_envelope_sha256=hashlib.sha256(canonical(signed["installer"])).hexdigest(),
             supervisor_envelope_sha256=hashlib.sha256(canonical(signed["supervisor"])).hexdigest(),
             dependency_correction="sqlite-libs=3.49.2-r2")
    message=b"kindred-retained-stable-packaging-provenance-v1\0"+canonical(doc)
    sig=key.sign(message)
    key.public_key().verify(sig,message)
    return dict(document=doc,signature=sig.hex())


def main():
    e=os.environ
    raw=e["APPROVED_RECORD"]
    retained=(len(raw)<=4096 and isinstance(json.loads(raw),dict)
              and json.loads(raw).get("format")=="kindred-retained-stable-build-1")
    if retained and (e.get("EVENT_NAME")!="workflow_dispatch" or e.get("GITHUB_ACTOR")!="sapien3d"
                     or e.get("GITHUB_TRIGGERING_ACTOR")!="sapien3d"):
        raise ValueError("Retained Stable route requires explicit owner dispatch")
    r=(validate_retained_record if retained else validate_record)(raw,e["APPROVED_SHA256"])
    # Private source API calls use a separately scoped read-only token. No
    # returned source, job logs, response bodies or token are printed.
    accepted=verify_candidate(r["source"],r["functional_run"],r["recovery_run"],r["supervisor_run"])
    if accepted["version"]!=r["version"]:
        raise ValueError("Approved version differs from current candidate")
    if retained:
        if accepted["channel"]!="stable": raise ValueError("Require Stable channel")
        verify_retained_build(r)
    else:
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
            (verify_retained_image if retained else verify_image)(r,role,images[0])
        signed=envelopes(r,key,datetime.now(timezone.utc))
        # Never checkout private code, execute either image, or publish a
        # public artifact. The only Docker build is a generated data image.
        with tempfile.TemporaryDirectory(prefix="kindred-authority-") as name:
            folder=Path(name)
            (folder/"release.json").write_bytes(canonical(signed["installer"])+b"\n")
            recipe="FROM scratch\nCOPY release.json /release.json\n"
            if retained:
                provenance=retained_provenance(r,key,signed)
                (folder/"packaging-provenance.json").write_bytes(canonical(provenance)+b"\n")
                recipe+="COPY packaging-provenance.json /packaging-provenance.json\n"
            (folder/"Dockerfile").write_text(recipe)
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
            if retained:
                out.write("Signed retained packaging provenance:\n\n    "+canonical(provenance).decode()+"\n")
    finally:
        docker("logout","ghcr.io")


if __name__=="__main__":
    try:
        main()
    except Exception as error:
        # Public logs must not include private API responses, exceptions
        # containing credentials, source contents or command output.
        raise SystemExit("Independent signing refused: "+type(error).__name__) from None
