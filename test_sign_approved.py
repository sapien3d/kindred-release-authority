import hashlib
import json
from datetime import datetime,timezone
import unittest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from sign_approved import IMAGE, BUILD_STEPS, canonical, validate_record, verify_build, verify_image, envelopes

def record():
    return dict(format="kindred-unsigned-build-1",source="a"*40,version="0.20.0-dev1",
        functional_run="1",recovery_run="2",supervisor_run="3",build_run="4",build_attempt="1",
        installer_ref=IMAGE+"@sha256:"+"b"*64,installer_id="sha256:"+"c"*64,
        supervisor_ref=IMAGE+"@sha256:"+"d"*64,supervisor_id="sha256:"+"e"*64)

def parse(r):
    raw=canonical(r);return validate_record(raw.decode(),hashlib.sha256(raw).hexdigest())

class Authority(unittest.TestCase):
    def test_exact_record(self):
        r=record();self.assertEqual(parse(r),r)
        with self.assertRaises(ValueError):validate_record(canonical(r).decode(),"0"*64)
    def test_invalid_ref_duplicate_run_and_role(self):
        for k,v in (("installer_ref","evil.invalid@sha256:"+"a"*64),("build_run","1"),
                    ("supervisor_id",record()["installer_id"]),("version","0.20.0-beta")):
            r=record();r[k]=v
            with self.assertRaises(ValueError):parse(r)
    def test_duplicate_key(self):
        raw=canonical(record()).decode().replace('"build_run":"4"','"build_run":"4","build_run":"4"')
        with self.assertRaises(ValueError):validate_record(raw,hashlib.sha256(raw.encode()).hexdigest())
    def test_build_gate_requires_actual_steps(self):
        r=record(); repo={"full_name":"sapien3d/kindred"}
        run=dict(id=4,run_attempt=1,status="completed",conclusion="success",event="workflow_dispatch",head_branch="main",
                 repository=repo,head_repository=repo,path=".github/workflows/trusted-installer-publisher.yml",head_sha="f"*40)
        job=dict(name="build",head_sha="f"*40,run_id=4,status="completed",conclusion="success",
                 steps=[dict(name=s,status="completed",conclusion="success") for s in BUILD_STEPS])
        get=lambda p: run if p=="actions/runs/4" else dict(total_count=1,jobs=[job])
        verify_build(r,get)
        job["steps"][-1]["conclusion"]="skipped"
        with self.assertRaises(ValueError):verify_build(r,get)
    def test_owner_event_build_requires_development_and_actual_request_steps(self):
        r=record(); repo={"full_name":"sapien3d/kindred"}
        run=dict(id=4,run_attempt=1,status="completed",conclusion="success",event="issue_comment",head_branch="main",
                 repository=repo,head_repository=repo,path=".github/workflows/trusted-installer-publisher.yml",
                 head_sha="f"*40,actor={"login":"sapien3d"})
        steps=BUILD_STEPS+("Parse authorized request without executing comment content",
                           "Restrict comment requests to development channel")
        job=dict(name="build",head_sha="f"*40,run_id=4,status="completed",conclusion="success",
                 steps=[dict(name=s,status="completed",conclusion="success") for s in steps])
        get=lambda p: run if p=="actions/runs/4" else dict(total_count=1,jobs=[job])
        verify_build(r,get)
        for version in ("0.20.0", "0.20.0-beta"):
            with self.assertRaises(ValueError):verify_build(dict(r,version=version),get)
        run["actor"]={"login":"untrusted"}
        with self.assertRaises(ValueError):verify_build(r,get)
        run["actor"]={"login":"sapien3d"}
        job["steps"][-1]["conclusion"]="skipped"
        with self.assertRaises(ValueError):verify_build(r,get)

    def test_exact_image_and_distinct_signature_domains(self):
        r=record(); role="installer"
        image=dict(Id=r["installer_id"],Os="linux",Architecture="amd64",RepoDigests=[r["installer_ref"]],
          Config=dict(Labels={"org.opencontainers.image.source":"https://github.com/sapien3d/kindred",
               "org.opencontainers.image.revision":r["source"],"org.kindred.artifact":role}))
        verify_image(r,role,image)
        image["Id"]="sha256:"+"0"*64
        with self.assertRaises(ValueError):verify_image(r,role,image)
        key=Ed25519PrivateKey.generate()
        result=envelopes(r,key,datetime.now(timezone.utc))
        for role in ("installer","supervisor"):
            signed=result[role]
            key.public_key().verify(bytes.fromhex(signed["signature"]),("kindred-"+role+"-release-v1\0").encode()+canonical(signed["document"]))
            self.assertEqual(signed["document"]["image_ref"],r[role+"_ref"])
