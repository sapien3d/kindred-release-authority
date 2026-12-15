"""Only new retained-admission/reuse boundaries; no credentials or Docker."""
import hashlib
import json
import unittest
from unittest.mock import patch
import retained_admission_review as admission
import retained_evidence_reuse as reuse
from verify_publisher_gate import GATES, REPO

OLD="a"*40
NEW="b"*40
RUN=123
JOB=456

def fixture():
    gate=GATES[1]
    steps=gate[2]+("Release shared Windows Docker job lease",)
    old=[dict(path="engine.py",type="blob",mode="100644",sha="c"*40),
         dict(path="worker.py",type="blob",mode="100644",sha="d"*40)]
    new=[dict(x) for x in old]
    new[1]["sha"]="e"*40
    run=dict(id=RUN,head_sha=OLD,status="completed",conclusion="success",
             run_attempt=1,event="push",path=gate[0],repository={"full_name":REPO},
             head_repository={"full_name":REPO})
    job=dict(id=JOB,run_id=RUN,head_sha=OLD,name=gate[1],status="completed",
             conclusion="success",steps=[dict(name=s,status="completed",conclusion="success") for s in steps])
    docs={"git/trees/"+OLD+"?recursive=1":{"truncated":False,"tree":old},
          "git/trees/"+NEW+"?recursive=1":{"truncated":False,"tree":new},
          "actions/runs/"+str(RUN):run,
          "actions/runs/"+str(RUN)+"/attempts/1/jobs?per_page=100":{"total_count":1,"jobs":[job]}}
    policy=dict(status="REVIEW_ONLY_NOT_ADMITTED",authorization=dict(admission.BLOCKED),
                historical_source=OLD,candidate=NEW,changed_paths=["worker.py"],
                historical_recovery=dict(run=RUN,job=JOB,attempt=1,unchanged_blobs={"engine.py":"c"*40}),
                required_new_scopes=["changed_worker"])
    return policy,docs

class ReuseTests(unittest.TestCase):
    def setUp(self):
        self.p,self.docs=fixture()
    def get(self,path,**kw):
        return self.docs[path]
    def test_exact_reuse_stays_non_authorizing(self):
        out=reuse.verify_reuse(self.p,self.get)
        self.assertEqual(out["unchanged_engine_files"],1)
        self.assertFalse(out["full_candidate_gate_satisfied"])
        self.assertEqual(out["authorization"],admission.BLOCKED)
    def test_changed_engine_refused(self):
        self.docs["git/trees/"+NEW+"?recursive=1"]["tree"][0]["sha"]="f"*40
        self.p["changed_paths"]=["engine.py","worker.py"]
        with self.assertRaises(ValueError): reuse.verify_reuse(self.p,self.get)
    def test_changed_mode_refused(self):
        self.docs["git/trees/"+NEW+"?recursive=1"]["tree"][0]["mode"]="100755"
        self.p["changed_paths"]=["engine.py","worker.py"]
        with self.assertRaises(ValueError): reuse.verify_reuse(self.p,self.get)
    def test_missing_delta_refused(self):
        self.p["changed_paths"]=[]
        with self.assertRaises(ValueError): reuse.verify_reuse(self.p,self.get)
    def test_truncated_tree_refused(self):
        self.docs["git/trees/"+NEW+"?recursive=1"]["truncated"]=True
        with self.assertRaises(ValueError): reuse.verify_reuse(self.p,self.get)
    def test_historical_wrong_source_refused(self):
        self.docs["actions/runs/"+str(RUN)]["head_sha"]=NEW
        with self.assertRaises(ValueError): reuse.verify_reuse(self.p,self.get)
    def test_missing_required_recovery_step_refused(self):
        self.docs["actions/runs/"+str(RUN)+"/attempts/1/jobs?per_page=100"]["jobs"][0]["steps"].pop()
        with self.assertRaises(ValueError): reuse.verify_reuse(self.p,self.get)
    def test_failed_or_skipped_job_refused(self):
        self.docs["actions/runs/"+str(RUN)+"/attempts/1/jobs?per_page=100"]["jobs"][0]["conclusion"]="skipped"
        with self.assertRaises(ValueError): reuse.verify_reuse(self.p,self.get)
    def test_policy_cannot_grant_signing(self):
        self.p["authorization"]["signing"]=True
        with self.assertRaises(ValueError): reuse.verify_reuse(self.p,self.get)
    def test_record_digest_and_ref_required(self):
        with self.assertRaises(ValueError): reuse.review(OLD,"f"*64,"../main","a"*64,get=self.get)
        with self.assertRaises(ValueError): reuse.review(OLD,"f"*64,NEW,"bad",get=self.get)
    def test_policy_digest_mismatch_refused(self):
        with self.assertRaises(ValueError):
            admission.read_policy(OLD,"0"*64,lambda *a,**kw:"{}")
    def test_duplicate_private_json_refused(self):
        with self.assertRaises(ValueError):
            admission.read_json("fictional.json",OLD,lambda *a,**kw:'{"x":1,"x":2}')
    def test_policy_blob_binding(self):
        raw="{}"
        checksum=hashlib.sha256(raw.encode()).hexdigest()
        with self.assertRaises(ValueError): admission.read_policy(OLD,checksum,lambda *a,**kw:raw)

if __name__=="__main__":
    unittest.main()
