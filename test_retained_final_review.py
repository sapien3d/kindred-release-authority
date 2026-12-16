"""Only newly added protected review fixture/record checks."""
import hashlib
import unittest
from copy import deepcopy
from retained_final_review import (
    PATH, WORKFLOW_BLOB, LOCAL, HOSTED, exact_record, verify_fixture_run,
)
from verify_publisher_gate import REPO

HEAD="a"*40
RUN=123
def fixture():
    docs={"contents/"+PATH+"?ref="+HEAD:{"sha":WORKFLOW_BLOB}}
    for attempt in (1,2):
        run=dict(id=RUN,run_attempt=attempt,head_branch="review/dev5-operational-transition",
                 actor={"login":"sapien3d"},repository={"full_name":REPO},
                 head_repository={"full_name":REPO},event="workflow_dispatch",
                 status="completed",conclusion="success",workflow_id=454840066,path=PATH,head_sha=HEAD)
        docs["actions/runs/123/attempts/"+str(attempt)]=run
        jobs=[dict(name=name,run_id=RUN,head_sha=HEAD,status="completed",conclusion="success",
                   steps=[dict(name=s,status="completed",conclusion="success") for s in steps])
              for name,steps in (LOCAL,HOSTED)]
        docs["actions/runs/123/attempts/"+str(attempt)+"/jobs?per_page=100"]={"total_count":2,"jobs":jobs}
    return docs

class FinalReviewTests(unittest.TestCase):
    def setUp(self):
        self.docs=fixture()
    def get(self,path,**kw):
        return self.docs[path]
    def test_exact_both_jobs(self):
        self.assertTrue(verify_fixture_run(RUN,1,1,self.get))
    def test_preserve_local_when_hosted_retried(self):
        self.docs["actions/runs/123/attempts/1"]["conclusion"]="failure"
        self.docs["actions/runs/123/attempts/1/jobs?per_page=100"]["jobs"][1]["conclusion"]="failure"
        second=self.docs["actions/runs/123/attempts/2/jobs?per_page=100"]
        second["jobs"]=second["jobs"][1:]
        second["total_count"]=1
        self.assertTrue(verify_fixture_run(RUN,1,2,self.get))
    def test_wrong_workflow_blob(self):
        self.docs["contents/"+PATH+"?ref="+HEAD]["sha"]="b"*40
        with self.assertRaises(ValueError): verify_fixture_run(RUN,1,1,self.get)
    def test_skipped_required_step(self):
        self.docs["actions/runs/123/attempts/1/jobs?per_page=100"]["jobs"][1]["steps"][1]["conclusion"]="skipped"
        with self.assertRaises(ValueError): verify_fixture_run(RUN,1,1,self.get)
    def test_missing_retained_supervisor_rollback(self):
        job=self.docs["actions/runs/123/attempts/1/jobs?per_page=100"]["jobs"][0]
        job["steps"]=[s for s in job["steps"] if s["name"]!="Verify actual retained Supervisor pair Compose rollback"]
        with self.assertRaises(ValueError): verify_fixture_run(RUN,1,1,self.get)
    def test_wrong_actor(self):
        self.docs["actions/runs/123/attempts/1"]["actor"]["login"]="other"
        with self.assertRaises(ValueError): verify_fixture_run(RUN,1,1,self.get)
    def test_duplicate_job(self):
        jobs=self.docs["actions/runs/123/attempts/1/jobs?per_page=100"]
        jobs["jobs"].append(deepcopy(jobs["jobs"][0]))
        jobs["total_count"]=3
        with self.assertRaises(ValueError): verify_fixture_run(RUN,1,1,self.get)
    def test_exact_record_rejects_duplicate_and_bad_hash(self):
        raw='{"x":1,"x":2}'
        self.docs["contents/test.json?ref="+HEAD]=raw
        with self.assertRaises(ValueError):
            exact_record("test.json",HEAD,hashlib.sha256(raw.encode()).hexdigest(),self.get)
        with self.assertRaises(ValueError):
            exact_record("test.json",HEAD,"0"*64,self.get)
    def test_wrong_attempt_order(self):
        with self.assertRaises(ValueError): verify_fixture_run(RUN,2,1,self.get)

if __name__=="__main__":
    unittest.main()
