"""Offline publisher gate tests: no network, credentials or Docker."""
import copy
import unittest
from verify_publisher_gate import GATES, REPO, verify_candidate

CANDIDATE = "a"*40
MAIN = "b"*40


class PublisherGate(unittest.TestCase):
    def fixture(self, stable=False):
        candidate = CANDIDATE
        version = "0.20.0" if stable else "0.20.0-dev1"
        data = {
            "git/ref/heads/release/v0.20.1-integration": dict(ref="refs/heads/release/v0.20.1-integration",object=dict(type="commit",sha="d"*40)),
            "pulls/99": dict(state="closed" if stable else "open",
                head=dict(sha=candidate,repo=dict(full_name=REPO),ref="release/v0.20.0-integration"),
                base=dict(ref="main")),
            "git/ref/heads/main": dict(ref="refs/heads/main",object=dict(sha=candidate if stable else MAIN)),
            "contents/VERSION?ref="+candidate: version,
        }
        if stable:
            data["releases/tags/v"+version] = dict(tag_name="v"+version,draft=False,prerelease=False,published_at="2026-12-02T00:00:00Z")
            data["git/ref/tags/v"+version] = dict(ref="refs/tags/v"+version,object=dict(type="tag",sha="c"*40))
            data["git/tags/"+"c"*40] = dict(object=dict(type="commit",sha=candidate))
        for index,(path,name,steps) in enumerate(GATES,1):
            idx=min(index,3)
            data["actions/runs/"+str(idx)] = dict(id=idx,run_attempt=2,head_sha=candidate,
                status="completed",conclusion="success",event="push" if stable else "pull_request",
                head_repository=dict(full_name=REPO),repository=dict(full_name=REPO),path=path)
            job=dict(name=name,status="completed",conclusion="success",head_sha=candidate,run_id=idx,
                     steps=[dict(name=s,status="completed",conclusion="success") for s in steps])
            inventory=data.setdefault("actions/runs/"+str(idx)+"/attempts/2/jobs?per_page=100",dict(total_count=0,jobs=[]))
            inventory["jobs"].append(job)
            inventory["total_count"]+=1
        return data

    def check(self,data):
        return verify_candidate(CANDIDATE,"1","2","3",get=lambda path,**kw:copy.deepcopy(data[path]))

    def test_development_exact_validated_attempt(self):
        self.assertEqual(self.check(self.fixture())["channel"],"development")

    def test_maintenance_exact_push_and_lease(self):
        data=self.fixture()
        data["pulls/99"]["state"]="closed"
        data["git/ref/heads/release/v0.20.1-integration"]["object"]["sha"]=CANDIDATE
        data["contents/VERSION?ref="+CANDIDATE]="0.20.1-dev1"
        for i in ("1","2","3"):
            data["actions/runs/"+i].update(event="push",head_branch="release/v0.20.1-integration")
            if i!="3":
                data["actions/runs/"+i+"/attempts/2/jobs?per_page=100"]["jobs"][0]["steps"].append(dict(name="Release shared Windows Docker job lease",status="completed",conclusion="success"))
        self.assertEqual(self.check(data)["channel"],"development")
        wrong=copy.deepcopy(data)
        wrong["actions/runs/3"]["head_branch"]="other"
        with self.assertRaises(ValueError):self.check(wrong)
        wrong=copy.deepcopy(data)
        wrong["actions/runs/1/attempts/2/jobs?per_page=100"]["jobs"][0]["steps"][-1]["conclusion"]="skipped"
        with self.assertRaises(ValueError):self.check(wrong)
        wrong=copy.deepcopy(data)
        wrong["contents/VERSION?ref="+CANDIDATE]="0.20.1"
        with self.assertRaises(ValueError):self.check(wrong)

    def test_v0202_requires_exact_current_series_and_all_gates(self):
        data=self.fixture()
        data["pulls/99"]["state"]="closed"
        data["contents/VERSION?ref="+CANDIDATE]="0.20.2-dev1"
        branch="release/v0.20.2-integration"
        data["git/ref/heads/"+branch]=dict(ref="refs/heads/"+branch,object=dict(type="commit",sha=CANDIDATE))
        for i in ("1","2","3"):
            data["actions/runs/"+i].update(event="push",head_branch=branch)
            if i!="3":
                data["actions/runs/"+i+"/attempts/2/jobs?per_page=100"]["jobs"][0]["steps"].append(dict(name="Release shared Windows Docker job lease",status="completed",conclusion="success"))
        self.assertEqual(self.check(data)["version"],"0.20.2-dev1")
        wrong=copy.deepcopy(data);wrong["git/ref/heads/"+branch]["object"]["sha"]=MAIN
        with self.assertRaises(ValueError):self.check(wrong)
        wrong=copy.deepcopy(data);wrong["actions/runs/2"]["head_branch"]="release/v0.20.1-integration"
        with self.assertRaises(ValueError):self.check(wrong)
        wrong=copy.deepcopy(data);wrong["contents/VERSION?ref="+CANDIDATE]="0.20.3-dev1"
        with self.assertRaises(ValueError):self.check(wrong)

    def test_stable_requires_resolved_published_tag(self):
        data=self.fixture(stable=True)
        self.assertEqual(self.check(data)["channel"],"stable")
        data["git/tags/"+"c"*40]["object"]["sha"]=MAIN
        with self.assertRaises(ValueError):self.check(data)

    def test_skipped_step_rejected_even_on_successful_workflow(self):
        data=self.fixture()
        data["actions/runs/2/attempts/2/jobs?per_page=100"]["jobs"][0]["steps"][-1]["conclusion"]="skipped"
        with self.assertRaises(ValueError):self.check(data)

    def test_skipped_job_rejected(self):
        data=self.fixture()
        data["actions/runs/1/attempts/2/jobs?per_page=100"]["jobs"][0]["conclusion"]="skipped"
        with self.assertRaises(ValueError):self.check(data)

    def test_wrong_sha_or_event_or_path_rejected(self):
        for field,value in (("head_sha",MAIN),("event","workflow_dispatch"),("path","other.yml")):
            data=self.fixture()
            data["actions/runs/1"][field]=value
            with self.assertRaises(ValueError):self.check(data)

    def test_stale_head_and_unpublished_release_rejected(self):
        data=self.fixture();data["pulls/99"]["head"]["sha"]=MAIN
        with self.assertRaises(ValueError):self.check(data)
        data=self.fixture(stable=True);data["releases/tags/v0.20.0"]["draft"]=True
        with self.assertRaises(ValueError):self.check(data)

    def test_signed_handoff_must_pass_on_exact_commit(self):
        data=self.fixture()
        data["actions/runs/3/attempts/2/jobs?per_page=100"]["jobs"][1]["steps"][0]["conclusion"]="skipped"
        with self.assertRaises(ValueError):self.check(data)

    def test_incomplete_job_inventory_rejected(self):
        data=self.fixture()
        data["actions/runs/2/attempts/2/jobs?per_page=100"]["total_count"]=2
        with self.assertRaises(ValueError):self.check(data)


if __name__ == "__main__":
    unittest.main()
