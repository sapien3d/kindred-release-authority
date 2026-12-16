"""Protected retained-artifact review. This module cannot sign or publish.

Only opaque commitments and fixed API paths are public. Private evidence and
credentials are never emitted. Successful review is not release admission.
"""
import hashlib
import json
import os
import sys

from retained_admission_review import BLOCKED, HEX64, require, read_policy, check_run
from retained_evidence_reuse import review
from verify_publisher_gate import api, SHA, REPO

POLICY_SHA256 = "c838cbfe5cfd88a75c169cfed1aae391e3dd18361a023ec88de3f382c410c44e"
REUSE_SHA256 = "b4caa17bdfaeb2876ee70709d11ca765efe6459f18223a2c159cef674b71e617"
ROLLBACK_SHA256 = "26b97d721d45fd9048e0439a2fae24b061601736bd4ea9f736fce226ae674350"
WORKFLOW_BLOB = "8cbf9ed8546d2922220eb7a625563d5b9de19516"
PATH = ".github/workflows/dev5-local-pair-review.yml"
LOCAL = ("retained-supervisor", (
    "Checkout frozen source",
    "Require laptop headroom and exact local engine",
    "Acquire shared Windows Docker job lease",
    "Verify actual retained Supervisor imports without socket",
    "Run only changed Supervisor boundary regressions on laptop",
    "Verify actual retained Supervisor pair Compose rollback",
    "Release lease only when engine is idle"))
HOSTED = ("signed-maintenance", (
    "Checkout exact frozen Dev5 runtime and fixture",
    "Verify isolated hosted daemon and exact source",
    "Real signed root Compose handoff and rollback on fresh hosted VM",
    "Supervisor signed Compose acceptance and rollback using existing synthetic images",
    "Verify fixture cleanup"))


def exact_record(path, commit, approved_sha256, get):
    require(isinstance(commit,str) and SHA.fullmatch(commit))
    require(isinstance(approved_sha256,str) and HEX64.fullmatch(approved_sha256))
    raw=get("contents/"+path+"?ref="+commit,raw=True)
    require(isinstance(raw,str) and 0<len(raw)<=65536)
    require(hashlib.sha256(raw.encode("utf-8")).hexdigest()==approved_sha256)
    def unique(pairs):
        out={}
        for k,v in pairs:
            require(k not in out)
            out[k]=v
        return out
    return json.loads(raw,object_pairs_hook=unique)


def verify_fixture_job(run_id, attempt, spec, get=api):
    require(type(run_id) is int and run_id>0 and type(attempt) is int and attempt>0)
    run=get("actions/runs/"+str(run_id)+"/attempts/"+str(attempt))
    require(run["id"]==run_id and run["run_attempt"]==attempt
            and run["head_branch"]=="review/dev5-operational-transition"
            and run["actor"]["login"]=="sapien3d"
            and run["repository"]["full_name"]==REPO
            and run["head_repository"]["full_name"]==REPO
            and run["event"]=="workflow_dispatch"
            and run["status"]=="completed" and run["conclusion"] in ("success","failure")
            and run["workflow_id"]==454840066
            and run["path"].split("@")[0]==PATH
            and SHA.fullmatch(run["head_sha"]))
    meta=get("contents/"+PATH+"?ref="+run["head_sha"])
    require(meta["sha"]==WORKFLOW_BLOB)
    jobs=get("actions/runs/"+str(run_id)+"/attempts/"+str(attempt)+"/jobs?per_page=100")
    require(jobs["total_count"]==len(jobs["jobs"]))
    name,steps=spec
    matches=[j for j in jobs["jobs"] if j["name"]==name]
    require(len(matches)==1)
    job=matches[0]
    require(job["run_id"]==run_id and job["head_sha"]==run["head_sha"]
            and job["status"]=="completed" and job["conclusion"]=="success")
    names=[s["name"] for s in job["steps"]]
    require(len(names)==len(set(names)))
    require(all(any(s["name"]==step and s["status"]=="completed"
                    and s["conclusion"]=="success" for s in job["steps"]) for step in steps))
    require(all(s["conclusion"]=="success" for s in job["steps"]))
    return run["head_sha"]


def verify_fixture_run(run_id, local_attempt, hosted_attempt, get=api):
    # Reuse a successful local job if only the hosted job needed a retry.
    # Both jobs must belong to the same immutable manually approved run.
    require(type(local_attempt) is int and type(hosted_attempt) is int
            and 0<local_attempt<=hosted_attempt)
    local=verify_fixture_job(run_id,local_attempt,LOCAL,get)
    hosted=verify_fixture_job(run_id,hosted_attempt,HOSTED,get)
    require(local==hosted)
    return True


def verify_rollback(p,get):
    require(p["authorization"]==BLOCKED and p["status"]=="REVIEW_ONLY_NOT_AUTHORIZED")
    require(p["preserved"]["total"]==209 and p["preserved"]["retained_images"]==4)
    w=p["workflow"]
    require(w["compose"]=="PASS" and w["lease_release"]=="PASS" and w["cleanup"]=="PASS"
            and w["lock_transfer_reused"]["result"]=="PASS"
            and w["lock_transfer_reused"]["repeated"] is False)
    run,job=check_run(w["run"],w["job"],get)
    require(run["head_sha"]==w["head"] and run["workflow_id"]==454840066)
    require(any(s["name"]=="Execute only remaining retained Installer Compose rollback"
                and s["conclusion"]=="success" for s in job["steps"]))
    # The earlier lock-transfer PASS was recorded from a partially failed job.
    # This pinned private record preserves its scope; do not relabel that job.
    return True


def final_review(policy_commit,reuse_commit,qualification_commit,qualification_sha256,get=api):
    prior=review(policy_commit,POLICY_SHA256,reuse_commit,REUSE_SHA256,get)
    policy=read_policy(policy_commit,POLICY_SHA256,get)
    q=exact_record("review-evidence/dev5-final-signed-fixture.json",
                   qualification_commit,qualification_sha256,get)
    require(q["format"]=="kindred-dev5-final-signed-fixture-review-1"
            and q["authorization"]==BLOCKED and q["candidate"]==policy["source"]
            and q["policy_commit"]==policy_commit and q["reuse_commit"]==reuse_commit)
    rollback=exact_record("review-evidence/dev5-retained-rollback-complete.json",
                          q["rollback_record_commit"],ROLLBACK_SHA256,get)
    require(rollback["candidate"]==policy["source"])
    require(verify_rollback(rollback,get))
    require(verify_fixture_run(q["run"],q["local_attempt"],q["hosted_attempt"],get))
    return {"retained_evidence_consistent":prior["retained"]["evidence_consistent"],
            "unchanged_engine_evidence_preserved":prior["reuse"]["historical_engine_evidence_preserved"],
            "installer_rollback_evidence_preserved":True,
            "signed_fixture_workflow_verified":True,
            "original_signer_gate_set_complete":prior["retained"]["existing_gates"]["original_gate_set_complete"],
            "builder_trust":"OWNER_INDEPENDENT_REVIEW_REQUIRED",
            "authorization":dict(BLOCKED)}


def main():
    try:
        result=final_review(os.environ["POLICY_COMMIT"],os.environ["REUSE_COMMIT"],
                            os.environ["QUALIFICATION_COMMIT"],os.environ["QUALIFICATION_SHA256"])
    except Exception:
        print("Protected retained review refused: exact evidence or required gate not established.",file=sys.stderr)
        return 1
    print(json.dumps(result,sort_keys=True))
    return 0


if __name__=="__main__":
    sys.exit(main())
