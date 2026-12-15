"""Exact, read-only reuse decision; never grants release or deployment authority."""
import hashlib
import json
from retained_admission_review import require, BLOCKED, check_run, review_retained
from verify_publisher_gate import api, GATES, verify_run, SHA
from retained_admission_review import HEX64

PATH = "review-evidence/dev5-exact-evidence-reuse.json"
BLOB = "97b8bf9cde32856f89cff8c46ef0acf9c2e0156c"

def tree(ref,get):
    value=get("git/trees/"+ref+"?recursive=1")
    require(value.get("truncated") is False)
    rows=[x for x in value["tree"] if x["type"]!="tree"]
    result={x["path"]:(x["type"],x["mode"],x["sha"]) for x in rows}
    require(len(result)==len(rows))
    return result

def verify_reuse(p,get):
    require(p["authorization"]==BLOCKED and p["status"]=="REVIEW_ONLY_NOT_ADMITTED")
    old,new=(tree(p[k],get) for k in ("historical_source","candidate"))
    changed=sorted(k for k in old.keys()|new.keys() if old.get(k)!=new.get(k))
    require(changed==p["changed_paths"])
    h=p["historical_recovery"]
    require(bool(h["unchanged_blobs"]))
    for path,sha in h["unchanged_blobs"].items():
        require(path in old and old[path]==new.get(path)
                and old[path][0]=="blob" and old[path][2]==sha)
    run,job=check_run(h["run"],h["job"],get)
    require(run["head_sha"]==p["historical_source"] and h["attempt"]==1)
    jobs=get("actions/runs/"+str(h["run"])+"/attempts/1/jobs?per_page=100")
    gate=GATES[1]
    require(job["name"]==gate[1])
    verify_run(run,jobs,p["historical_source"],"push",
               (gate[0],gate[1],gate[2]+("Release shared Windows Docker job lease",)))
    return {"unchanged_engine_files":len(h["unchanged_blobs"]),
            "changed_paths":len(changed),"historical_engine_evidence_preserved":True,
            "full_candidate_gate_satisfied":False,
            "outstanding":p["required_new_scopes"],"authorization":dict(BLOCKED)}

def review(policy_commit,policy_sha256,reuse_commit,reuse_sha256,get=api):
    require(isinstance(reuse_commit,str) and SHA.fullmatch(reuse_commit))
    require(isinstance(reuse_sha256,str) and HEX64.fullmatch(reuse_sha256))
    prior=review_retained(policy_commit,policy_sha256,get)
    raw=get("contents/"+PATH+"?ref="+reuse_commit,raw=True)
    require(isinstance(raw,str) and 0<len(raw)<=32768)
    data=raw.encode("utf-8")
    require(hashlib.sha256(data).hexdigest()==reuse_sha256)
    require(hashlib.sha1(b"blob "+str(len(data)).encode()+b"\0"+data).hexdigest()==BLOB)
    p=json.loads(raw)
    require(p["prior_policy_commit"]==policy_commit and prior["authorization"]==BLOCKED)
    return {"retained":prior,"reuse":verify_reuse(p,get),"authorization":dict(BLOCKED)}
