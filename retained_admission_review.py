"""Read-only retained maintenance admission reconciliation.

This module deliberately cannot produce a signing input or publish a package.
The owner supplies a private policy commit and SHA-256 through the existing
protected read context. Only an opaque Git blob commitment is public.
No private policy, image identity, run log or credential is printed.
"""
import hashlib
import json
import re
from verify_publisher_gate import api, GATES, verify_run, SHA, REPO

POLICY_PATH = "deploy/private-installer-policy/dev5-retained-r1.json"
POLICY_BLOB = "1b125f7f4231049a51a17e739053a3b1fbfd24c4"
HEX64 = re.compile(r"[a-f0-9]{64}\Z")
IMAGE = re.compile(r"sha256:[a-f0-9]{64}\Z")
ROLES = ("installer", "supervisor")
BLOCKED = {"independent_admission": False, "publication": False,
           "signing": False, "nas_transition": False}


def require(condition):
    if not condition:
        raise ValueError("Retained admission review evidence mismatch")


def read_json(path, ref, get):
    require(isinstance(ref, str) and SHA.fullmatch(ref))
    raw = get("contents/" + path + "?ref=" + ref, raw=True)
    require(isinstance(raw, str) and 0 < len(raw) <= 262144)
    def unique(pairs):
        result = {}
        for key, value in pairs:
            require(key not in result)
            result[key] = value
        return result
    return json.loads(raw, object_pairs_hook=unique)


def read_policy(commit, approved_sha256, get=api):
    require(isinstance(commit, str) and SHA.fullmatch(commit))
    require(isinstance(approved_sha256, str) and HEX64.fullmatch(approved_sha256))
    raw = get("contents/" + POLICY_PATH + "?ref=" + commit, raw=True)
    require(isinstance(raw, str) and 0 < len(raw) <= 32768)
    data = raw.encode("utf-8")
    require(hashlib.sha256(data).hexdigest() == approved_sha256)
    require(hashlib.sha1(b"blob " + str(len(data)).encode("ascii") + b"\0" + data).hexdigest() == POLICY_BLOB)
    p = read_json(POLICY_PATH, commit, get)
    require(p == json.loads(raw))
    require(p["repository"] == REPO and p["status"] == "REVIEW_ONLY_NOT_ADMITTED"
            and p["destination"] == "test" and p["platform"] == "linux/amd64"
            and p["authorization"] == BLOCKED and set(p["images"]) == set(ROLES)
            and SHA.fullmatch(p["source"]) and SHA.fullmatch(p["tree"]))
    require(re.fullmatch(r"0\.20\.2-dev[1-9][0-9]*", p["version"]))
    for role in ROLES:
        require(all(IMAGE.fullmatch(p["images"][role][k])
                    for k in ("index","manifest","config","attestation_manifest")))
    require(all(p["images"]["installer"][k] != p["images"]["supervisor"][k]
                for k in ("index","manifest","config")))
    return p


def check_run(run_id, job_id, get):
    require(type(run_id) is int and type(job_id) is int and run_id > 0 and job_id > 0)
    run = get("actions/runs/" + str(run_id))
    require(run["id"] == run_id and run["status"] == "completed"
            and run["conclusion"] == "success" and run["run_attempt"] == 1
            and run["repository"]["full_name"] == REPO
            and run["head_repository"]["full_name"] == REPO)
    jobs = get("actions/runs/" + str(run_id) + "/attempts/1/jobs?per_page=100")
    require(jobs["total_count"] == len(jobs["jobs"]))
    selected = [j for j in jobs["jobs"] if j["id"] == job_id]
    require(len(selected) == 1)
    job = selected[0]
    require(job["run_id"] == run_id and job["head_sha"] == run["head_sha"]
            and job["status"] == "completed" and job["conclusion"] == "success")
    require(all(s["conclusion"] == "success" for s in job["steps"]))
    return run, job


def check_evidence(p, get):
    ev = p["evidence"]
    record = read_json(ev["private_record_path"], ev["private_record_commit"], get)
    require(all(record[k] == p[k] for k in ("source","tree","version","images","common_resolved_base")))
    require(record["flags"] == {"independent_admission":False,"publication_authorized":False,
                               "signing_authorized":False,"deployment_authorized":False})
    src = get("git/commits/" + p["source"])
    require(src["sha"] == p["source"] and src["tree"]["sha"] == p["tree"])
    require(get("contents/VERSION?ref=" + p["source"], raw=True).strip() == p["version"])
    e = record["evidence"]
    require(e["application_passes"] + e["hold"]["passes"] + e["compatibility"]["passes"]
            == ev["passing_executions"])
    dep = e["dependency"]
    require(dep["resolved_dependencies_readback"] is True)
    pkg = read_json(dep["record_path"], ev["package_inventory_commit"], get)
    slsa = read_json(dep["metadata_run"]["record_path"], ev["slsa_observation_commit"], get)
    require(pkg["identical_observations"] is True and pkg["independent_admission"] is False
            and slsa["independent_admission"] is False)
    require(len(pkg["observations"]) == len(slsa["observations"]) == 2)
    require({x["role"] for x in pkg["observations"]} == {x["role"] for x in slsa["observations"]} == set(ROLES))
    for role in ROLES:
        a = p["images"][role]
        package = next(x for x in pkg["observations"] if x["role"] == role)
        metadata = next(x for x in slsa["observations"] if x["role"] == role)
        for row in (package, metadata):
            require(all(row[k] == p[k] for k in ("source","tree"))
                    and row["index"] == a["index"] and row["manifest"] == a["manifest"]
                    and row["attestation"] == a["attestation_manifest"]
                    and row["independent_admission"] is False)
        require(len(package["installed_apk"]) == dep["package_counts"][role]
                and len(metadata["statements"]) == 1)
        stmt = metadata["statements"][0]
        require(stmt["statement_sha256"] == dep["statement_digests"][role]
                and stmt["subject_manifest"] == a["manifest"]
                and stmt["predicate_type"] == "https://slsa.dev/provenance/v1"
                and stmt["material_count"] == 1 and len(stmt["docker_materials"]) == 1
                and "sha256:" + stmt["docker_materials"][0]["digest"]["sha256"] == p["common_resolved_base"])
    require(e["oci"]["run"] == ev["oci_run"] and slsa["run"] == ev["metadata_run"])
    for item in (e["oci"], e["hold"], e["compatibility"], *dep["runs"], dep["metadata_run"]):
        check_run(item["run"], item["job"], get)
    # Private records and GitHub job metadata are evidence consistency,
    # not proof of an independently trusted builder or complete qualification.
    return True


def existing_gate_status(p, get):
    branch = "release/v0.20.2-integration"
    ref = get("git/ref/heads/" + branch)
    eligible = (ref.get("ref") == "refs/heads/" + branch
                and ref.get("object",{}).get("type") == "commit"
                and ref.get("object",{}).get("sha") == p["source"])
    listing = get("actions/runs?head_sha=" + p["source"] + "&per_page=100")
    require(listing["total_count"] == len(listing["workflow_runs"]))
    results = []
    for path, job_name, steps in GATES:
        passed = set()
        for run in listing["workflow_runs"]:
            if (run.get("head_branch") != branch or run.get("path","").split("@")[0] != path
                    or run.get("conclusion") != "success"):
                continue
            attempt = run.get("run_attempt")
            require(type(attempt) is int and attempt >= 1)
            jobs = get("actions/runs/" + str(run["id"]) + "/attempts/" + str(attempt) + "/jobs?per_page=100")
            required = steps + (("Release shared Windows Docker job lease",)
                                if job_name in (GATES[0][1], GATES[1][1]) else ())
            try:
                verify_run(run,jobs,p["source"],"push",(path,job_name,required))
            except ValueError:
                continue
            passed.add(run["id"])
        results.append(passed)
    joint = results[2] & results[3]
    distinct = any(len({a,b,c}) == 3 for a in results[0] for b in results[1] for c in joint)
    return {"source_eligible":eligible,"functional":bool(results[0]),"recovery":bool(results[1]),
            "supervisor":bool(results[2]),"signed_handoff":bool(results[3]),
            "same_supervisor_run":bool(joint),"original_gate_set_complete":eligible and distinct}


def review_retained(policy_commit, approved_sha256, get=api):
    p = read_policy(policy_commit, approved_sha256, get)
    check_evidence(p,get)
    return {"evidence_consistent":True,"existing_gates":existing_gate_status(p,get),
            "builder_trust":"OWNER_INDEPENDENT_REVIEW_REQUIRED",
            "authorization":dict(BLOCKED)}

# No executable signing path. This return value is not a release record.
