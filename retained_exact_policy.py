"""One exact retained-pair policy review, not an admission or signing entry point.

The owner accepted the laptop builder trust assumption for this pair only.
A full original signer gate is not asserted. All mutation flags stay false.
The private records are pinned by opaque commitments; never print them.
"""
import json
import os
import sys

from retained_admission_review import BLOCKED, require, read_policy
from retained_final_review import exact_record, POLICY_SHA256
from verify_publisher_gate import api, SHA, REPO
from private_read_diagnostics import checked_read

AUTHORITY_REPO = "sapien3d/kindred-release-authority"
DECISION_PATH = "deploy/private-installer-policy/dev5-retained-r2.json"
DECISION_SHA256 = "4793f7ab25e17d965c00194eae1dc886a8737361fce8b298d360116f20011be3"
REVIEW_PATH = "review-evidence/dev5-protected-retained-review-result.json"
REVIEW_SHA256 = "590b811ec5dcc1f00d78db514e8744af78411a6b0c28e453eb1641a5f88ddebc"
EDGE_PATH = ".github/workflows/dev5-operational-update-review.yml"
EDGE_BLOB = "fdc16e2e1c0b5e7ed23779ae3da3ec97babe80dd"
EDGE_WORKFLOW = 454833550
REVIEW_WORKFLOW = 455873801
REVIEW_WORKFLOW_PATH = ".github/workflows/review-retained-admission.yml"
EDGE_STEPS = (
    "Checkout exact qualification-only fixture correction",
    "Verify laptop free memory before acquiring Docker lease",
    "Acquire shared Windows Docker job lease",
    "Verify exact checked-out commit",
    "Remaining Edge tests only (164 prior passes retained)",
    "Enforce targeted test gates",
    "Clean up only this run's interrupted browser containers",
    "Remove only this run's browser image",
    "Report that no deployment was performed",
    "Release shared Windows Docker job lease",
)
REVIEW_STEPS = ("Review immutable private evidence without signing credentials",)


def authority_api(path, *, raw=False):
    # Fixed public authority repository; private evidence is read via api().
    args = ["gh", "api", "repos/" + AUTHORITY_REPO + "/" + path]
    if raw:
        args += ["-H", "Accept: application/vnd.github.raw+json"]
    payload = checked_read(args, stage="publisher-gate", text=True)
    require(len(payload) <= 2_000_000)
    return payload if raw else json.loads(payload)


def require_run(get, repo, run_id, attempt, workflow, branch, path, blob, job_name, steps, job_id=None):
    require(type(run_id) is int and run_id > 0 and type(attempt) is int and attempt == 1)
    run = get("actions/runs/" + str(run_id) + "/attempts/" + str(attempt))
    require(run["id"] == run_id and run["run_attempt"] == attempt
            and run["workflow_id"] == workflow and run["event"] == "workflow_dispatch"
            and run["actor"]["login"] == "sapien3d"
            and run["repository"]["full_name"] == repo
            and run["head_repository"]["full_name"] == repo
            and run["head_branch"] == branch
            and run["path"].split("@")[0] == path
            and run["status"] == "completed" and run["conclusion"] == "success"
            and SHA.fullmatch(run["head_sha"]))
    require(get("contents/" + path + "?ref=" + run["head_sha"])["sha"] == blob)
    jobs = get("actions/runs/" + str(run_id) + "/attempts/" + str(attempt) + "/jobs?per_page=100")
    require(jobs["total_count"] == len(jobs["jobs"]))
    selected = [j for j in jobs["jobs"] if j["name"] == job_name]
    require(len(selected) == 1)
    job = selected[0]
    require((job_id is None or job["id"] == job_id)
            and job["run_id"] == run_id and job["head_sha"] == run["head_sha"]
            and job["status"] == "completed" and job["conclusion"] == "success")
    names = [s["name"] for s in job["steps"]]
    require(len(names) == len(set(names)) and all(step in names for step in steps))
    require(all(s["status"] == "completed" and s["conclusion"] == "success" for s in job["steps"]))
    return run["head_sha"], job["id"]


def verify_owner_policy(decision_commit, get=api, get_authority=authority_api):
    d = exact_record(DECISION_PATH, decision_commit, DECISION_SHA256, get)
    require(d["format"] == "kindred-dev5-exact-retained-policy-r2" and d["revision"] == 2
            and d["status"] == "OWNER_TRUST_ACCEPTED_EVIDENCE_POLICY_STAGED_NOT_ADMITTED"
            and d["repository"] == REPO and d["destination"] == "test"
            and d["authorization"] == BLOCKED and not d["reuse_contract"]["allow_generic_gate_bypass"])
    p = read_policy(d["original_policy_commit"], POLICY_SHA256, get)
    require(all(d[key] == p[key] for key in ("repository", "destination", "platform", "version", "source", "tree", "images", "common_resolved_base")))
    trust = d["owner_decision"]
    require(trust["accepted"] is True and trust["single_owner"] is True
            and trust["trust_root"] == "owner_controlled_laptop"
            and trust["independent_builder_integrity_attested"] is False
            and trust["edge_disposable_dependency_build_if_no_approved_cache"] is True
            and trust["edge_build_limit"] == 1 and trust["edge_only_cases"] == 24
            and all(trust[k] is False for k in ("retained_rebuild", "additional_spending", "release_signing", "publication", "nas_transition")))
    prev = exact_record(REVIEW_PATH, d["review_result_commit"], REVIEW_SHA256, get)
    require(prev["candidate"] == d["source"] and prev["tree"] == d["tree"] and prev["authorization"] == BLOCKED
            and prev["previous_qualification_commit"] == d["qualification_commit"]
            and prev["qualification_sha256"] == d["qualification_sha256"]
            and prev["policy_commit"] == d["original_policy_commit"]
            and prev["reuse_commit"] == d["reuse_commit"]
            and prev["rollback_record_commit"] == d["rollback_record_commit"]
            and prev["preserved"] == d["preserved"]
            and prev["protected_review"] == d["protected_review"])
    receipt = d["protected_review"]
    verdict = receipt["review_result"]
    require(receipt["repository"] == AUTHORITY_REPO and receipt["workflow_id"] == REVIEW_WORKFLOW
            and receipt["conclusion"] == "success" and receipt["owner_dispatch"] is True
            and receipt["cleanup"] == "PASS" and verdict["authorization"] == BLOCKED
            and verdict["builder_trust"] == "OWNER_INDEPENDENT_REVIEW_REQUIRED"
            and verdict["original_signer_gate_set_complete"] is False
            and all(verdict[k] is True for k in ("retained_evidence_consistent", "unchanged_engine_evidence_preserved",
                                                  "installer_rollback_evidence_preserved", "signed_fixture_workflow_verified")))
    head, _ = require_run(get_authority, AUTHORITY_REPO, receipt["run"], receipt["attempt"],
                          REVIEW_WORKFLOW, "main", REVIEW_WORKFLOW_PATH, receipt["workflow_blob"],
                          "review", REVIEW_STEPS, receipt["job"])
    require(head == receipt["head"])
    base = get("git/ref/heads/release/v0.20.2-integration")
    require(base["ref"] == "refs/heads/release/v0.20.2-integration"
            and base["object"]["type"] == "commit" and base["object"]["sha"] == d["current_integration_base"])
    require(d["edge"]["workflow_id"] == EDGE_WORKFLOW and d["edge"]["workflow_blob"] == EDGE_BLOB
            and d["edge"]["workflow_path"] == EDGE_PATH and d["edge"]["only_previously_unexecuted_cases"] == 24)
    return d


def check_exact_policy(decision_commit, edge_run, edge_attempt, get=api, get_authority=authority_api):
    d = verify_owner_policy(decision_commit, get, get_authority)
    # Pinned workflow includes the exact 24-pass summary assertion, no skips,
    # one optional disposable build and the independent final enforce step.
    require_run(get, REPO, edge_run, edge_attempt, EDGE_WORKFLOW,
                "review/dev5-operational-transition", EDGE_PATH, EDGE_BLOB,
                "Remaining Edge qualification (backend and Chromium evidence retained)", EDGE_STEPS)
    return {"owner_builder_trust_accepted_for_exact_pair": True,
            "protected_review_reused": True,
            "edge_24_gate_verified": True,
            "exact_retained_policy_evidence_complete_for_prepublication_review": True,
            "original_signer_gate_set_complete": False,
            "registry_readback_pending": True,
            "live_host_storage_and_current_test_restore_pending": True,
            "authorization": dict(BLOCKED)}


def main():
    try:
        # Keep the protected review read-only, with no release or registry credentials.
        result = check_exact_policy(os.environ["DECISION_COMMIT"],
                                    int(os.environ["EDGE_RUN"]), int(os.environ["EDGE_ATTEMPT"]))
    except Exception:
        print("Exact retained policy review refused: required evidence not established.", file=sys.stderr)
        return 1
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
