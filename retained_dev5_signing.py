"""Exact retained Dev5 signing adapter; no active signing entry point.

Review reuses the already completed owner policy and immutable registry byte
readback. Only this pair can enter the adapter. The ordinary signer and its
gate set remain unchanged. No private records or identities are printed.
"""
import hashlib
import json
import os
from pathlib import Path
import sys

from retained_admission_review import BLOCKED, require
from retained_final_review import exact_record
from retained_exact_policy import (
    AUTHORITY_REPO, DECISION_PATH, DECISION_SHA256, authority_api, require_run,
)
from verify_publisher_gate import api, REPO

IMAGE = "ghcr.io/sapien3d/kindred-installer"
DECISION = "3f9d9db7d032e5c5b56ee6b45edfb86fa060883b"
POLICY_RESULT = "2a7caac7dc77e3ac5d8e666f1710ef1053dc883a"
POLICY_RESULT_SHA256 = "ad18e789b469d6c0e2a459dd41a7747b10cd36be2afa63253d550c28d53317e8"
DELIVERY_RESULT = "356b8607333fce88788509477b64f1d41ef4f420"
DELIVERY_RESULT_SHA256 = "087d33fd68720002150d0393d755247e664d67adeab2f15b6c2f8642983c3007"
DELIVERY_PATH = ".github/workflows/dev5-local-pair-review.yml"
DELIVERY_BLOB = "fb7d42909b37c0340a22e445a9dc921ab5e1874d"
DELIVERY_SCRIPT = "review-evidence/deliver_dev5_exact_unsigned.py"
DELIVERY_SCRIPT_BLOB = "cfd44fe656d8b47483c3fc48e0aea5e04d893dbf"
POLICY_PATH = ".github/workflows/review-retained-exact-policy.yml"
POLICY_BLOB = "70426ce476c08e59b46d8f3b9aa4e1e1257a1612"
REVIEW_PATH = ".github/workflows/review-retained-dev5-signing.yml"
REVIEW_STEP = "Review exact retained signing inputs without signing credentials"
ROLES = ("installer", "supervisor")
ORIGINAL = {
    "sign_approved.py": "4a24b1f0c10c4e5d9a5717a3e61f96f43713cd9b",
    "verify_publisher_gate.py": "0a99d888ad058347f548ce3481d1e44548ffb109",
    ".github/workflows/sign-release.yml": "71d145f7f5c40a4c90eb85c7a9c89116a4be80c2",
}


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True,
                      allow_nan=False).encode("ascii")


def record_digest(record):
    return hashlib.sha256(canonical(record)).hexdigest()


def prepare(get=api, get_authority=authority_api):
    """Fixed private evidence, actual owner-dispatched jobs and immutable pins."""
    d = exact_record(DECISION_PATH, DECISION, DECISION_SHA256, get)
    p = exact_record("review-evidence/dev5-protected-exact-retained-policy-result.json",
                     POLICY_RESULT, POLICY_RESULT_SHA256, get)
    q = exact_record("review-evidence/dev5-exact-unsigned-ghcr-delivery-result.json",
                     DELIVERY_RESULT, DELIVERY_RESULT_SHA256, get)
    require(d["repository"] == REPO and d["destination"] == "test"
            and d["version"] == "0.20.2-dev5" and d["platform"] == "linux/amd64"
            and d["authorization"] == p["authorization"] == BLOCKED
            and d["owner_decision"]["accepted"] is True
            and d["owner_decision"]["single_owner"] is True
            and d["owner_decision"]["trust_root"] == "owner_controlled_laptop"
            and d["owner_decision"]["independent_builder_integrity_attested"] is False
            and d["reuse_contract"]["allow_generic_gate_bypass"] is False
            and d["reuse_contract"]["require_separate_signing_and_registry_approval"] is True
            and d["reuse_contract"]["require_independently_reviewed_host_storage_and_current_test_restore_before_transition"] is True)
    require(p["decision"] == {"commit": DECISION, "sha256": DECISION_SHA256}
            and p["status"] == "PROTECTED_EXACT_OWNER_POLICY_PREPUBLICATION_EVIDENCE_COMPLETE_NOT_ADMITTED")
    review = p["protected_review"]
    verdict = review["actual_verdict"]
    require(review["actor"] == "sapien3d" and review["event"] == "workflow_dispatch"
            and review["branch"] == "main")
    require(review["all_5_job_steps_passed"] is True and review["cleanup"] == "PASS"
            and verdict["exact_retained_policy_evidence_complete_for_prepublication_review"] is True
            and verdict["edge_24_gate_verified"] is True
            and verdict["original_signer_gate_set_complete"] is False
            and verdict["authorization"] == BLOCKED)
    head, _ = require_run(get_authority, AUTHORITY_REPO, 49780016354, 1, 456238331,
                          "main", POLICY_PATH, POLICY_BLOB, "policy",
                          ("Verify the exact owner trust decision and remaining Edge evidence",), 153360560296)
    require(head == review["head"] and review["run"] == 49780016354
            and review["inputs"]["decision_commit"] == DECISION)
    require(get("git/ref/heads/release/v0.20.2-integration")["object"]["sha"] == d["current_integration_base"])
    require(q["status"] == "EXACT_UNSIGNED_PRIVATE_GHCR_DELIVERY_COMPLETE_IMMUTABLE_READBACK_PASS_NOT_SIGNED_NOT_ADMITTED"
            and q["authority"]["decision_commit"] == DECISION
            and q["authority"]["protected_review_run"] == review["run"]
            and q["authority"]["original_signer_gate_set_complete"] is False
            and q["authorization"] == {"private_unsigned_delivery": True, "immutable_registry_readback": True,
                                       "independent_final_admission": False, "release_signing": False,
                                       "release_publication": False, "nas_transition": False})
    delivery = q["actual_delivery"]
    head, _ = require_run(get, REPO, 49878097545, 1, 454840066,
                          "review/dev5-operational-transition", DELIVERY_PATH, DELIVERY_BLOB,
                          "exact-unsigned-delivery",
                          ("Checkout pinned transport preparation",
                           "Verify owner-confirmed capacity and laptop headroom",
                           "Acquire shared Windows Docker job lease",
                           "Deliver and read back exact unsigned private OCI pair",
                           "Release lease only when engine is idle"), 153706022150)
    require(head == delivery["head"] and delivery["run"] == 49878097545
            and delivery["private_package_verified"] is True
            and delivery["exact_pins_match_R2_policy_all8_digests"] is True
            and delivery["verified_existing_blobs"] == 13 and delivery["uploaded_missing_blobs"] == 11
            and delivery["verified_total_blobs"] == 24 and delivery["verified_total_manifests"] == 6
            and all(delivery[k] == "PASS" for k in ("temporary_archive_cleanup", "lease_release", "checkout_cleanup"))
            and delivery["all_active_steps_success"] is True
            and delivery["retained_supervisor_and_signed_maintenance_jobs_skipped"] is True)
    require(get("contents/" + DELIVERY_SCRIPT + "?ref=" + delivery["script_commit"])["sha"] == DELIVERY_SCRIPT_BLOB)
    inventory = get("actions/runs/49878097545/attempts/1/jobs?per_page=100")
    require(inventory["total_count"] == 3 and
            {j["name"]: j["conclusion"] for j in inventory["jobs"]} ==
            {"exact-unsigned-delivery": "success", "retained-supervisor": "skipped", "signed-maintenance": "skipped"})
    require(len(delivery["exact_readback"]) == 2 and
            {i["role"] for i in delivery["exact_readback"]} == set(ROLES))
    record = {"source": d["source"], "version": d["version"]}
    for item in delivery["exact_readback"]:
        role = item["role"]
        pin = d["images"][role]
        require(item["all_referenced_bytes_verified"] is True and item["platform"] == "linux/amd64"
                and item["publication_scope"] == "private_unsigned_only"
                and item["release_signing"] is False and item["nas_transition"] is False
                and item["index"] == pin["index"] and item["runtime_manifest"] == pin["manifest"]
                and item["config"] == pin["config"] and item["attestation_manifest"] == pin["attestation_manifest"]
                and item["ref"] == IMAGE + "@" + pin["index"])
        record[role + "_ref"] = item["ref"]
        record[role + "_id"] = pin["config"]
    require(record["installer_ref"] != record["supervisor_ref"]
            and record["installer_id"] != record["supervisor_id"])
    old, new = p["preserved"], q["preserved"]
    require(old["total_successes_and_scenarios"] == new["successes"] == 345
            and old["supplemental_observer_checks"] == new["supplementary_compatibility_checks"] == 5
            and old["retained_images"] == new["retained_images"] == 4
            and old["historical_test_archive_sha256"] == new["historical_test_archive_sha256"])
    require(all(get_authority("contents/" + path + "?ref=main")["sha"] == blob
                for path, blob in ORIGINAL.items()))
    return record


def blob(path):
    data = Path(path).read_bytes()
    return hashlib.sha1(("blob %d\0" % len(data)).encode("ascii") + data).hexdigest()


def sign_exact_retained(approval, key, fingerprint, now, get=api, get_authority=authority_api):
    """Future protected entry point ONLY; not called by review or any current workflow.

    The dedicated signing workflow is intentionally not installed until separate
    owner authorization. It must load the existing protected key, never publish
    anything by this adapter, and provide this exact owner dispatch confirmation.
    A Supervisor release signature is not a host replacement approval: the
    existing separately signed immutable host plan is still mandatory.
    """
    from datetime import timezone
    from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
    from sign_approved import envelopes

    e = os.environ
    require(e.get("GITHUB_REPOSITORY") == AUTHORITY_REPO
            and e.get("GITHUB_REF") == "refs/heads/main"
            and e.get("GITHUB_ACTOR") == e.get("GITHUB_TRIGGERING_ACTOR") == "sapien3d"
            and e.get("GITHUB_EVENT_NAME") == "workflow_dispatch"
            and e.get("GITHUB_WORKFLOW_REF") == AUTHORITY_REPO + "/.github/workflows/sign-retained-dev5.yml@refs/heads/main"
            and e.get("GITHUB_RUN_ATTEMPT") == "1")
    run = get_authority("actions/runs/" + str(int(e["GITHUB_RUN_ID"])))
    require(run["actor"]["login"] == run["triggering_actor"]["login"] == "sapien3d"
            and run["head_branch"] == "main" and run["event"] == "workflow_dispatch"
            and run["run_attempt"] == 1 and run["head_sha"] == e["GITHUB_SHA"]
            and run["repository"]["full_name"] == run["head_repository"]["full_name"] == AUTHORITY_REPO
            and run["path"].split("@")[0] == ".github/workflows/sign-retained-dev5.yml")
    record = prepare(get, get_authority)
    require(type(approval) is dict and type(approval.get("review_run")) is int
            and approval["review_run"] > 0)
    require(approval == {"format": "kindred-dev5-exact-retained-signing-approval-1",
                         "destination": "test", "record_sha256": record_digest(record),
                         "review_run": approval["review_run"], "review_attempt": 1,
                         "release_signing": True, "registry_publication": False,
                         "nas_transition": False})
    workflow = get_authority("actions/workflows/review-retained-dev5-signing.yml")
    head, _ = require_run(get_authority, AUTHORITY_REPO, approval["review_run"], 1,
                          workflow["id"], "main", REVIEW_PATH, blob(REVIEW_PATH),
                          "review", (REVIEW_STEP,))
    require(get_authority("contents/retained_dev5_signing.py?ref=" + head)["sha"]
            == blob("retained_dev5_signing.py"))
    require(now.tzinfo == timezone.utc)
    public = key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    require(hashlib.sha256(public).hexdigest() == fingerprint)
    # Existing v1 signatures, format and validity; no registry operations.
    return envelopes(record, key, now)


def main():
    try:
        record = prepare()
        # This is an unsigned commitment, never an authorization or signature.
        print(json.dumps({"exact_retained_signing_inputs_verified": True,
                          "record_sha256": record_digest(record),
                          "destination": "test", "original_signer_unchanged": True,
                          "original_signer_gate_set_complete": False,
                          "registry_byte_readback_reused": True,
                          "supervisor_requires_separate_host_plan_approval": True,
                          "preserved_successes": 345, "retained_images": 4,
                          "authorization": dict(BLOCKED)}, sort_keys=True))
    except Exception:
        print("Exact retained signing integration review refused.", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
