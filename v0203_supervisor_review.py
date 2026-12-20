"""Private review-only adapter for the exact v0.20.3 Supervisor.

The protected authority must supply authenticated private GitHub reads and
immutable registry bytes. No signing, registry mutation or NAS operation.
"""
import hashlib
import json


RECORD_SHA256 = "db06d69577f1c1989d24948b41ea582cc8d6604b62e89a5736600d241e53fbec"
REPO = "sapien3d/kindred"
JOBS = {
    "admission": ("focused", (
        "Verify exact sources and acquire protected shared lease",
        "Run only changed manual admission tests in disposable Linux",
        "Verify cleanup and release own lease")),
    "build": ("supervisor", (
        "Verify frozen source, current branch and local engine before lease",
        "Build exact Supervisor once and retain only verified image locally",
        "Verify protected cleanup and release own lease")),
    "delivery": ("delivery", (
        "Checkout exact private delivery commit",
        "Verify fixed parent, owner-confirmed capacity and laptop headroom",
        "Acquire shared Windows Docker job lease",
        "Deliver and read back exact unsigned private Supervisor OCI graph",
        "Release lease only when engine is idle")),
}


def require(condition, message):
    if not condition:
        raise ValueError(message)


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True,
                      allow_nan=False).encode("ascii")


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def verify_runs(record, get):
    for role, (job_name, steps) in JOBS.items():
        expected = record["evidence"][role]
        run = get(f"actions/runs/{expected['run']}")
        require(run.get("id") == expected["run"]
                and run.get("run_attempt") == expected["attempt"]
                and run.get("head_sha") == expected["head"]
                and run.get("head_branch") == expected["branch"]
                and run.get("path", "").split("@")[0] == expected["path"]
                and run.get("event") == "push"
                and run.get("repository", {}).get("full_name") == REPO
                and run.get("head_repository", {}).get("full_name") == REPO
                and run.get("status") == "completed" and run.get("conclusion") == "success",
                "Workflow identity or result differs")
        listing = get(f"actions/runs/{expected['run']}/attempts/{expected['attempt']}/jobs?per_page=100")
        require(listing.get("total_count") == len(listing.get("jobs", [])) == 1,
                "Unexpected job inventory")
        job = listing["jobs"][0]
        require(job.get("id") == expected["job"] and job.get("name") == job_name
                and job.get("run_id") == expected["run"] and job.get("head_sha") == expected["head"]
                and job.get("runner_name") in ("kindred-windows-ci", "kindred-windows-ci-2")
                and job.get("status") == "completed" and job.get("conclusion") == "success",
                "Qualified laptop job differs")
        for name in steps:
            matches = [step for step in job.get("steps", []) if step.get("name") == name]
            require(len(matches) == 1 and matches[0].get("status") == "completed"
                    and matches[0].get("conclusion") == "success", "Required laptop step did not pass")


def verify_registry(image, read, private_package):
    """Compare direct authenticated registry metadata bytes to the exact record."""
    require(private_package == {"id": 17529795, "visibility": "private",
                                "name": "kindred-installer", "owner": "sapien3d"},
            "Registry package differs")

    def metadata(role):
        digest = image[role]
        raw = read(digest, role == "config")
        require(type(raw) is bytes and 0 < len(raw) <= 4 * 1024 * 1024
                and "sha256:" + sha(raw) == digest, "Registry metadata digest differs")
        value = json.loads(raw)
        require(isinstance(value, dict), "Invalid registry metadata")
        return value, len(raw)

    index, _ = metadata("index")
    runtime, runtime_size = metadata("runtime_manifest")
    config, config_size = metadata("config")
    attestation, attestation_size = metadata("attestation_manifest")
    require(index.get("schemaVersion") == runtime.get("schemaVersion") == attestation.get("schemaVersion") == 2,
            "Unexpected manifest schema")
    entries = index.get("manifests", [])
    require(len(entries) == 2 and {entry["digest"] for entry in entries} ==
            {image["runtime_manifest"], image["attestation_manifest"]}, "Index graph differs")
    by_digest = {entry["digest"]: entry for entry in entries}
    runtime_desc = by_digest[image["runtime_manifest"]]
    attest_desc = by_digest[image["attestation_manifest"]]
    require(runtime_desc.get("platform") == {"architecture": "amd64", "os": "linux"}
            and runtime_desc["size"] == runtime_size and attest_desc["size"] == attestation_size
            and attest_desc.get("annotations", {}).get("vnd.docker.reference.digest") == image["runtime_manifest"],
            "Registry runtime or attestation descriptor differs")
    require(runtime["config"]["digest"] == image["config"] and runtime["config"]["size"] == config_size
            and config["os"] == "linux" and config["architecture"] == "amd64",
            "Registry runtime configuration differs")
    labels = config["config"]["Labels"]
    require(labels.get("org.opencontainers.image.revision") == image["source"]
            and labels.get("org.kindred.source.tree") == image["tree"]
            and labels.get("org.kindred.packaging.sha256") == image["recipe_sha256"]
            and labels.get("org.kindred.artifact") == "supervisor"
            and labels.get("org.kindred.build.run") == "50615166842"
            and labels.get("org.kindred.build.attempt") == "1"
            and labels.get("org.opencontainers.image.source") == "https://github.com/" + REPO,
            "Registry build provenance differs")


def review(record, get, read_registry, private_package):
    require(sha(canonical(record)) == RECORD_SHA256, "Unreviewed private evidence")
    verify_runs(record, get)
    image = record["supervisor"]
    source = get("git/commits/" + image["source"])
    require(source.get("sha") == image["source"]
            and source.get("tree", {}).get("sha") == image["tree"], "Frozen source tree differs")
    ref = get("git/ref/heads/release/v0.20.3-integration")
    require(ref.get("ref") == "refs/heads/release/v0.20.3-integration"
            and ref.get("object", {}).get("sha") == record["application"]["source"],
            "Frozen application branch differs")
    verify_registry(image, read_registry, private_package)
    # The protected publisher would still have to explicitly approve and sign.
    # The host independently binds the operator approval to its actual plan.
    return {"scope": "supervisor-release-review-only",
            "format": "kindred-supervisor-release-1", "repository": REPO,
            "source_commit": image["source"], "version": image["embedded_version"],
            "image_ref": "ghcr.io/sapien3d/kindred-installer@" + image["runtime_manifest"],
            "image_id": image["config"], "signing_authorized": False}
