"""Review-only manual Test application approval; no publishing entrypoint.

Use only independently fetched private repository metadata and an owner-reviewed
record. No release-authority key, candidate execution or Stable policy changes.
The existing worker must verify the downloaded source against the pinned Git
tree before building; the protected cutover/recovery prerequisites still apply.
"""
from datetime import datetime, timedelta, timezone
import hashlib
import json
import re
from urllib.parse import quote

from verify_publisher_gate import api, REPO, SHA
from sign_approved import canonical

DOMAIN = b"kindred-application-development-manual-v1\x00"
VERSION = re.compile(r"0\.20\.(0|1|2|3)-dev([1-9][0-9]{0,8})\Z")
FIELDS = {"format", "source", "version", "baseline_commit", "baseline_version",
          "qualification", "destination"}

def read_record(raw, expected):
    if not isinstance(raw, str) or len(raw) > 2048 or not isinstance(expected, str) or not re.fullmatch(r"[a-f0-9]{64}", expected):
        raise ValueError("Invalid reviewed record")
    def unique(pairs):
        result = {}
        for k, v in pairs:
            if k in result:
                raise ValueError("Duplicate approval field")
            result[k] = v
        return result
    record = json.loads(raw, object_pairs_hook=unique)
    if not isinstance(record, dict) or set(record) != FIELDS or any(not isinstance(v, str) for v in record.values()):
        raise ValueError("Unexpected approval fields")
    if hashlib.sha256(canonical(record)).hexdigest() != expected:
        raise ValueError("Reviewed record checksum differs")
    v, b = VERSION.fullmatch(record["version"]), VERSION.fullmatch(record["baseline_version"])
    if (record["format"] != "kindred-manual-development-approval-1" or record["destination"] != "test"
            or not SHA.fullmatch(record["source"]) or not SHA.fullmatch(record["baseline_commit"])
            or record["source"] == record["baseline_commit"] or not v or not b
            or tuple(map(int, v.groups())) <= tuple(map(int, b.groups()))
            or record["qualification"] not in ("not_run", "incomplete", "failed")):
        raise ValueError("Require newer exact owner-reviewed manual Test application")
    return record

def publication(record, *, get=api, now=None):
    """Read published prerelease and resolve the exact tag; never run source."""
    now = now or datetime.now(timezone.utc)
    tag = "v" + record["version"]
    source = record["source"]
    if get("contents/VERSION?ref=" + source, raw=True).strip() != record["version"]:
        raise ValueError("Candidate VERSION differs")
    if get("contents/VERSION?ref=" + record["baseline_commit"], raw=True).strip() != record["baseline_version"]:
        raise ValueError("Baseline VERSION differs")
    release = get("releases/tags/" + quote(tag, safe=""))
    if (release.get("tag_name") != tag or release.get("draft") is not False
            or release.get("prerelease") is not True or release.get("immutable") is not True):
        raise ValueError("Require immutable published Development prerelease")
    ref = get("git/ref/tags/" + quote(tag, safe=""))
    if ref.get("ref") != "refs/tags/" + tag:
        raise ValueError("Unexpected tag")
    obj = ref["object"]
    for _ in range(4):
        sha = obj.get("sha", "")
        if not SHA.fullmatch(sha):
            raise ValueError("Invalid tag SHA")
        if obj.get("type") == "commit":
            if sha != source:
                raise ValueError("Tag does not match reviewed source")
            break
        if obj.get("type") != "tag":
            raise ValueError("Unsupported tag object")
        obj = get("git/tags/" + sha)["object"]
    else:
        raise ValueError("Unresolved tag")
    raw = release.get("published_at")
    if not isinstance(raw, str) or len(raw) > 40:
        raise ValueError("Invalid publication time")
    stamp = datetime.fromisoformat(raw.replace("Z", "+00:00"))
    if stamp.tzinfo is None or stamp > now:
        raise ValueError("Publication time unavailable or future")
    return stamp.astimezone(timezone.utc).isoformat()

def prepare_document(raw, expected, *, get=api, now=None):
    """Prepare unsigned document for independent review; never sign or push."""
    now = now or datetime.now(timezone.utc)
    if now.tzinfo is None:
        raise ValueError("Require timezone-aware clock")
    record = read_record(raw, expected)
    published = publication(record, get=get, now=now)
    return dict(format="kindred-application-development-manual-1", repository=REPO,
                channel="development", destination="test", commit=record["source"],
                tag="v"+record["version"], baseline=dict(version=record["baseline_version"],
                commit=record["baseline_commit"]), qualification=record["qualification"],
                published_at=published, issued_at=now.isoformat(),
                expires_at=(now+timedelta(hours=12)).isoformat())
