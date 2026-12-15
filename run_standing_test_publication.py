"""Protected standing publication and renewal entrypoint (disabled by default)."""
import json
import os
import re
import subprocess
from datetime import datetime, timezone

from sign_approved import canonical
from sign_application_owner_request import fetch
from verify_publisher_gate import api, REPO
from standing_test_publication import prepare_batch, provision
from publish_manual_development_application import publish_authorizations

PREFIX="/kindred-standing-test-record "

def approved_record(e,reader=fetch):
    ident=e["STANDING_RECORD_ID"]
    checksum=e["STANDING_RECORD_SHA256"]
    if not re.fullmatch(r"[1-9][0-9]{0,19}",ident) or not re.fullmatch(r"[a-f0-9]{64}",checksum):
        raise ValueError("Invalid standing approval reference")
    comment=reader(ident)
    if (str(comment.get("id"))!=ident or comment.get("user",{}).get("login")!="sapien3d"
            or comment.get("author_association")!="OWNER"
            or comment.get("issue_url")!="https://api.github.com/repos/"+REPO+"/issues/99"):
        raise ValueError("Require owner private record")
    body=comment.get("body","")
    if not body.startswith(PREFIX):raise ValueError("Missing standing record")
    return body[len(PREFIX):],checksum

def create_release(body,e):
    # Separate narrowly scoped private repository Contents-write credential.
    # Do not expose the signing key, package token or reader to this process.
    env={k:v for k,v in e.items() if k in ("PATH","HOME","TMPDIR","LANG","LC_ALL")}
    env["GH_TOKEN"]=e["SOURCE_RELEASE_WRITER"]
    result=subprocess.run(["gh","api","--method","POST","repos/"+REPO+"/releases","--input","-"],
                          input=canonical(body),capture_output=True,env=env,timeout=30)
    if result.returncode:raise RuntimeError("Immutable release creation refused; review before retry")
    # Publication is independently reopened through the read-only API.
    return None

def main():
    e=os.environ
    if (e.get("GITHUB_REPOSITORY")!="sapien3d/kindred-release-authority"
            or e.get("GITHUB_REF")!="refs/heads/main" or e.get("RUNNER_ENVIRONMENT")!="github-hosted"
            or e.get("EVENT_NAME") not in ("schedule","workflow_dispatch")
            or e.get("STANDING_TEST_PUBLISH_ENABLED")!="true"):
        raise ValueError("Standing Test publication disabled")
    raw,checksum=approved_record(e)
    now=datetime.now(timezone.utc)
    rows,expires,plans=prepare_batch(raw,checksum,get=api,now=now)
    # A missing separate write token never degrades into a broader credential.
    if any(p["action"]=="create" for p in plans) and not e.get("SOURCE_RELEASE_WRITER"):
        raise ValueError("Separate release-write permission required")
    docs=provision(raw,checksum,get=api,create=lambda body:create_release(body,e))
    def recheck():
        stamp=datetime.now(timezone.utc)
        if stamp>=expires or (stamp-now).total_seconds()>900:
            raise ValueError("Standing approval or publication window expired")
        current_raw,current_checksum=approved_record(e)
        if (current_raw,current_checksum)!=(raw,checksum):
            raise ValueError("Standing record changed")
        _,_,current=prepare_batch(raw,checksum,get=api,now=stamp)
        if any(p["action"]!="renew" for p in current):
            raise ValueError("Immutable publication no longer verifiable")
    recheck()
    publish_authorizations(docs,recheck,e)

if __name__=="__main__":
    try:main()
    except Exception as exc:
        raise SystemExit("Standing Test publication refused: "+type(exc).__name__) from None
