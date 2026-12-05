"""Resolve an owner request without publishing private build records to this repo."""
import json
import os
import re
import subprocess
import sys
from sign_approved import validate_record

COMMAND = re.compile(r"/kindred-sign ([1-9][0-9]{0,19}) ([a-f0-9]{64})\Z")
PRIVATE_REPO = "sapien3d/kindred"
OWNER = "sapien3d"
PREFIX = "/kindred-sign-record "

def request_ids(body):
    m = COMMAND.fullmatch(body)
    if not m:
        raise ValueError("Invalid owner signing request")
    return m.groups()

def private_record(comment, expected):
    if (comment.get("user", {}).get("login") != OWNER
            or comment.get("author_association") != "OWNER"
            or comment.get("issue_url") != "https://api.github.com/repos/" + PRIVATE_REPO + "/issues/99"):
        raise ValueError("Private record is not an owner integration request")
    body = comment.get("body", "")
    if not isinstance(body, str) or not body.startswith(PREFIX):
        raise ValueError("Missing private signing record")
    raw = body[len(PREFIX):]
    record = validate_record(raw, expected)
    if "-dev" not in record["version"]:
        raise ValueError("Owner event only permits development")
    return raw

def main():
    if os.environ.get("EVENT_NAME") != "issue_comment":
        raise ValueError("Unexpected event")
    ident, checksum = request_ids(os.environ["OWNER_REQUEST"])
    result = subprocess.run(["gh", "api", "repos/" + PRIVATE_REPO + "/issues/comments/" + ident],
                            capture_output=True, check=True, timeout=30)
    if len(result.stdout) > 65536:
        raise ValueError("Oversized private record response")
    comment = json.loads(result.stdout)
    if str(comment.get("id")) != ident:
        raise ValueError("Wrong comment identity")
    raw = private_record(comment, checksum)
    env = dict(os.environ, APPROVED_RECORD=raw, APPROVED_SHA256=checksum)
    subprocess.run([sys.executable, "sign_approved.py"], env=env, check=True)

if __name__ == "__main__":
    try:
        main()
    except Exception as error:
        raise SystemExit("Owner signing request refused: " + type(error).__name__) from None
