"""Read private owner application record; no installer release key available."""
import hashlib
import json
import os
import re
import subprocess
import sys
from sign_development_application import validate_record
from private_read_diagnostics import checked_read, PrivateReadError

COMMAND = re.compile(r"/kindred-application-sign ([1-9][0-9]{0,19}) ([a-f0-9]{64})\Z")
PREFIX = "/kindred-application-record "
REPO = "sapien3d/kindred"
OWNER = "sapien3d"

def resolve(body, fetch):
    match = COMMAND.fullmatch(body)
    if not match:
        raise ValueError("Invalid application signing request")
    ident, checksum = match.groups()
    comment = fetch(ident)
    if (str(comment.get("id")) != ident
            or comment.get("user", {}).get("login") != OWNER
            or comment.get("author_association") != "OWNER"
            or comment.get("issue_url") != "https://api.github.com/repos/" + REPO + "/issues/99"):
        raise ValueError("Require owner private integration record")
    raw = comment.get("body", "")
    if not isinstance(raw, str) or not raw.startswith(PREFIX):
        raise ValueError("Missing application record")
    raw = raw[len(PREFIX):]
    validate_record(raw, checksum)
    return raw, checksum

def fetch(ident):
    raw = checked_read(["gh", "api", "repos/" + REPO + "/issues/comments/" + ident],stage="owner-record")
    if len(raw) > 65536:
        raise ValueError("Oversized private record")
    return json.loads(raw)

def main():
    if os.environ.get("EVENT_NAME") != "issue_comment":
        raise ValueError("Unexpected event")
    raw, checksum = resolve(os.environ["OWNER_REQUEST"], fetch)
    env = dict(os.environ, APPROVED_RECORD=raw, APPROVED_SHA256=checksum)
    # Do not disguise a child signer failure as an owner-record failure.
    result = subprocess.run([sys.executable, "sign_development_application.py"], env=env)
    if result.returncode:
        raise SystemExit("Independent application signer did not complete")

if __name__ == "__main__":
    try:
        main()
    except PrivateReadError as error:
        raise SystemExit("Application owner request refused: " + str(error)) from None
    except Exception as error:
        raise SystemExit("Application owner request refused: " + type(error).__name__) from None
