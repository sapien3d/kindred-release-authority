"""Offline execution of the actual provisioning script with fictional credentials.

No live gh commands, GitHub writes, real signing credentials or environment
secrets are used. The generated ephemeral test key is never printed.
"""
import base64
import contextlib
import hashlib
import io
import json
import os
from pathlib import Path
import subprocess
import tempfile
import textwrap
import unittest
from unittest.mock import patch

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

WORKFLOW = Path(__file__).parent / ".github/workflows/provision-development-application-key.yml"
KEY = "KINDRED_APPLICATION_DEVELOPMENT_KEY_B64"
PUB = "KINDRED_APPLICATION_DEVELOPMENT_PUBLIC_SHA256"
PIN = "a" * 64
PREFIX = "repos/sapien3d/kindred-release-authority/environments/kindred-development-application"


def source():
    raw = WORKFLOW.read_text()
    script = raw.split("/usr/bin/python3 - <<'PY'\n", 1)[1].rsplit("\n          PY", 1)[0]
    return compile(textwrap.dedent(script), str(WORKFLOW), "exec")


class ProvisionTests(unittest.TestCase):
    def simulate(self, *, extra_vars=None, key_exists=False, token=True, release_pin=PIN,
                 fail=None, bad_readback=False):
        vars = {"KINDRED_RELEASE_PUBLIC_SHA256": PIN, "KINDRED_DEVELOPMENT_PUBLISH_ENABLED": "false"}
        vars.update(extra_vars or {})
        secrets = {KEY: b"fictional-existing"} if key_exists else {}
        calls = []
        def gh(args, **kw):
            self.assertEqual(args[0], "gh")
            argv = args[1:]
            calls.append(argv)
            result = None
            if argv == ["api", PREFIX+"/secrets?per_page=100"]:
                result = {"total_count":len(secrets),"secrets":[{"name":n} for n in secrets]}
            elif argv == ["api", PREFIX+"/variables?per_page=100"]:
                result = {"total_count":len(vars),"variables":[{"name":n,"value":v} for n,v in vars.items()]}
            elif argv == ["secret","set",KEY,"--repo","sapien3d/kindred-release-authority","--env","kindred-development-application"]:
                if fail=="secret": return subprocess.CompletedProcess(args,1,b"",b"fictional")
                self.assertNotIn(KEY,secrets)
                secrets[KEY] = kw["input"]
                return subprocess.CompletedProcess(args,0,b"",b"")
            elif argv[:4] == ["api","--method","POST",PREFIX+"/variables"]:
                if fail=="variable": return subprocess.CompletedProcess(args,1,b"",b"fictional")
                self.assertEqual(argv[4:7],["-f","name="+PUB,"-f"])
                self.assertNotIn(PUB,vars)
                vars[PUB] = argv[7].removeprefix("value=")
                result = {}
            elif argv == ["api",PREFIX+"/variables/"+PUB]:
                result = {"value":"b"*64 if bad_readback else vars[PUB]}
            else:
                self.fail("Unexpected CLI operation")
            return subprocess.CompletedProcess(args,0,json.dumps(result).encode(),b"")
        with tempfile.TemporaryDirectory() as tmp:
            summary=Path(tmp)/"summary"
            env={"GH_TOKEN":"fictional-token" if token else "",
                 "RELEASE_PIN":release_pin,"EXPECTED_RELEASE_PIN":PIN,
                 "GITHUB_STEP_SUMMARY":str(summary)}
            failure=None
            with patch.dict(os.environ,env,clear=True),patch.object(subprocess,"run",side_effect=gh),contextlib.redirect_stdout(io.StringIO()) as output:
                try: exec(source(),{})
                except SystemExit as exc: failure=str(exc)
            report=summary.read_text() if summary.exists() else ""
            return failure,vars,secrets,calls,report,output.getvalue()

    def test_exact_key_storage_and_public_pin_only(self):
        failure,vars,secrets,calls,report,output=self.simulate()
        self.assertIsNone(failure)
        private=base64.b64decode(secrets[KEY],validate=True)
        public=Ed25519PrivateKey.from_private_bytes(private).public_key().public_bytes(Encoding.Raw,PublicFormat.Raw)
        self.assertEqual(vars[PUB],hashlib.sha256(public).hexdigest())
        self.assertNotEqual(vars[PUB],PIN)
        self.assertIn(public.hex(),report)
        self.assertIn(vars[PUB],report)
        self.assertNotIn(secrets[KEY].decode(),report+output+str(calls))
        self.assertNotIn(private.hex(),report+output+str(calls))
        self.assertEqual(vars["KINDRED_DEVELOPMENT_PUBLISH_ENABLED"],"false")

    def test_refuses_missing_token_pin_or_existing_identity(self):
        for kwargs in ({"token":False},{"release_pin":"b"*64},{"key_exists":True},
                       {"extra_vars":{PUB:"c"*64}},{"extra_vars":{"KINDRED_DEVELOPMENT_PUBLISH_ENABLED":"true"}}):
            with self.subTest(kwargs=kwargs):
                failure,vars,secrets,calls,report,output=self.simulate(**kwargs)
                self.assertIsNotNone(failure)
                self.assertFalse(any(c[:2]==["secret","set"] or c[:3]==["api","--method","POST"] for c in calls))
                self.assertEqual(report,"")

    def test_partial_failures_never_publish_public_identity(self):
        for kwargs in ({"fail":"secret"},{"fail":"variable"},{"bad_readback":True}):
            failure,vars,secrets,calls,report,output=self.simulate(**kwargs)
            self.assertIsNotNone(failure)
            self.assertEqual(report,"")
            self.assertEqual(vars["KINDRED_DEVELOPMENT_PUBLISH_ENABLED"],"false")

    def test_workflow_scope(self):
        raw=WORKFLOW.read_text()
        for item in ("github.ref == 'refs/heads/main'","github.actor == 'sapien3d'",
                     "github.event_name == 'workflow_dispatch'","environment: kindred-development-application",
                     "permissions: {}","group: independent-kindred-authority"):
            self.assertIn(item,raw)
        self.assertNotIn("pull_request_target:",raw)
        self.assertNotIn("actions/checkout",raw)

if __name__=="__main__":
    unittest.main()
