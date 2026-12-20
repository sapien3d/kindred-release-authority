import gzip
import io
import json
import tarfile
import unittest
from unittest.mock import Mock, patch

import activate_v0203_supervisor as a


class ExactSupervisorActivation(unittest.TestCase):
    def setUp(self):
        self.env = {
            "GITHUB_REPOSITORY": a.AUTHORITY, "GITHUB_REF": "refs/heads/main",
            "GITHUB_ACTOR": "sapien3d", "GITHUB_TRIGGERING_ACTOR": "sapien3d",
            "GITHUB_EVENT_NAME": "workflow_dispatch", "GITHUB_RUN_ATTEMPT": "1",
            "GITHUB_WORKFLOW_REF": a.AUTHORITY + "/" + a.WORKFLOW + "@refs/heads/main",
            "GITHUB_RUN_ID": "42", "GITHUB_SHA": "a" * 40,
            "CONFIRMATION": a.CONFIRMATION, "SPEND_CONFIRMATION": a.SPEND_CONFIRMATION,
            "APPROVED_RECORD_SHA256": a.RECORD_SHA256, "AVAILABLE_BYTES": "2000000",
        }
        self.run = {
            "id": 42, "actor": {"login": "sapien3d"},
            "triggering_actor": {"login": "sapien3d"}, "head_branch": "main",
            "event": "workflow_dispatch", "run_attempt": 1, "head_sha": "a" * 40,
            "repository": {"full_name": a.AUTHORITY}, "head_repository": {"full_name": a.AUTHORITY},
            "path": a.WORKFLOW,
        }
        self.envelope = {"document": {"format": "kindred-supervisor-release-1"}, "signature": "fixture"}

    def test_exact_owner_dispatch_and_refusals(self):
        self.assertEqual(a.guard(self.env, lambda _: self.run), (2000000, "42"))
        for key, invalid in (("GITHUB_ACTOR", "other"), ("GITHUB_RUN_ATTEMPT", "2"),
                             ("GITHUB_REF", "refs/heads/review"), ("AVAILABLE_BYTES", "1"),
                             ("APPROVED_RECORD_SHA256", "0" * 64)):
            with self.subTest(key=key), self.assertRaises(ValueError):
                a.guard({**self.env, key: invalid}, lambda _: self.run)
        with self.assertRaises(ValueError):
            a.guard(self.env, lambda _: {**self.run, "head_sha": "b" * 40})

    def test_duplicate_private_record_rejected(self):
        with self.assertRaises(ValueError):
            a.read_record(lambda *args, **kwargs: '{"scope":"a","scope":"b"}')

    def test_bundle_contains_only_supervisor_release(self):
        config, compressed, manifest = a.bundle(self.envelope)
        layer = gzip.decompress(compressed)
        with tarfile.open(fileobj=io.BytesIO(layer)) as archive:
            self.assertEqual(archive.getnames(), ["supervisor.json"])
            self.assertEqual(json.load(archive.extractfile("supervisor.json")), self.envelope)
        self.assertEqual(json.loads(config)["rootfs"]["diff_ids"], [a.digest(layer)])
        self.assertEqual(json.loads(manifest)["layers"][0]["digest"], a.digest(compressed))
        with self.assertRaises(ValueError):
            a.bundle({"document": {"format": "kindred-installer-release-1"}, "signature": "fixture"})

    def test_handoff_checks_capacity_and_immutable_readback(self):
        transport = Mock()
        transport.tag = "v0203-exact-supervisor-envelope-fixture"
        transport.headers = {}
        with self.assertRaises(ValueError):
            a.deliver(transport, self.envelope, 1)
        transport.private.assert_not_called()
        with patch.object(a, "request") as req:
            req.return_value.__enter__.return_value.headers = {}
            result = a.deliver(transport, self.envelope, 2000000)
        self.assertEqual(transport.put_blob.call_count, 2)
        self.assertEqual(transport.verify_bytes.call_count, 2)
        self.assertEqual(transport.absent.call_count, 2)
        self.assertEqual(result, a.digest(a.bundle(self.envelope)[2]))
        self.assertTrue(req.call_args.args[0].endswith("/manifests/" + transport.tag))

    def test_registry_manifest_refuses_changed_bytes(self):
        transport = Mock()
        transport.headers = {}
        with patch.object(a, "request") as req:
            req.return_value.__enter__.return_value.read.return_value = b"changed"
            with self.assertRaises(ValueError):
                a.registry_reader(transport)("sha256:" + "0" * 64, False)


if __name__ == "__main__":
    unittest.main()

