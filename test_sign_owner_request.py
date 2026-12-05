import hashlib
import unittest
from sign_approved import canonical
from sign_owner_request import request_ids, private_record, PREFIX
from test_sign_approved import record

class OwnerRequest(unittest.TestCase):
    def test_strict_command(self):
        digest = "a" * 64
        self.assertEqual(request_ids("/kindred-sign 123 " + digest), ("123", digest))
        for value in ("/kindred-sign 0 " + digest, "/kindred-sign 123 " + digest + "\nextra",
                      "/kindred-sign 123 " + digest + "; echo injected", "/kindred-sign 123 invalid"):
            with self.assertRaises(ValueError):
                request_ids(value)

    def test_private_record_author_target_digest_and_channel(self):
        r = record()
        raw = canonical(r).decode()
        digest = hashlib.sha256(raw.encode()).hexdigest()
        comment = dict(user={"login": "sapien3d"}, author_association="OWNER",
                       issue_url="https://api.github.com/repos/sapien3d/kindred/issues/99",
                       body=PREFIX + raw)
        self.assertEqual(private_record(comment, digest), raw)
        for key, value in (("user", {"login": "other"}), ("author_association", "MEMBER"),
                           ("issue_url", "https://api.github.com/repos/sapien3d/kindred/issues/1"),
                           ("body", PREFIX + raw + "broken")):
            with self.assertRaises(ValueError):
                private_record(dict(comment, **{key: value}), digest)
        with self.assertRaises(ValueError):
            private_record(comment, "0" * 64)
        stable = canonical(dict(r, version="0.20.0")).decode()
        with self.assertRaises(ValueError):
            private_record(dict(comment, body=PREFIX + stable), hashlib.sha256(stable.encode()).hexdigest())
