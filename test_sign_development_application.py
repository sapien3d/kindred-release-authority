from datetime import datetime, timezone, timedelta
import hashlib
import unittest

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from sign_development_application import validate_record, qualify, envelope, DOMAIN, canonical


class ApplicationAuthorizationTests(unittest.TestCase):
    def record(self):
        return dict(format="kindred-development-application-approval-1",source="a"*40,
            version="0.20.0-dev2",functional_run="11",recovery_run="12",supervisor_run="13",
            baseline_commit="b"*40,baseline_version="0.20.0-dev1")

    def reviewed(self,r):
        raw=canonical(r)
        return validate_record(raw.decode(),hashlib.sha256(raw).hexdigest())

    def test_exact_record(self):
        r=self.record()
        self.assertEqual(self.reviewed(r),r)

    def test_reject_unsafe_record(self):
        for changes in (dict(version="0.20.0"),dict(version="0.20.0-dev1"),
                dict(source="main"),dict(baseline_commit="a"*40),
                dict(functional_run="12"),dict(destination="production")):
            with self.subTest(changes=changes),self.assertRaises(ValueError):
                self.reviewed(dict(self.record(),**changes))
        with self.assertRaises(ValueError):
            validate_record(canonical(self.record()).decode(),"0"*64)

    def test_maintenance_development_advances_baseline(self):
        r=dict(self.record(),version="0.20.1-dev1",baseline_version="0.20.0-dev2")
        self.assertEqual(self.reviewed(r),r)
        self.assertEqual(self.reviewed(dict(r,version="0.20.2-dev1",baseline_version="0.20.1-dev2"))["version"],"0.20.2-dev1")
        for version in ("0.20.1","0.20.3-dev1","0.20.0-dev2"):
            with self.assertRaises(ValueError):
                self.reviewed(dict(r,version=version))
        with self.assertRaises(ValueError):
            self.reviewed(dict(r,baseline_version="0.20.1-dev1"))

    def test_exact_envelope(self):
        now=datetime(2026,12,4,tzinfo=timezone.utc)
        key=Ed25519PrivateKey.generate()
        result=envelope(self.reviewed(self.record()),key,now)
        doc=result["document"]
        self.assertEqual(doc["destination"],"test")
        self.assertEqual(doc["tag"],"v0.20.0-dev2")
        self.assertEqual(doc["baseline"],dict(version="0.20.0-dev1",commit="b"*40))
        self.assertEqual(datetime.fromisoformat(doc["expires_at"])-now,timedelta(hours=12))
        key.public_key().verify(bytes.fromhex(result["signature"]),DOMAIN+canonical(doc))

    def test_gate_refuses_stale_candidate(self):
        def get(path,**kwargs):
            if path=="pulls/99": return {"state":"closed"}
            if path=="git/ref/heads/main": return {"ref":"refs/heads/main","object":{"sha":"c"*40}}
            if path=="contents/VERSION?ref="+"a"*40: return "0.20.0-dev2"
            raise AssertionError(path)
        with self.assertRaises(ValueError):
            qualify(self.record(),get=get)


if __name__=="__main__":
    unittest.main()
