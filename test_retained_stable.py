"""Targeted offline tests for the exact Stable retained admission only."""
import copy
import hashlib
import unittest
from datetime import datetime, timezone
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
import sign_approved as s


def record():
    return dict(s.RETAINED_FIXED,build_run="999999",build_attempt="1",
                supervisor_ref=s.IMAGE+"@sha256:"+"a"*64,supervisor_id="sha256:"+"b"*64)


def approve(r):
    raw=s.canonical(r)
    return s.validate_retained_record(raw.decode(),hashlib.sha256(raw).hexdigest())


class RetainedStable(unittest.TestCase):
    def test_exact_record_and_legacy_separation(self):
        r=record()
        self.assertEqual(approve(r),r)
        with self.assertRaises(ValueError):
            s.validate_record(s.canonical(r).decode(),hashlib.sha256(s.canonical(r)).hexdigest())

    def test_changed_identity_digest_and_duplicate_rejected(self):
        for k in ("source","version","installer_ref","packaging_source","packaging_sha256","build_attempt","functional_run"):
            r=record()
            r[k]="2" if k=="build_attempt" else "1"
            with self.subTest(k=k), self.assertRaises(ValueError):
                approve(r)
        r=record()
        with self.assertRaises(ValueError):
            s.validate_retained_record(s.canonical(r).decode(),"0"*64)
        with self.assertRaises(ValueError):
            s.validate_retained_record(s.canonical(r).decode()[:-1]+',"version":"0.20.2"}',"0"*64)

    def test_registry_labels_bound(self):
        r=record()
        labels={"org.opencontainers.image.source":"https://github.com/"+s.REPO,
                "org.opencontainers.image.revision":r["source"],"org.kindred.artifact":"supervisor",
                "org.kindred.packaging.revision":r["packaging_source"],"org.kindred.packaging.sha256":r["packaging_sha256"],
                "org.kindred.build.run":r["build_run"],"org.kindred.build.attempt":r["build_attempt"]}
        image={"Id":r["supervisor_id"],"Os":"linux","Architecture":"amd64","RepoDigests":[r["supervisor_ref"]],"Config":{"Labels":labels}}
        s.verify_retained_image(r,"supervisor",image)
        for k in labels:
            changed=copy.deepcopy(image)
            changed["Config"]["Labels"][k]="incorrect"
            with self.subTest(k=k),self.assertRaises(ValueError):
                s.verify_retained_image(r,"supervisor",changed)

    def test_exact_run_and_required_step(self):
        r=record()
        run={"id":int(r["build_run"]),"run_attempt":1,"status":"completed","conclusion":"success",
             "event":"workflow_dispatch","head_branch":s.RETAINED_BRANCH,"head_sha":r["packaging_source"],
             "actor":{"login":"sapien3d"},"repository":{"full_name":s.REPO},"head_repository":{"full_name":s.REPO},"path":s.BUILD_PATH}
        job={"head_sha":r["packaging_source"],"run_id":run["id"],"status":"completed","conclusion":"success",
             "name":"retained-stable-supervisor","steps":[{"name":n,"status":"completed","conclusion":"success"} for n in s.RETAINED_STEPS]}
        def get(path):
            return {"total_count":1,"jobs":[job]} if "/jobs?" in path else run
        def verify():
            s.retained_run(get,r["build_run"],"1",r["packaging_source"],s.RETAINED_BRANCH,"success",job["name"],tuple((n,"success") for n in s.RETAINED_STEPS))
        verify()
        job["steps"][4]["conclusion"]="skipped"
        with self.assertRaises(ValueError):
            verify()
        job["steps"][4]["conclusion"]="success"
        run["head_sha"]=r["source"]
        with self.assertRaises(ValueError):
            verify()

    def test_provenance_binds_both_envelopes(self):
        r=record()
        key=Ed25519PrivateKey.generate()
        signed=s.envelopes(r,key,datetime.now(timezone.utc))
        p=s.retained_provenance(r,key,signed)
        self.assertEqual(p["document"]["record"],r)
        for role in ("installer","supervisor"):
            self.assertEqual(p["document"][role+"_envelope_sha256"],hashlib.sha256(s.canonical(signed[role])).hexdigest())
        key.public_key().verify(bytes.fromhex(p["signature"]),b"kindred-retained-stable-packaging-provenance-v1\0"+s.canonical(p["document"]))


if __name__=="__main__":
    unittest.main()
