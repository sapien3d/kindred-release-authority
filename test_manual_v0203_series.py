"""Offline regression for manual v0.20.3 admission only; no real keys or network."""
import hashlib
import unittest
from datetime import datetime, timezone
from manual_development_application_review import read_record, prepare_document
from sign_approved import canonical

class ManualSeries(unittest.TestCase):
    def record(self, **changes):
        return dict(format="kindred-manual-development-approval-1", source="a"*40,
                    version="0.20.3-dev1", baseline_commit="b"*40,
                    baseline_version="0.20.2-dev6", qualification="incomplete",
                    destination="test") | changes

    def review(self, record):
        raw=canonical(record)
        return read_record(raw.decode(), hashlib.sha256(raw).hexdigest())

    def test_exact_manual_release_and_immutable_publication(self):
        record=self.record()
        self.assertEqual(self.review(record), record)
        raw=canonical(record)
        now=datetime(2026,12,19,12,tzinfo=timezone.utc)
        data={"contents/VERSION?ref="+"a"*40:record["version"],
              "contents/VERSION?ref="+"b"*40:record["baseline_version"],
              "releases/tags/v0.20.3-dev1":dict(tag_name="v0.20.3-dev1",draft=False,prerelease=True,immutable=True,published_at="2026-12-19T10:00:00Z"),
              "git/ref/tags/v0.20.3-dev1":dict(ref="refs/tags/v0.20.3-dev1",object=dict(type="commit",sha="a"*40))}
        get=lambda path, **kwargs:data[path]
        doc=prepare_document(raw.decode(),hashlib.sha256(raw).hexdigest(),get=get,now=now)
        self.assertEqual((doc["destination"],doc["channel"],doc["commit"]),("test","development","a"*40))
        data["releases/tags/v0.20.3-dev1"]["immutable"]=False
        with self.assertRaises(ValueError):
            prepare_document(raw.decode(),hashlib.sha256(raw).hexdigest(),get=get,now=now)

    def test_refuse_other_series_stable_production_and_baseline(self):
        for changes in (dict(version="0.20.4-dev1"),dict(version="0.20.3"),dict(destination="production"),
                        dict(baseline_commit="a"*40),dict(baseline_version="0.20.3-dev1"),dict(qualification="passed")):
            with self.subTest(changes=changes), self.assertRaises(ValueError):
                self.review(self.record(**changes))
        self.assertEqual(self.review(self.record(version="0.20.3-dev2",baseline_version="0.20.3-dev1"))["version"],"0.20.3-dev2")
