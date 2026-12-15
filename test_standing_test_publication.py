"""Synthetic standing publication checks: no credentials, registry or GitHub writes."""
import hashlib
import json
from datetime import datetime, timedelta, timezone
import unittest
from private_read_diagnostics import PrivateReadError
from standing_test_publication import prepare_batch, provision


class StandingPublicationTests(unittest.TestCase):
    def setUp(self):
        self.now=datetime.now(timezone.utc).replace(microsecond=0)
        self.row=dict(format='kindred-manual-development-approval-1',source='a'*40,
                      version='0.20.2-dev6',baseline_commit='b'*40,
                      baseline_version='0.20.2-dev5',qualification='failed',destination='test')
        self.record=dict(format='kindred-standing-test-publication-1',destination='test',
                         issued_at=(self.now-timedelta(minutes=1)).isoformat(),
                         expires_at=(self.now+timedelta(hours=2)).isoformat(),records=[self.row])
        self.objects={
            'contents/VERSION?ref='+'a'*40:'0.20.2-dev6\n',
            'contents/VERSION?ref='+'b'*40:'0.20.2-dev5\n',
            'git/commits/'+'a'*40:dict(sha='a'*40,tree=dict(sha='c'*40)),
            'immutable-releases':dict(enabled=True),
        }
        self.writes=[]

    def get(self,path,raw=False):
        if path not in self.objects:raise PrivateReadError('publisher-gate: HTTP 404')
        return self.objects[path]

    def create(self,body):
        self.writes.append(body)
        tag=body['tag_name']
        self.objects['releases/tags/'+tag]=dict(tag_name=tag,draft=False,prerelease=True,
                                                immutable=True,published_at=self.now.isoformat())
        self.objects['git/ref/tags/'+tag]=dict(ref='refs/tags/'+tag,object=dict(type='commit',sha=body['target_commitish']))

    def encoded(self):
        raw=json.dumps(self.record)
        return raw,hashlib.sha256(raw.encode()).hexdigest()

    def preview(self):
        return prepare_batch(*self.encoded(),get=self.get,now=self.now)[2]

    def run_provision(self):
        return provision(*self.encoded(),get=self.get,create=self.create,clock=lambda:self.now)

    def test_preview_has_no_writes(self):
        self.assertEqual(self.preview()[0]['action'],'create')
        self.assertEqual(self.writes,[])

    def test_create_then_renew_failed_functional_release(self):
        docs=self.run_provision()
        self.assertEqual(len(self.writes),1)
        self.assertEqual(self.writes[0]['target_commitish'],self.row['source'])
        self.assertEqual(self.writes[0]['make_latest'],'false')
        self.assertEqual(docs[0]['qualification'],'failed')
        self.assertEqual(docs[0]['destination'],'test')
        self.assertEqual(docs[0]['expires_at'],self.record['expires_at'])
        self.assertEqual(self.preview()[0]['action'],'renew')
        self.assertEqual(self.run_provision(),docs)
        self.assertEqual(len(self.writes),1)

    def test_reserved_tag_refused(self):
        self.objects['git/ref/tags/v0.20.2-dev6']=dict(ref='refs/tags/v0.20.2-dev6')
        with self.assertRaises(ValueError):self.run_provision()
        self.assertEqual(self.writes,[])

    def test_immutable_disabled_refused(self):
        self.objects['immutable-releases']['enabled']=False
        with self.assertRaises(ValueError):self.run_provision()
        self.assertEqual(self.writes,[])

    def test_existing_moved_tag_refused(self):
        self.run_provision()
        self.objects['git/ref/tags/v0.20.2-dev6']['object']['sha']='d'*40
        with self.assertRaises(ValueError):self.run_provision()
        self.assertEqual(len(self.writes),1)

    def test_production_scope_refused(self):
        self.row['destination']='production'
        with self.assertRaises(ValueError):self.run_provision()
        self.assertEqual(self.writes,[])

    def test_expired_approval_refused(self):
        self.record['expires_at']=self.now.isoformat()
        with self.assertRaises(ValueError):self.run_provision()
        self.assertEqual(self.writes,[])

    def test_duplicate_identity_refused(self):
        self.record['records'].append(dict(self.row))
        with self.assertRaises(ValueError):self.run_provision()
        self.assertEqual(self.writes,[])

    def test_wrong_version_refused(self):
        self.objects['contents/VERSION?ref='+'a'*40]='0.20.2-dev5\n'
        with self.assertRaises(ValueError):self.run_provision()
        self.assertEqual(self.writes,[])

    def test_changed_approval_checksum_refused(self):
        raw,_=self.encoded()
        with self.assertRaises(ValueError):
            prepare_batch(raw,'0'*64,get=self.get,now=self.now)
        self.assertEqual(self.writes,[])

    def test_private_read_failure_not_treated_as_missing(self):
        def denied(path,raw=False):
            if path.startswith('releases/tags/'):raise PrivateReadError('publisher-gate: HTTP 403')
            return self.get(path,raw=raw)
        with self.assertRaises(PrivateReadError):
            provision(*self.encoded(),get=denied,create=self.create,clock=lambda:self.now)
        self.assertEqual(self.writes,[])

if __name__=='__main__':unittest.main()
