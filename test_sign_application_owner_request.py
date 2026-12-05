import hashlib
import unittest
from sign_application_owner_request import resolve, PREFIX
from sign_development_application import canonical
from test_sign_development_application import ApplicationAuthorizationTests

class ApplicationOwnerRequest(unittest.TestCase):
    def test_owner_private_record_and_test_scope(self):
        record = ApplicationAuthorizationTests().record()
        raw = canonical(record).decode()
        digest = hashlib.sha256(raw.encode()).hexdigest()
        body = "/kindred-application-sign 123 " + digest
        comment = dict(id=123,user={"login":"sapien3d"},author_association="OWNER",
                       issue_url="https://api.github.com/repos/sapien3d/kindred/issues/99",
                       body=PREFIX + raw)
        self.assertEqual(resolve(body,lambda _:comment),(raw,digest))
        for key,value in (("id",124),("user",{"login":"other"}),("author_association","MEMBER"),
                          ("issue_url","https://api.github.com/repos/sapien3d/kindred/issues/1"),
                          ("body",PREFIX+raw+"broken")):
            with self.assertRaises(ValueError):
                resolve(body,lambda _:dict(comment,**{key:value}))
        for invalid in (body+";echo bad",body+"\nextra","/kindred-sign 123 "+digest):
            with self.assertRaises(ValueError):
                resolve(invalid,lambda _:comment)
        for changes in (dict(version="0.20.0"),dict(destination="production")):
            changed=canonical(dict(record,**changes)).decode()
            with self.assertRaises(ValueError):
                resolve("/kindred-application-sign 123 "+hashlib.sha256(changed.encode()).hexdigest(),
                        lambda _:dict(comment,body=PREFIX+changed))
