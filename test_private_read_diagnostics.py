import subprocess
import unittest
from unittest.mock import patch
from private_read_diagnostics import checked_read, PrivateReadError
class PrivateReadTests(unittest.TestCase):
    def test_only_allowlisted_status_and_stage(self):
        for status in (401,403,404,429):
            error=subprocess.CalledProcessError(1,["gh","api"],stderr=("gh: sensitive fixture (HTTP "+str(status)+")").encode())
            with patch("private_read_diagnostics.subprocess.run",side_effect=error):
                with self.assertRaises(PrivateReadError) as cm:
                    checked_read(["gh","api"],stage="owner-record")
                self.assertEqual(str(cm.exception),"owner-record: HTTP "+str(status))
    def test_unknown_diagnostic_redacted(self):
        error=subprocess.CalledProcessError(1,["gh","api"],stderr="arbitrary secret fixture")
        with patch("private_read_diagnostics.subprocess.run",side_effect=error):
            with self.assertRaisesRegex(PrivateReadError,"^publisher-gate: command failed$"):
                checked_read(["gh","api"],stage="publisher-gate",text=True)
    def test_success_unchanged(self):
        with patch("private_read_diagnostics.subprocess.run",return_value=subprocess.CompletedProcess([],0,b"{}",b"")):
            self.assertEqual(checked_read(["gh","api"],stage="owner-record"),b"{}")
