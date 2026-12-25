"""Regression checks for the public mirror, not research replay or release signing."""
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT=Path(__file__).resolve().parents[1]
EVIDENCE='conformance/authdiff/EXPECTATIONS.md'
PAYLOAD='conformance/CONTRACT.txt'

class ResearchEvidenceTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root=Path(self.tmp.name)
        paths=subprocess.check_output(['git','ls-files','-z'],cwd=ROOT).split(b'\0')
        for raw in paths:
            if not raw: continue
            path=Path(raw.decode())
            if not (ROOT/path).is_file(): continue
            target=self.root/path
            target.parent.mkdir(parents=True,exist_ok=True)
            shutil.copyfile(ROOT/path,target)
        self.git('init','-q')
        self.git('add','-A')

    def git(self,*args):
        subprocess.run(['git',*args],cwd=self.root,check=True,capture_output=True)

    def verify(self):
        return subprocess.run([sys.executable,'conformance/verify_public_release.py'],cwd=self.root,capture_output=True,text=True)

    def assert_fail(self,part):
        result=self.verify()
        self.assertNotEqual(result.returncode,0,result.stdout)
        self.assertIn(part,result.stderr)

    def test_inventory_and_original_release_verify_separately(self):
        result=self.verify()
        self.assertEqual(result.returncode,0,result.stderr)
        self.assertIn('UNSIGNED research evidence',result.stdout)
        self.assertIn('detached signature verified',result.stdout)

    def test_unlisted_research_file_fails(self):
        (self.root/'conformance/authdiff/unlisted.txt').write_text('not inventoried')
        self.git('add','-A')
        self.assert_fail('unclassified tracked file')

    def test_modified_research_file_fails(self):
        with (self.root/EVIDENCE).open('a') as f: f.write('\nmodified')
        self.assert_fail('research evidence hash mismatch')

    def test_missing_evidence_fails(self):
        self.git('rm','-q','-f',EVIDENCE)
        self.assert_fail('research evidence not tracked')

    def test_signed_payload_mutation_still_fails(self):
        with (self.root/PAYLOAD).open('a') as f: f.write('\nmodified')
        self.assert_fail('hash mismatch: '+PAYLOAD)

    def test_detached_signature_mutation_still_fails(self):
        sig=self.root/'attestation/release.sig'
        data=bytearray(sig.read_bytes()); data[0]^=1; sig.write_bytes(data)
        self.assert_fail('release attestation signature invalid')

if __name__=='__main__':
    unittest.main()
