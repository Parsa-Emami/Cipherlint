import hashlib
import json
import subprocess
import tempfile
import unittest
from pathlib import Path
import sys
sys.path.insert(0,str(Path(__file__).resolve().parents[2]/"scripts"))
from release_gate import check_phase, read, GateError, historical, workflow_ok, IDS
from verify_ci_source import tree_files, source_identity

class C39GateTest(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        self.root=Path(self.tmp.name)
        self.git("init","-q")
        self.git("config","user.name","C39 synthetic fixture")
        self.git("config","user.email","fixture@example.invalid")
        self.path="tests/fixtures/cipherlint/C01/unsafe.py"
        p=self.root/self.path;p.parent.mkdir(parents=True);p.write_text("# synthetic; never executed\n")
        self.git("add",".");self.git("commit","-qm","fixture")
        self.head=self.git("rev-parse","HEAD")
        self.tree=self.git("rev-parse","HEAD^{tree}")
        self.identity=source_identity(tree_files(self.root,self.head))
        self.state={"id":"C01","status":"verified","source_identity":self.identity,"evidence":["docs/evidence/C01.json"]}
        self.proof={"commit_id":"C01","project":"CipherLint","passed":True,"planning_template":False,"tested_commit":self.head,"tested_tree":self.tree,"source_identity":self.identity,"tools":{"test":"synthetic"},"results":{"test":True},"commands":[{"command":"synthetic fixture","exit_code":0,"output":"synthetic"}],"fixture_license":"Apache-2.0","fixture_sha256":{"unsafe.py":hashlib.sha256(p.read_bytes()).hexdigest()}}
        out=self.root/"docs/evidence/C01.json";out.parent.mkdir(parents=True);out.write_text(json.dumps(self.proof))
    def tearDown(self):self.tmp.cleanup()
    def git(self,*args):return subprocess.check_output(["git",*args],cwd=self.root,text=True).strip()
    def test_actual_git_source_and_fixture(self):
        self.assertEqual(check_phase(self.root,self.state,self.proof,self.head)["phase"],"C01")
    def test_negative_records(self):
        for key,value,reason in [("planning_template",True,"invalid_evidence"),("passed",False,"invalid_evidence"),("tested_tree","0"*40,"wrong_tested_tree"),("fixture_sha256",{"unsafe.py":"0"*64},"wrong_fixture"),("fixture_license","unknown","unapproved_fixture_license"),("commands",[],"invalid_commands"),("source_identity","sha256:"+"0"*64,"source_identity_mismatch")]:
            with self.subTest(key=key),self.assertRaisesRegex(GateError,reason):
                check_phase(self.root,self.state,{**self.proof,key:value},self.head)
        with self.assertRaisesRegex(GateError,"wrong_historical_source"):
            ident="sha256:"+"1"*64
            check_phase(self.root,{**self.state,"source_identity":ident},{**self.proof,"source_identity":ident},self.head)
        with self.assertRaisesRegex(GateError,"unverified_phase"):
            check_phase(self.root,{**self.state,"status":"planned"},self.proof,self.head)
    def test_duplicate_and_missing(self):
        p=self.root/"duplicate.json";p.write_text('{"passed":true,"passed":false}')
        with self.assertRaisesRegex(GateError,"duplicate_json_key"):read(self.root,"duplicate.json")
        with self.assertRaisesRegex(GateError,"missing_evidence"):read(self.root,"missing.json")
    def test_unrelated_commit(self):
        self.git("checkout","--orphan","other");self.git("rm","-rf",".");(self.root/"other.txt").write_text("other");self.git("add","other.txt");self.git("commit","-qm","other")
        with self.assertRaisesRegex(GateError,"unrelated_tested_commit"):historical(self.root,self.git("rev-parse","HEAD"),self.head)
    def test_reference_workflow_not_only_boolean_claims(self):
        expected=[("PY-UNSAFE-RNG",1,"complete",1),("PY-SAFE-RNG",0,"complete",0),("PHP-UNSAFE-RNG",1,"complete",1),("PHP-SAFE-RNG",0,"complete",0),("PY-INVALID-SYNTAX",3,"failed",0)]
        w={k:True for k in ["baseline_revalidated","negative_uat","no_source_execution","no_browser_upload","storage_restart_restore"]}
        w.update({k:"a"*64 for k in ["restored_sha256","sarif_sha256","stable_sha256"]})
        w["fixtures"]=[dict(zip(["id","exit","status","findings"],x)) for x in expected]
        workflow_ok(w)
        for k in ["no_source_execution","no_browser_upload","storage_restart_restore"]:
            with self.assertRaisesRegex(GateError,"incomplete_clone_workflow"):workflow_ok({**w,k:False})
        with self.assertRaisesRegex(GateError,"wrong_scan_outcomes"):workflow_ok({**w,"fixtures":w["fixtures"][:-1]})
        with self.assertRaisesRegex(GateError,"missing_clone_digests"):workflow_ok({**w,"restored_sha256":"unverified"})
    def test_fixture_declares_complete_gate_scope(self):
        fixture=read(Path(__file__).resolve().parents[2],"tests/fixtures/cipherlint/C39/expected.json")
        self.assertEqual(fixture["required_phases"],len(IDS))
        self.assertTrue(fixture["current_runtime_required"])
        self.assertFalse(fixture["publication_authorized"])
if __name__=="__main__":unittest.main()
