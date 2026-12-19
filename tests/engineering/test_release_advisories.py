# SPDX-License-Identifier: Apache-2.0
import importlib.util
import json
import tomllib
from pathlib import Path
import unittest
ROOT=Path(__file__).resolve().parents[2]
spec=importlib.util.spec_from_file_location('release_advisories',ROOT/'scripts/check-release-advisories.py')
gate=importlib.util.module_from_spec(spec);spec.loader.exec_module(gate)
class AdvisoryGateTest(unittest.TestCase):
    def test_active_exact_locks(self):
        q=gate.queries(ROOT)
        cargo = tomllib.loads((ROOT / 'Cargo.lock').read_text())['package']
        npm = json.loads((ROOT / 'package-lock.json').read_text())['packages']
        expected = [
            {'package': {'ecosystem': 'crates.io', 'name': package['name']},
             'version': package['version']}
            for package in cargo if package.get('source')
        ] + [
            {'package': {'ecosystem': 'npm', 'name': path.rsplit('node_modules/', 1)[-1]},
             'version': package['version']}
            for path, package in npm.items() if path
        ]
        self.assertCountEqual(q, expected)
        self.assertIn({'package':{'ecosystem':'crates.io','name':'serde_json'},'version':'1.0.157'},q)
    def test_no_advisories(self):
        q=gate.queries(ROOT)
        self.assertEqual(gate.findings(q,{'results':[{} for _ in q]}),[])
    def test_advisory_blocks(self):
        q=gate.queries(ROOT)
        r={'results':[{} for _ in q]}
        r['results'][0]={'vulns':[{'id':'TEST-ONLY'}]}
        self.assertEqual(gate.findings(q,r)[0]['id'],'TEST-ONLY')
    def test_incomplete_or_malformed(self):
        q=gate.queries(ROOT)
        for r in ({},{'results':[]},{'results':[{'next_page_token':'next'}]+[{} for _ in q[1:]]},{'results':[{'vulns':[{}]}]+[{} for _ in q[1:]]}):
            with self.assertRaises(ValueError):gate.findings(q,r)
if __name__=='__main__':unittest.main()
