#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Run actual reference workflow using the signed-install payload executable."""
import argparse, hashlib, json, subprocess, tempfile
from pathlib import Path
ROOT=Path(__file__).resolve().parents[2]
def need(ok,code):
    if not ok: raise AssertionError(code)
def main(payload,report_path):
    expected=json.loads((ROOT/'tests/fixtures/cipherlint/C40/expected.json').read_text())
    corpus=ROOT/expected['reference_corpus']
    engine=payload/'target/debug/cipherlint'
    def call(args,wire=b'',code=0):
        r=subprocess.run([str(engine),*map(str,args)],input=wire,capture_output=True,timeout=30,env={'PATH':'/usr/bin:/bin','LANG':'C.UTF-8'})
        need(r.returncode==code, f'{args[0]}: expected {code}, received {r.returncode}: {r.stderr[:300]!r}')
        return r.stdout
    def wire(x):return json.dumps(x).encode()
    need(call(['--version']).decode().strip()=='cipherlint '+expected['engine_version'],'version mismatch')
    cfg=json.loads((ROOT/'tests/fixtures/cipherlint/C18/config.json').read_text())
    cfg.update(request_id='c40-public-install',rule_pack_digest=call(['findings-digest']).decode().strip())
    cfg['limits'].update(deadline_ms=20000,max_files=128)
    call(['validate','input'],wire(cfg))
    with tempfile.TemporaryDirectory(prefix='c40-reference-') as td:
        root=Path(td);src=root/'src';src.mkdir();results={}
        for name,case in expected['cases'].items():
            source=src/name;source.write_bytes((corpus/name).read_bytes())
            args=['scan','--config','-','--root',root]
            report=call(args,wire(cfg),case['exit']);obj=json.loads(report)
            call(['validate','result'],report)
            need(len(obj['findings'])==case['findings'] and obj['coverage']['complete']==case['complete'],'unexpected fixture result: '+name)
            need(all(f['rule_id']==expected['rule_id'] for f in obj['findings']),'unexpected rule')
            if name=='unsafe.py':
                first=report;ids=[f['finding_id'] for f in obj['findings']]
                repeated=json.loads(call(args,wire(cfg),1))
                need(ids==[f['finding_id'] for f in repeated['findings']],'finding identity drift')
                detail=json.loads(call(['check-findings','--config','-','--root',root],wire(cfg)))
                sarif=json.loads(call(['check-findings','--config','-','--root',root,'--format','sarif'],wire(cfg)))
                need(detail['findings'][0]['id'][4:]==ids[0],'detail ID mismatch')
                need(sarif['runs'][0]['results'][0]['partialFingerprints']['cipherlintFindingId/v1']==detail['findings'][0]['id'],'SARIF ID mismatch')
                need(sarif['runs'][0]['results'][0]['locations'][0]['physicalLocation']['artifactLocation']['uri']== 'src/unsafe.py','nonrelative SARIF location')
                baseline_args=['check-findings','--config','-','--root',root,'--baseline']
                baseline={'schema_version':'1','config':cfg,'key':'ab'*32,'entries':[]}
                snapshot=json.loads(call(baseline_args,wire(baseline)));f=snapshot['report']['findings'][0];mac=snapshot['baseline']['decisions'][0]['content_mac']
                baseline['entries']=[{'finding_id':f['id'],'pack_digest':f['pack_digest'],'content_mac':mac,'rationale':'C40 synthetic recovery test','expires_at':snapshot['baseline']['evaluated_at']+3600}]
                before=json.loads(call(baseline_args,wire(baseline)));need(before['baseline']['suppressed_count']==1,'baseline missing')
                saved=root/'baseline.json';saved.write_bytes(wire(baseline))
                recovered=json.loads(call(baseline_args,saved.read_bytes()));need(recovered['baseline']['decisions']==before['baseline']['decisions'],'baseline restart recovery mismatch')
                call(['policy','--report','-','--fail-on','high'],first,1)
                saved_report=root/'export.json';saved_report.write_bytes(first)
                store=root/'store';put=['storage','put',store,'c40-op','c40-report'];receipt=call(put,first)
                need(receipt==call(put,first),'replayed operation changed receipt')
                call(['storage','put',store,'c40-op','other'],first,2)
                need(call(['storage','get',store,'c40-report'])==first,'stored report mismatch')
                restored=root/'restored-store';call(['storage','put',restored,'restore-op','c40-report'],saved_report.read_bytes())
                need(call(['storage','get',restored,'c40-report'])==first,'restored report mismatch')
                call(['storage','put',restored,'broken-op','broken'],b'{}',2)
                need(call(['storage','get',restored,'c40-report'])==first,'invalid restore altered valid bytes')
                call([*args,'--cancel'],wire(cfg),4)
            results[name]={'exit':case['exit'],'findings':len(obj['findings']),'complete':obj['coverage']['complete'],'sha256':hashlib.sha256(source.read_bytes()).hexdigest()}
            source.unlink()
        marker=root/'executed';(src/'sentinel.py').write_text('open('+json.dumps(str(marker))+", 'w').write('unsafe')\n")
        call(['scan','--config','-','--root',root],wire(cfg));need(not marker.exists(),'source execution')
        report_path.write_bytes(first)
    print(json.dumps({'status':'C40_INSTALLED_REFERENCE_PASS','fixtures':results,'stable_ids':ids,'sarif':True,'report_restore':True,'baseline_recovery':True,'replay':True,'no_source_execution':True},sort_keys=True))
if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('payload',type=Path);p.add_argument('report',type=Path);a=p.parse_args();main(a.payload.resolve(strict=True),a.report)
