import test from 'node:test';
import assert from 'node:assert/strict';
import {spawn,spawnSync} from 'node:child_process';
import {readFile} from 'node:fs/promises';
import {once} from 'node:events';
import {binary,root} from '../../scripts/engine-runtime.mjs';
import {validateDomainContract} from '../../apps/web/src/lib/domain-contract.mjs';
const fixture=async n=>JSON.parse(await readFile(new URL('../fixtures/cipherlint/C04/'+n+'.json',import.meta.url),'utf8'));
const input=await fixture('input'),result=await fixture('result'),partial=await fixture('partial'),invalid=await fixture('invalid');
function actual(kind,wire,args=[]){const r=spawnSync(binary,['validate',kind,...args],{cwd:root,input:wire,encoding:'utf8',timeout:5000});assert.ifError(r.error);return {exit:r.status,...JSON.parse(r.stdout)};}
function both(kind,wire,code){
 const r=actual(kind,wire);
 if(code){assert.equal(r.exit,2);assert.equal(r.code,code);assert.throws(()=>validateDomainContract(kind,wire),e=>e.code===code);}
 else{assert.equal(r.exit,0);assert.equal(r.status,'valid');assert.deepEqual(validateDomainContract(kind,wire),{schema_version:'1',status:'valid',kind});}
}
for(const [name,kind,doc,code] of [['input','input',input],['complete','result',result],['partial','result',partial],['inconsistent coverage','result',invalid,'invalid_contract']])test('C04 '+name,()=>both(kind,JSON.stringify(doc),code));
const cases=[
 ['unknown version','input',input,v=>v.schema_version='0','unsupported_version'],
 ['unknown field','input',input,v=>v.source_code='print(1)','invalid_contract'],
 ['path traversal','input',input,v=>v.targets=['a/../b.py'],'invalid_contract'],
 ['absolute path','input',input,v=>v.targets=['/tmp/a.py'],'invalid_contract'],
 ['duplicate target','input',input,v=>v.targets=['a.py','a.py'],'invalid_contract'],
 ['unknown language','input',input,v=>v.languages=['ruby'],'invalid_contract'],
 ['file budget','input',input,v=>v.limits.max_file_bytes=2097153,'invalid_contract'],
 ['total budget','input',input,v=>v.limits.max_total_bytes=104857601,'invalid_contract'],
 ['file count','input',input,v=>v.limits.max_files=10001,'invalid_contract'],
 ['deadline','input',input,v=>v.limits.deadline_ms=120001,'invalid_contract'],
 ['cross budget','input',input,v=>v.limits.max_total_bytes=1,'invalid_contract'],
 ['zero deadline','input',input,v=>v.limits.deadline_ms=0,'invalid_contract'],
 ['bad hash','result',result,v=>v.source_digest='abc','invalid_contract'],
 ['unknown severity','result',result,v=>v.findings[0].severity='fatal','invalid_contract'],
 ['duplicate finding','result',result,v=>v.findings.push(v.findings[0]),'invalid_contract'],
 ['reversed range','result',result,v=>v.findings[0].end.line=1,'invalid_contract'],
 ['raw source field','result',result,v=>v.findings[0].source='secret','invalid_contract'],
 ['false complete','result',partial,v=>v.status='complete','invalid_contract'],
 ['partial no diagnostic','result',partial,v=>v.coverage.diagnostics=[],'invalid_contract'],
 ['failed with findings','result',result,v=>{v.status='failed';v.coverage.complete=false;},'invalid_contract'],
 ['unknown diagnostic','result',partial,v=>v.coverage.diagnostics[0].code='anything','invalid_contract']
];
for(const [name,kind,base,mutate,code] of cases)test('C04 rejects '+name,()=>{const v=structuredClone(base);mutate(v);both(kind,JSON.stringify(v),code);});
test('C04 malformed and duplicate keys fail closed',()=>{both('input','{','invalid_json');both('input',JSON.stringify(input).replace('"schema_version":"1"','"schema_version":"1","schema_version":"1"'),'invalid_json');});
test('C04 actual wire byte cap',()=>both('input',' '.repeat(1048577),'size_limit'));
test('C04 actual cancellation and stalled input timeout',async()=>{
 assert.equal(actual('input',JSON.stringify(input),['--cancel']).code,'cancelled');
 const p=spawn(binary,['validate','input'],{cwd:root,stdio:['pipe','pipe','pipe']});let data='';p.stdout.on('data',x=>data+=x);p.stdin.on('error',()=>{});p.stdin.write('{');const [code]=await once(p,'close');assert.equal(code,2);assert.equal(JSON.parse(data).code,'deadline_exceeded');p.stdin.destroy();
 const q=spawn(binary,['validate','input'],{cwd:root,stdio:['pipe','pipe','pipe']});const exit=once(q,'exit');q.kill('SIGTERM');const [c,s]=await exit;assert.equal(c,null);assert.equal(s,'SIGTERM');q.stdin.destroy();
});
test('C04 repeated independent CLI executions preserve exact outcome',()=>{const wire=JSON.stringify(result);assert.deepEqual(actual('result',wire),actual('result',wire));});

test('C04 integral JSON numbers and Unicode scalar text remain compatible',()=>{
 both('input',JSON.stringify(input).replace('"max_files":10000','"max_files":1e4'));
 const v=structuredClone(result);v.findings[0].explanation='Unicode é 🌍';both('result',JSON.stringify(v));
 v.findings[0].explanation='\ud800';both('result',JSON.stringify(v),'invalid_json');
});
test('C04 non-integral numbers, escaped duplicate keys and terminal line breaks rejected',()=>{
 both('input',JSON.stringify(input).replace('"max_files":10000','"max_files":1.5'),'invalid_contract');
 both('input',JSON.stringify(input).replace('"schema_version":"1"','"schema_version":"1","schema_\\u0076ersion":"1"'),'invalid_json');
 const v=structuredClone(input);v.request_id='id\n';both('input',JSON.stringify(v),'invalid_contract');
});
test('C04 large valid bounded metadata and structural complexity limits',()=>{
 const v=structuredClone(input);v.targets=Array.from({length:10000},(_,i)=>'src/f'+i+'.py');both('input',JSON.stringify(v));
 const deeply='{"schema_version":"1","extra":'+ '['.repeat(40)+'0'+']'.repeat(40)+'}';both('input',deeply,'size_limit');
 const tooMany='{"schema_version":"1","extra":['+Array(20001).fill('0').join(',')+']}';const r=actual('input',tooMany);assert.equal(r.exit,2);assert.throws(()=>validateDomainContract('input',tooMany),e=>e.code==='size_limit');
});
