import test from 'node:test';
import assert from 'node:assert/strict';
import {spawn,spawnSync} from 'node:child_process';
import {mkdtemp,readFile,rm,access} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {once} from 'node:events';
import {join} from 'node:path';
import {binary} from '../../scripts/engine-runtime.mjs';
const report=await readFile(new URL('../fixtures/cipherlint/C05/report.json',import.meta.url));
function cli(args,input){return spawnSync(binary,['storage',...args],{input,timeout:15000});}
test('C05 real CLI validates, commits, restarts, replays and exports exact bytes',async()=>{
 const parent=await mkdtemp(join(tmpdir(),'c05-cli-'));const root=join(parent,'store');
 try{
 const invalid=cli(['put',root,'bad','report'],Buffer.from('{}'));assert.equal(invalid.status,2);await assert.rejects(access(root));
 const a=cli(['put',root,'op','report'],report);assert.equal(a.status,0,a.stderr.toString());const b=cli(['put',root,'op','report'],report);assert.equal(b.status,0,b.stderr.toString());assert.deepEqual(JSON.parse(a.stdout),JSON.parse(b.stdout));
 const result=cli(['get',root,'report']);assert.equal(result.status,0,result.stderr.toString());assert.deepEqual(result.stdout,report);
 const conflict=cli(['put',root,'op','other'],report);assert.equal(conflict.status,2);assert.match(conflict.stderr.toString(),/operation_conflict/);
 const missing=cli(['get',root,'missing']);assert.equal(missing.status,2);assert.match(missing.stderr.toString(),/unauthorized/);
 }finally{await rm(parent,{recursive:true,force:true});}
});

test('C05 invalid operation, missing read and stalled stdin have no store side effect',async()=>{
 const parent=await mkdtemp(join(tmpdir(),'c05-boundary-'));const root=join(parent,'store');
 try{
 assert.equal(cli(['put',root,'../bad','report'],report).status,2);await assert.rejects(access(root));
 assert.equal(cli(['get',root,'report']).status,2);await assert.rejects(access(root));
 const child=spawn(binary,['storage','put',root,'op','report'],{stdio:['pipe','pipe','pipe']});
 let stderr='';child.stderr.on('data',c=>stderr+=c);child.stdin.on('error',()=>{});child.stdin.write('{');
 const [code]=await once(child,'close');assert.equal(code,2);assert.match(stderr,/deadline_exceeded/);await assert.rejects(access(root));child.stdin.destroy();
 }finally{await rm(parent,{recursive:true,force:true});}
});
