import {spawnSync} from 'node:child_process';
import {fileURLToPath} from 'node:url';
import test from 'node:test';
import assert from 'node:assert/strict';
import {readFile,mkdtemp,mkdir,writeFile,rm,cp} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {join,dirname} from 'node:path';
import {validateLock,verifyResources} from '../../scripts/verify-resources.mjs';
const root=new URL('../../',import.meta.url);
const read=async p=>JSON.parse(await readFile(new URL(p,root),'utf8'));
test('C02 actual locked resources and fixture bytes',async()=>assert.ok(await verifyResources()));
for(const [name,mutate] of [
 ['floating version',l=>l.rust.version='stable'],['missing checksum',l=>delete l.rust.sha256],['missing license',l=>delete l.crates[0].license],['unapproved source',l=>l.crates[0].source='https://example.com/'],['unsupported platform',l=>l.platform='windows'],['missing grammar',l=>l.crates=l.crates.filter(c=>c.name!=='tree-sitter-python')],['mandatory provider',l=>l.optional='paid cloud required']
])test('C02 rejects '+name,async()=>{const [l,s]=await Promise.all([read('docs/engineering/toolchain-lock.json'),read('docs/engineering/toolchain-selection.json')]);mutate(l);assert.throws(()=>validateLock(l,s));});
test('C02 rejects changed lock bytes',async()=>{const tmp=await mkdtemp(join(tmpdir(),'c02-'));try{for(const p of ['docs/engineering/toolchain-lock.json','docs/engineering/toolchain-selection.json','package-lock.json','tools/c02-probe/Cargo.lock','tests/fixtures/cipherlint/C01']){const dest=join(tmp,p);await mkdir(dirname(dest),{recursive:true});await cp(new URL(p,root),dest,{recursive:true});}await writeFile(join(tmp,'tools/c02-probe/Cargo.lock'),'tampered');await assert.rejects(verifyResources(tmp),/Checksum mismatch/);}finally{await rm(tmp,{recursive:true,force:true});}});

test('C15 active workspace lock is inventoried; changed checksum and unapproved source fail',async()=>{
 const script=fileURLToPath(new URL('scripts/verify-active-lock.py',root)),inventory=fileURLToPath(new URL('docs/engineering/toolchain-lock.json',root));
 const actual=spawnSync('python3',[script],{encoding:'utf8'});assert.equal(actual.status,0,actual.stderr);assert.match(actual.stdout,/C15_ACTIVE_LOCK_VERIFIED 27/);
 const tmp=await mkdtemp(join(tmpdir(),'c15-lock-'));try{const lock=join(tmp,'Cargo.lock'),src=await readFile(new URL('Cargo.lock',root),'utf8');
 for(const bad of [src.replace(/checksum = "[a-f0-9]{64}"/,'checksum = "'+'0'.repeat(64)+'"'),src.replace('registry+https://github.com/rust-lang/crates.io-index','git+https://example.invalid/repo')]){
  await writeFile(lock,bad);const r=spawnSync('python3',[script,lock,inventory],{encoding:'utf8'});assert.equal(r.status,1);assert.match(r.stderr,/active dependency not inventoried/);
 }
 }finally{await rm(tmp,{recursive:true,force:true});}
});
