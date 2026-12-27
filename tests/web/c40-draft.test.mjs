// SPDX-License-Identifier: Apache-2.0
import test from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { mkdtempSync, readFileSync, writeFileSync, mkdirSync, rmSync, symlinkSync } from 'node:fs';
import { join } from 'node:path';
import { tmpdir } from 'node:os';
import { spawnSync } from 'node:child_process';
import { inventory, names, notes, reconcile, tag, title } from '../../scripts/c40-draft.mjs';

const hash = data => createHash('sha256').update(data).digest('hex');
const candidate='a'.repeat(40), head='b'.repeat(40), archive='synthetic package';
const policy={candidate,head,archiveSha:hash(archive),fingerprint:'c'.repeat(64),run:875,attempt:2};
const main=head+'\trefs/heads/main\n';
const tagged=main+candidate+'\trefs/tags/'+tag+'\n';
function fixture(t){
  const root=mkdtempSync(join(tmpdir(),'cipherlint-release-'));
  t.after(()=>rmSync(root,{recursive:true,force:true}));
  const dir=join(root,'c40-assets');
  mkdirSync(dir);
  let sums='';
  for(const name of names){
    let data='test-'+name;
    if(name===names[0])data=archive;
    if(name.endsWith('SHA256SUMS.txt'))data=sums;
    if(name==='RELEASE_MANIFEST.json')data=JSON.stringify({schema_version:1,project:'CipherLint',release_tag:tag,
      candidate_commit:candidate,review_commit:head,archive_sha256:hash(archive),signer_fingerprint:policy.fingerprint,revision:1});
    writeFileSync(join(dir,name),data);
    sums+=hash(data)+'  '+name+'\n';
  }
  const files=inventory(dir,policy);
  const draft={id:42,tag_name:tag,target_commitish:candidate,author:{login:'github-actions[bot]'},
    draft:true,published_at:null,prerelease:false,name:title,body:notes(policy),
    assets:files.map((file,i)=>({...file,id:101+i,state:'uploaded'})).reverse()};
  const published={...draft,draft:false,published_at:'2026-12-20T00:00:00Z'};
  return {root,dir,files,draft,published};
}
test('C40A fresh creation, same-run recovery and public readback stay distinct',t=>{
  const {files,draft,published}=fixture(t);
  const decide=(list,refs=main,phase='start')=>reconcile(policy,files,list,refs,phase);
  assert.deepEqual(decide([]),{action:'create'});
  assert.throws(()=>decide([],tagged));
  assert.throws(()=>decide([] ,main,'draft'));
  assert.throws(()=>decide([draft,draft]));
  assert.throws(()=>reconcile({...policy,attempt:1},files,[draft],main,'start'));
  assert.throws(()=>reconcile({...policy,run:876},files,[draft],main,'start'));
  const first=decide([draft]);
  assert.equal(first.action,'resume');
  assert.deepEqual(first,decide([draft],tagged,'draft'));
  assert.equal(decide([published],tagged).action,'verify-only');
  assert.equal(decide([published],tagged,'published').id,first.id);
  assert.throws(()=>decide([published],main));
  assert.throws(()=>decide([published],tagged,'draft'));
  assert.throws(()=>decide([draft],tagged,'published'));
  assert.throws(()=>decide([draft],main.replace(head,candidate)));
  assert.throws(()=>decide([draft],tagged.replace(candidate,head)));
  assert.throws(()=>decide([draft],tagged+candidate+'\trefs/tags/'+tag+'^{}\n'));
});
test('C40A refuses ambiguous releases and incomplete, foreign or changed uploads',t=>{
  const {files,draft}=fixture(t);
  for(const change of [
    r=>r.id=0,r=>r.name='different',r=>r.body+='!',r=>r.prerelease=true,r=>r.tag_name='v2',
    r=>r.author.login='other',r=>r.target_commitish=head,r=>r.assets.pop(),r=>r.assets.push(r.assets[1]),
    r=>r.assets[0].name='../path',r=>r.assets[1].id=r.assets[0].id,r=>r.assets[2].size++,
    r=>delete r.assets[4].digest,r=>r.assets[4].digest='sha256:'+hash('changed'),r=>r.assets[2].state='starter'
  ]){
    const r=structuredClone(draft);change(r);
    assert.throws(()=>reconcile(policy,files,[r],main,'start'));
  }
});
test('C40A binds reviewed head, signer and exact local checksum files without following links',t=>{
  const {dir}=fixture(t);
  for(const change of [{head:candidate},{fingerprint:hash('other')},{archiveSha:hash('other')}]){
    assert.throws(()=>inventory(dir,{...policy,...change}));
  }
  const extra=join(dir,'.hidden');
  writeFileSync(extra,'x');assert.throws(()=>inventory(dir,policy));rmSync(extra);
  for(const name of ['SHA256SUMS.txt','ASSET-SHA256SUMS.txt']){
    const file=join(dir,name),bytes=readFileSync(file);
    writeFileSync(file,Buffer.concat([bytes,bytes]));assert.throws(()=>inventory(dir,policy));writeFileSync(file,bytes);
  }
  const path=join(dir,'signature');rmSync(path);symlinkSync('public.pem',path);
  assert.throws(()=>inventory(dir,policy));
});

// Run the actual workflow shell and read-only CLI with local files and offline
// transport functions. No real repository, tokens or release operations.
test('C40A publish step writes once, resumes safely and halts on readback or ID drift',{timeout:60000},t=>{
  const workflow=readFileSync('.github/workflows/release.yml','utf8');
  const step=workflow.split('      - name: Publish the immutable first release')[1].split('  public-install:')[0].split('        run: |\n')[1].replace(/^          /gm,'');
  const transport=readFileSync('tests/fixtures/cipherlint/C40/readback.sh','utf8');
  for(const scenario of ['fresh','retry','public','corrupt','replace']){
    const {root,draft,published}=fixture(t);
    const put=(name,data='')=>writeFileSync(join(root,name),data);
    put('draft.json',JSON.stringify([draft]));put('published.json',JSON.stringify([published]));put('writes');
    if(scenario!=='fresh')put('created');
    if(scenario==='public')put('public');
    const env={PATH:process.env.PATH,HOME:root,SCENARIO:scenario,RUNNER_TEMP:root,
      GITHUB_REPOSITORY:'Parsa-Emami/Cipherlint',GITHUB_REF:'refs/heads/main',GITHUB_EVENT_NAME:'workflow_dispatch',
      GITHUB_SHA:head,GITHUB_RUN_ID:String(policy.run),GITHUB_RUN_ATTEMPT:scenario==='fresh'?'1':'2',
      CANDIDATE:candidate,ARCHIVE:names[0],TAG:tag,ARCHIVE_SHA:policy.archiveSha,FINGERPRINT:policy.fingerprint,
      CONFIRMATION:'publish-v1.0.0'};
    const result=spawnSync('bash',['--noprofile','--norc','-c',transport+'\n'+step],{env,encoding:'utf8',timeout:10000});
    const reject=['corrupt','replace'].includes(scenario);
    assert.equal(result.status===0,!reject,scenario+' '+result.stderr+' '+result.stdout);
    assert.equal(readFileSync(join(root,'writes'),'utf8'),scenario==='fresh'?'create\npublish\n':scenario==='retry'?'publish\n':'');
  }
});

test('C40 release jobs pin complete action commits and use the same Node setup', () => {
  const workflow = readFileSync('.github/workflows/release.yml', 'utf8');
  const setup = new Map();
  let job;
  for (const line of workflow.split(/\r?\n/)) {
    const heading = /^  ([\w-]+):\s*$/.exec(line);
    if (heading) job = heading[1];
    if (!/^\s+(?:-\s+)?uses:/.test(line)) continue;
    const ref = /uses:\s+([^@\s]+)@([0-9a-f]{40})(?:\s+#.*)?\s*$/.exec(line);
    assert.ok(ref, `Incomplete action pin in ${job}: ${line.trim()}`);
    if (ref[1] === 'actions/setup-node') {
      assert.ok(!setup.has(job), `Duplicate Node setup in ${job}`);
      setup.set(job, ref[2]);
    }
  }
  for (const name of ['preflight', 'sign', 'signed-install', 'publish', 'public-install']) {
    assert.ok(setup.has(name), `Missing Node setup in ${name}`);
    assert.equal(setup.get(name), setup.get('preflight'), `Inconsistent Node setup in ${name}`);
  }
});
