// SPDX-License-Identifier: Apache-2.0
import {test,expect} from '@playwright/test';
import {spawn,spawnSync,type ChildProcess} from 'node:child_process';
import {closeSync,mkdtempSync,openSync,rmSync,writeFileSync} from 'node:fs';
import {createServer} from 'node:net';
import {once} from 'node:events';
import {mkdtemp,mkdir,readFile,writeFile,rm,access} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {join,resolve} from 'node:path';
import {createHash,randomBytes} from 'node:crypto';
import {validateDomainContract,validateFindingIdentities,validateBaselineEvaluation} from '../../apps/web/src/lib/domain-contract.mjs';
const binary=resolve('target/debug/cipherlint');
const hash=(b:Buffer)=>createHash('sha256').update(b).digest('hex');
// Preserve exact fixture bytes even when the CLI correctly rejects/cancels
// before reading stdin. A private regular file removes the Node pipe-writer
// race; real stalled/interrupted pipe tests remain in the runtime suite.
const call=(args:string[],input:Buffer|string='')=>{
 const dir=mkdtempSync(join(tmpdir(),'c30-cli-stdin-'));let fd:number|undefined;
 try{
  const file=join(dir,'input');writeFileSync(file,input,{mode:0o600});fd=openSync(file,'r');
  const p=spawnSync(binary,args,{stdio:[fd,'pipe','pipe'],timeout:20000,maxBuffer:1048576,env:{PATH:'/usr/bin:/bin',LANG:'C.UTF-8'}});
  expect(p.error).toBeUndefined();return p;
 }finally{if(fd!==undefined)closeSync(fd);rmSync(dir,{recursive:true,force:true});}
};
async function port(){const s=createServer();s.listen(0,'127.0.0.1');await once(s,'listening');const p=(s.address() as {port:number}).port;await new Promise<void>(r=>s.close(()=>r()));return p;}
async function stop(child:ChildProcess|null){if(child&&child.exitCode===null&&child.signalCode===null){const done=once(child,'exit');child.kill('SIGTERM');const timer=setTimeout(()=>child.kill('SIGKILL'),5000);try{await done}finally{clearTimeout(timer)}}}
test('C30 actual clone-to-value scan, viewer, privacy, restart and restore',async({page})=>{
 test.setTimeout(120000);
 const dir=await mkdtemp(join(tmpdir(),'c30-private-'));let child:ChildProcess|null=null;
 try{
 const scenario=JSON.parse(await readFile('tests/scenarios/clone-to-value.json','utf8')),exp=JSON.parse(await readFile(scenario.c30_acceptance.fixture,'utf8'));
 expect(scenario.c30_acceptance.version).toBe(1);expect(scenario.fixtures.length).toBe(5);
 expect(call(['--version']).stdout.toString().trim()).toBe('cipherlint 0.1.0');expect(call(['scan','--help']).stdout.toString()).toContain('Bounded local');
 const digest=call(['findings-digest']);expect(digest.status).toBe(0);const rule=digest.stdout.toString().trim();
 const work=join(dir,'source');await mkdir(work);await mkdir(join(work,'src'));
 const cfg={schema_version:'1',request_id:'c30-reference',targets:['src'],languages:['python','php'],rule_pack_digest:rule,limits:{max_file_bytes:2097152,max_total_bytes:104857600,max_files:128,deadline_ms:20000}};
 const args=(cmd:string)=>[cmd,'--config','-','--root',work];
 const run=(cmd:string,extra:string[]=[],input=JSON.stringify(cfg))=>call([...args(cmd),...extra],input);
 let accepted:Buffer|null=null,detail:Buffer|null=null,sarif:Buffer|null=null;
 const observations=[];
 for(const fixture of scenario.fixtures){
  await rm(join(work,'src'),{recursive:true});await mkdir(join(work,'src'));
  const name=fixture.language==='python'?'case.py':'case.php';await writeFile(join(work,'src',name),await readFile(fixture.path));
  const a=run('scan'),b=run('check-findings'),s=run('check-findings',['--format','sarif']);
  const invalid=fixture.id.includes('INVALID'),unsafe=fixture.id.includes('UNSAFE'),expected=invalid?exp.invalid_exit:unsafe?exp.unsafe_exit:exp.safe_exit;
  expect(a.status,fixture.id+': '+a.stderr.toString()).toBe(expected);expect(b.status).toBe(invalid?3:0);expect(s.status).toBe(b.status);
  const v=JSON.parse(a.stdout.toString()),w=JSON.parse(b.stdout.toString()),z=JSON.parse(s.stdout.toString());
  expect(validateDomainContract('result',a.stdout.toString()).status).toBe('valid');expect((await validateFindingIdentities(b.stdout.toString())).status).toBe('valid');
  expect(v.findings.length).toBe(unsafe?1:0);expect(v.status).toBe(invalid?exp.invalid_status:'complete');expect(v.coverage.complete).toBe(!invalid);
  if(invalid)expect(v.coverage.diagnostics[0].code).toBe(exp.invalid_diagnostic);
  if(unsafe){expect(v.findings[0].rule_id).toBe(exp.rule_id);expect(v.findings[0].finding_id).toBe(w.findings[0].id.slice(4));expect(z.runs[0].results[0].partialFingerprints['cipherlintFindingId/v1']).toBe(w.findings[0].id);expect(v.findings[0].remediation).toBeTruthy();expect(run('scan',['--fail-on','critical']).status).toBe(0);}
  expect(run('scan').stdout).toEqual(a.stdout);expect(run('check-findings').stdout).toEqual(b.stdout);expect(!a.stdout.includes(dir)).toBe(true);
  observations.push({id:fixture.id,exit:expected,status:v.status,findings:v.findings.length,report_sha256:hash(a.stdout)});
  if(fixture.id==='PY-UNSAFE-RNG'){accepted=a.stdout;detail=b.stdout;sarif=s.stdout;}
 }
 expect(accepted&&detail&&sarif).toBeTruthy();
 await rm(join(work,'src'),{recursive:true});await mkdir(join(work,'src'));await writeFile(join(work,'src','case.py'),await readFile(scenario.fixtures[0].path));
 const store=join(dir,'store'),restored=join(dir,'restored');
 const put=(path:string,wire:Buffer)=>call(['storage','put',path,'c30-operation','c30-report'],wire);
 expect(put(store,accepted!).status).toBe(0);expect(call(['storage','get',store,'c30-report']).stdout).toEqual(accepted);
 const manifest=await readFile(join(store,'manifest.json'));
 const backup=join(dir,'report.json');await writeFile(backup,accepted!,{mode:0o600});const pinned=hash(accepted!);
 const restore=async(path:string,pin:string)=>{const bytes=await readFile(path);if(hash(bytes)!==pin)throw Error('backup_digest_mismatch');validateDomainContract('result',bytes.toString());return put(restored,bytes);};
 await expect(restore(backup,'0'.repeat(64))).rejects.toThrow('backup_digest_mismatch');await expect(access(restored)).rejects.toThrow();
 expect(put(store,Buffer.from('{')).status).toBe(2);expect(await readFile(join(store,'manifest.json'))).toEqual(manifest);
 const baselineArgs=[...args('check-findings'),'--baseline'],key=randomBytes(32).toString('hex');
 const initial={schema_version:'1',config:cfg,key,entries:[] as object[]};const first=call(baselineArgs,JSON.stringify(initial));expect(first.status).toBe(0);
 const v=JSON.parse(first.stdout.toString()),finding=v.report.findings[0];initial.entries=[{finding_id:finding.id,pack_digest:finding.pack_digest,content_mac:v.baseline.decisions[0].content_mac,rationale:'Synthetic temporary exception',expires_at:v.baseline.evaluated_at+3600}];
 const saved=Buffer.from(JSON.stringify(initial));const basePath=join(dir,'baseline-private.json');await writeFile(basePath,saved,{mode:0o600});
 const baseline=call(baselineArgs,saved);expect(baseline.status).toBe(0);expect((await validateBaselineEvaluation(baseline.stdout.toString())).status).toBe('valid');expect(JSON.parse(baseline.stdout.toString()).baseline.suppressed_count).toBe(1);expect(baseline.stdout.includes(key)).toBe(false);
 const start=async(storeRoot:string)=>{child=spawn(process.execPath,['scripts/start-local.mjs','--port','0','--store',storeRoot],{stdio:['ignore','pipe','pipe']});const proc=child;const p=await new Promise<number>((ok,reject)=>{let data='';const timer=setTimeout(()=>reject(Error('startup deadline')),15000);proc.once('exit',()=>{clearTimeout(timer);reject(Error('startup exited'))});proc.once('error',e=>{clearTimeout(timer);reject(e)});proc.stdout!.on('data',chunk=>{data+=chunk;if(data.includes('\n')){clearTimeout(timer);try{const v=JSON.parse(data.split('\n')[0]);if(!Number.isInteger(v.port)||v.port<1||v.port>65535)throw Error('invalid port');ok(v.port)}catch(e){reject(e)}}})});const base='http://127.0.0.1:'+p;await expect.poll(async()=>{try{return (await fetch(base+'/api/v1/diagnostics/readiness',{signal:AbortSignal.timeout(3000)})).status}catch{return 0}},{timeout:15000}).toBe(200);return base};
 let base=await start(store);
 const external:string[]=[];page.on('request',r=>{if(r.method()!=='GET'||(!r.url().startsWith(base+'/')&&!r.url().startsWith('blob:')))external.push(r.url())});
 await page.goto(base);await expect(page.getByTestId('engine-health')).toContainText('Local Rust runtime ready.');
 const choose=(name:string,buffer:Buffer)=>page.getByLabel('Choose JSON file').setInputFiles({name,mimeType:'application/json',buffer});
 await choose('accepted.json',accepted!);await expect(page.getByTestId('report-findings-outcome')).toContainText(exp.rule_id);
 await choose('detail.json',detail!);const panel=page.getByTestId('stable-findings-outcome');await expect(panel).toContainText(exp.rule_id);
 const [download]=await Promise.all([page.waitForEvent('download'),page.getByRole('button',{name:'Download SARIF 2.1.0'}).click()]);const actual=JSON.parse(await readFile((await download.path())!,'utf8')),expected=JSON.parse(sarif!.toString());delete expected.runs[0].tool.driver.version;expect(actual).toEqual(expected);
 await choose('forged.json',Buffer.from('{"schema_version":"1","schema_version":"1"}'));await expect(page.getByRole('alert')).toContainText('Previous preview retained');
 await page.getByRole('button',{name:'Check readiness'}).click();await expect(page.getByTestId('readiness-outcome')).toContainText('All configured probes passed');
 expect(run('scan',['--cancel']).status).toBe(exp.cancel_exit);expect(run('scan',[],'{').status).toBe(exp.malformed_exit);expect(call(['scan','--config','-','--root',join(dir,'missing')],JSON.stringify(cfg)).status).toBe(exp.missing_exit);
 const marker=join(dir,'executed');await writeFile(join(work,'src','marker.py'),'open('+JSON.stringify(marker)+', "w").write("unsafe")\n');run('scan');await expect(access(marker)).rejects.toThrow();await rm(join(work,'src','marker.py'));
 await page.goto('about:blank');await stop(child);child=null;expect(call(['storage','get',store,'c30-report']).stdout).toEqual(accepted);
 expect(run('scan').stdout).toEqual(accepted);
 const corruptBackup=join(dir,'corrupt-backup.json');await writeFile(corruptBackup,Buffer.concat([accepted!,Buffer.from(' ')]),{mode:0o600});await expect(restore(corruptBackup,pinned)).rejects.toThrow('backup_digest_mismatch');await expect(access(restored)).rejects.toThrow();
 expect((await restore(backup,pinned)).status).toBe(0);
 const restoredInput=await readFile(basePath);expect(hash(restoredInput)).toBe(hash(saved));const restoredBase=join(dir,'restored-baseline-private.json');await writeFile(restoredBase,restoredInput,{mode:0o600,flag:'wx'});expect(await readFile(restoredBase)).toEqual(saved);
 const malformedBaseline=call(baselineArgs,'{');expect(malformedBaseline.status).toBe(2);expect(await readFile(restoredBase)).toEqual(saved);const restoredBaseline=call(baselineArgs,await readFile(restoredBase));expect(restoredBaseline.status).toBe(0);expect(JSON.parse(restoredBaseline.stdout.toString()).baseline.decisions).toEqual(JSON.parse(baseline.stdout.toString()).baseline.decisions);
 expect(call(['storage','get',restored,'c30-report']).stdout).toEqual(accepted);expect(await readFile(join(store,'manifest.json'))).toEqual(manifest);
 base=await start(restored);await page.goto(base);await choose('restored.json',call(['storage','get',restored,'c30-report']).stdout);await expect(page.getByTestId('report-findings-outcome')).toContainText(exp.rule_id);
 expect(external).toEqual([]);expect(await page.evaluate(()=>({local:localStorage.length,session:sessionStorage.length}))).toEqual({local:0,session:0});
 console.log('C30_CLONE_TO_VALUE_PASS '+JSON.stringify({fixtures:observations,restored_sha256:pinned,sarif_sha256:hash(sarif!),stable_sha256:hash(detail!),baseline_revalidated:true,negative_uat:true,no_source_execution:true,no_browser_upload:true,storage_restart_restore:true}));
 }finally{await stop(child);await rm(dir,{recursive:true,force:true})}
});
