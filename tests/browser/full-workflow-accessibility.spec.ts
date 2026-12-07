// SPDX-License-Identifier: Apache-2.0
import {test,expect,type Page,type Locator} from '@playwright/test';
import {spawnSync} from 'node:child_process';
import {openSync,closeSync,writeFileSync} from 'node:fs';
import {readFile,mkdtemp,mkdir,writeFile,rm,access} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {join,resolve} from 'node:path';
import {createHash} from 'node:crypto';
const root='tests/fixtures/cipherlint/C33/';
const hash=(b:Buffer)=>createHash('sha256').update(b).digest('hex');
const call=(args:string[],input:Buffer|string='')=>{const r=spawnSync(resolve('target/debug/cipherlint'),args,{input,timeout:20000,maxBuffer:1048576,env:{PATH:'/usr/bin:/bin',LANG:'C.UTF-8'}});expect(r.error).toBeUndefined();return r};
async function keyboard(page:Page,target:Locator){for(let i=0;i<100;i++){if(await target.evaluate(e=>document.activeElement===e))return;await page.keyboard.press('Tab')}throw Error('Keyboard target unreachable')}
async function choose(page:Page,name:string,wire:Buffer|string){await page.getByLabel('Choose JSON file').setInputFiles({name,mimeType:'application/json',buffer:Buffer.from(wire)});}
async function noOverflow(page:Page){expect(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth)).toBe(true)}
for(const width of [360,1440])test('C33 actual reference keyboard/table and N-1 compatibility '+width,async({page})=>{
 test.setTimeout(90000);await page.setViewportSize({width,height:900});
 const dir=await mkdtemp(join(tmpdir(),'c33-'));try{
 const exp=JSON.parse(await readFile(root+'expected.json','utf8'));const legacy=await readFile(root+'legacy-report.json');expect(legacy).toEqual(await readFile('tests/fixtures/cipherlint/C05/report.json'));
 const digest=call(['findings-digest']);expect(digest.status).toBe(0);
 const cfg={schema_version:'1',request_id:'c30-reference',targets:['src'],languages:['python','php'],rule_pack_digest:digest.stdout.toString().trim(),limits:{max_file_bytes:2097152,max_total_bytes:104857600,max_files:128,deadline_ms:20000}};
 const work=join(dir,'source');await mkdir(join(work,'src'),{recursive:true});const file=join(work,'src','case.py');
 const run=(cmd:string,extra:string[]=[])=>{
  if(!extra.includes('--cancel'))return call([cmd,'--config','-','--root',work,...extra],JSON.stringify(cfg));
  // Cancellation can close stdin before spawnSync writes a pipe. Use the
  // same configuration via a private regular file, not a suppressed EPIPE.
  const path=join(dir,'cancel-config.json');writeFileSync(path,JSON.stringify(cfg),{mode:0o600,flag:'wx'});
  const fd=openSync(path,'r');
  try{const r=spawnSync(resolve('target/debug/cipherlint'),[cmd,'--config','-','--root',work,...extra],{stdio:[fd,'pipe','pipe'],timeout:20000,maxBuffer:1048576,env:{PATH:'/usr/bin:/bin',LANG:'C.UTF-8'}});expect(r.error).toBeUndefined();return r;}finally{closeSync(fd);}
 };
 await writeFile(file,await readFile('tests/fixtures/cipherlint/C01/unsafe.py'));
 const report=run('scan'),stable=run('check-findings'),sarif=run('check-findings',['--format','sarif']);expect(report.status).toBe(1);expect(stable.status).toBe(0);expect(sarif.status).toBe(0);
 expect(hash(report.stdout)).toBe(exp.report_sha256);expect(hash(stable.stdout)).toBe(exp.stable_sha256);expect(hash(sarif.stdout)).toBe(exp.sarif_sha256);
 const store=join(dir,'store');expect(call(['storage','put',store,'c33-legacy','legacy'],legacy).status).toBe(0);expect(call(['storage','get',store,'legacy']).stdout).toEqual(legacy);
 expect(call(['storage','put',store,'c33-current','current'],report.stdout).status).toBe(0);expect(call(['storage','get',store,'current']).stdout).toEqual(report.stdout);
 const requests:string[]=[];page.on('request',r=>{if(r.method()!=='GET'||new URL(r.url()).origin!=='http://127.0.0.1:4173'||new URL(r.url()).search)requests.push(r.url())});
 await page.goto('/');await expect(page.getByTestId('engine-health')).toContainText('Local Rust runtime ready.');await expect(page.getByText('No report selected.')).toBeVisible();await noOverflow(page);
 await page.keyboard.press('Tab');await expect(page.getByRole('link',{name:'Skip to content'})).toBeFocused();await page.keyboard.press('Enter');await expect(page.locator('main')).toBeFocused();
 const input=page.getByLabel('Choose JSON file');await keyboard(page,input);await choose(page,'legacy.json',legacy);
 const old=page.getByTestId('report-findings-outcome');await expect(old).toContainText(exp.legacy_rule);await expect(old).toContainText('Imported evidence is not authenticated');
 await choose(page,'current.json',stable.stdout);const panel=page.getByTestId('stable-findings-outcome');await expect(panel).toContainText(exp.current_rule);
 const detail=panel.locator('.finding-row summary').first();await keyboard(page,detail);await page.keyboard.press('Enter');await expect(panel).toContainText('Matched facts:');await expect(panel).toContainText('Remediation');await noOverflow(page);
 const tableButton=panel.getByRole('button',{name:'Finding table'});await keyboard(page,tableButton);await page.keyboard.press('Enter');await expect(tableButton).toHaveAttribute('aria-pressed','true');
 const table=panel.getByRole('table');await expect(table).toContainText(exp.current_rule);const finding=JSON.parse(stable.stdout.toString()).findings[0];await expect(table).toContainText(finding.id);await expect(table).toContainText(finding.remediation);await expect(table).toContainText(finding.limitation);await expect(table.getByRole('columnheader')).toHaveCount(6);await noOverflow(page);
 const region=panel.getByRole('region',{name:'Finding table scroll area'});await keyboard(page,region);await expect(region).toBeFocused();if(width===360){await page.keyboard.press('ArrowRight');await expect.poll(()=>region.evaluate(e=>e.scrollLeft)).toBeGreaterThan(0)}
 const filter=panel.getByLabel('Search findings');await keyboard(page,filter);await page.keyboard.type('not-a-finding');await expect(panel).toContainText('No findings match these filters.');const reset=panel.getByRole('button',{name:'Reset filters'});await keyboard(page,reset);await page.keyboard.press('Enter');await expect(table).toBeVisible();
 for(const format of ['JSON','SARIF 2.1.0']){const button=panel.getByRole('button',{name:'Download '+format,exact:true});await keyboard(page,button);const [download]=await Promise.all([page.waitForEvent('download'),page.keyboard.press('Enter')]);const b=await readFile((await download.path())!);if(format==='JSON')expect(b).toEqual(stable.stdout);else{const e=JSON.parse(sarif.stdout.toString());delete e.runs[0].tool.driver.version;expect(JSON.parse(b.toString())).toEqual(e)}}
 for(const [name,wire] of [['empty.json',''],['invalid.json','{'],['future.json',JSON.stringify({...JSON.parse(stable.stdout.toString()),schema_version:'2'})]]){await choose(page,name,wire);await expect(page.getByRole('alert')).toContainText('Previous preview retained');await expect(page.getByRole('heading',{name:'current.json'})).toBeVisible()}
 // Delayed native file read is the only simulated timing; actual validation and UI state remain real.
 await page.evaluate(()=>{const original=File.prototype.arrayBuffer;File.prototype.arrayBuffer=async function(){if(this.name==='interrupted.json')await new Promise(r=>setTimeout(r,500));return original.call(this)}});
 await choose(page,'interrupted.json',legacy);const cancel=page.getByRole('button',{name:'Cancel import'});await expect(cancel).toBeVisible();await keyboard(page,cancel);await page.keyboard.press('Enter');await expect(input).toBeFocused();await expect(page.getByRole('alert')).toContainText('Import cancelled');await expect(panel).toBeVisible();
 await writeFile(file,await readFile('tests/fixtures/cipherlint/C01/safe.py'));const safe=run('scan');expect(safe.status).toBe(0);await choose(page,'safe.json',safe.stdout);await expect(old).toContainText('This report contains no findings.');
 await writeFile(file,await readFile('tests/fixtures/cipherlint/C01/invalid.py'));const invalid=run('scan');expect(invalid.status).toBe(3);await choose(page,'invalid-syntax.json',invalid.stdout);await expect(old).toContainText('Incomplete or unverified coverage');
 const marker=join(dir,'executed');await writeFile(file,'open('+JSON.stringify(marker)+',"w").write("unsafe")\n');run('scan');await expect(access(marker)).rejects.toThrow();const cancelled=run('scan',['--cancel']);expect(cancelled.status).toBe(4);await choose(page,'cancelled.json',cancelled.stdout);await expect(page.getByRole('alert')).toContainText('Previous preview retained');
 const clear=page.getByRole('button',{name:'Clear preview'});await keyboard(page,clear);await page.keyboard.press('Enter');await expect(input).toBeFocused();await expect(page.getByText('No report selected.')).toBeVisible();await noOverflow(page);
 expect(requests).toEqual([]);expect(await page.evaluate(()=>[localStorage.length,sessionStorage.length])).toEqual([0,0]);
 console.log('C33_VIEWPORT_COMPATIBILITY_PASS '+JSON.stringify({width,report_sha256:hash(report.stdout),stable_sha256:hash(stable.stdout),sarif_sha256:hash(sarif.stdout),legacy_sha256:hash(legacy),keyboard:true,table:true,no_page_overflow:true,no_source_execution:true,no_upload:true}));
 }finally{await rm(dir,{recursive:true,force:true})}
});
