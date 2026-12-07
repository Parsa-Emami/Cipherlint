// SPDX-License-Identifier: Apache-2.0
import {test,expect} from '@playwright/test';
import {spawnSync} from 'node:child_process';import {mkdtemp,rm} from 'node:fs/promises';import {tmpdir} from 'node:os';import {resolve} from 'node:path';
test('C28 actual smoke report is local and contradictory measurement rejected',async({page})=>{
 test.setTimeout(120000);const dir=await mkdtemp(resolve(tmpdir(),'c28-browser-'));
 try{
 const p=spawnSync(process.execPath,['scripts/benchmark-local.mjs','--binary',resolve('target/debug/cipherlint'),'--work-dir',dir,'--profile','smoke'],{timeout:90000,maxBuffer:1048576});expect(p.status,p.stderr.toString()).toBe(0);
 await page.goto('/');await expect(page.getByTestId('engine-health')).toContainText('Local Rust runtime ready.');
 const requests:string[]=[];page.on('request',r=>{if(r.method()!=='GET'||new URL(r.url()).pathname!=='/api/v1/engine/health')requests.push(r.url())});
 const choose=(name:string,buffer:Buffer)=>page.getByLabel('Choose JSON file').setInputFiles({name,mimeType:'application/json',buffer});
 await choose('performance.json',p.stdout);const panel=page.getByTestId('performance-outcome');await expect(panel).toContainText('Smoke measurement — not target certification');await expect(panel).toContainText('31 samples');await expect(panel).toContainText('file_size_limit');await expect(panel).toContainText('Recovery output matched');
 const bad=JSON.parse(p.stdout.toString());bad.profile='target';await choose('forged.json',Buffer.from(JSON.stringify(bad)));await expect(page.getByRole('alert')).toContainText('Previous preview retained');await expect(panel).toBeVisible();expect(requests).toEqual([]);
 }finally{await rm(dir,{recursive:true,force:true})}
});
