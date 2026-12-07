// SPDX-License-Identifier: Apache-2.0
import {test,expect} from '@playwright/test';
test('C29 real local diagnostics distinguish unconfigured storage and retain scanner boundary',async({page})=>{
 await page.goto('/');await expect(page.getByTestId('engine-health')).toContainText('Local Rust runtime ready.');
 const requests:string[]=[];page.on('request',r=>{if(r.method()!=='GET'||new URL(r.url()).origin!==new URL(page.url()).origin)requests.push(r.url())});
 await page.getByRole('button',{name:'Check readiness'}).click();const report=page.getByTestId('readiness-outcome');await expect(report).toContainText('Not fully ready');await expect(report).toContainText('engine: ready');await expect(report).toContainText('providers: ready');await expect(report).toContainText('storage: not configured');await expect(report).toContainText('Scanner not available');expect(requests).toEqual([]);
});
