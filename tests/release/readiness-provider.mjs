// SPDX-License-Identifier: Apache-2.0
// Run under the existing isolated mount namespace with the real OS hash provider disabled.
import assert from 'node:assert/strict';
import {once} from 'node:events';
import {readFile} from 'node:fs/promises';
import {launchEngine,root} from '../../scripts/engine-runtime.mjs';
import {createWebServer} from '../../scripts/serve-web.mjs';
import {validateReadinessReport} from '../../apps/web/src/lib/readiness-report.mjs';
const engine=launchEngine();let server;
try{
 const h=await engine.health();assert.equal(h.runtimeReady,true);
 server=createWebServer({root:root+'dist/web',projectId:'cipherlint',config:{projectId:'cipherlint',apiBasePath:'/api',engineEnabled:false,maxPreviewBytes:1048576},engineHealth:()=>engine.health(),storeRoot:process.argv[2]});
 server.listen(0,'127.0.0.1');await once(server,'listening');const base='http://127.0.0.1:'+server.address().port;
 const r=await fetch(base+'/api/v1/diagnostics/readiness');assert.equal(r.status,503);const wire=await r.text();assert.ok(wire.length<=4096);assert.ok(!wire.includes(process.argv[2]));
 const v=validateReadinessReport(JSON.parse(wire));assert.equal(v.checks.find(c=>c.id==='engine').status,'ready');assert.equal(v.checks.find(c=>c.id==='providers').code,'provider_unavailable');assert.equal(v.checks.find(c=>c.id==='storage').code,'provider_unavailable');assert.equal((await fetch(base+'/readyz')).status,503);assert.equal((await fetch(base+'/healthz')).status,200);
 console.log('C29_ACTUAL_PROVIDER_FAILURE_PASS');
}finally{if(server){server.closeAllConnections();await new Promise(r=>server.close(r))}await engine.stop()}
