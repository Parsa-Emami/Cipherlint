import http from 'node:http';
import { readFile, realpath, stat, lstat, open } from 'node:fs/promises';
import { resolve, relative, extname, isAbsolute } from 'node:path';
import { constants } from 'node:fs';
import { pathToFileURL } from 'node:url';
import { createDiagnostics, webCheck } from './readiness.mjs';
import { validateRuntimeConfig } from '../apps/web/src/lib/runtime-config.mjs';

const types = { '.html': 'text/html; charset=utf-8', '.js': 'text/javascript; charset=utf-8', '.css': 'text/css; charset=utf-8', '.svg': 'image/svg+xml', '.png': 'image/png', '.webmanifest': 'application/manifest+json' };
const csp = "default-src 'none'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; manifest-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'; object-src 'none'";
// All responses, including static files, are private to the local session.
const LIMITS=Object.freeze({connections:64,requests:100,headers:16384,assetBytes:8*1024*1024});
const singleton=new Set(['host','origin','sec-fetch-site','content-length','transfer-encoding','expect','connection','upgrade']);
const proxyHeader=name=>name==='forwarded'||name.startsWith('x-forwarded-')||['x-real-ip','x-original-url','x-rewrite-url','via','x-original-host','x-original-uri'].includes(name);
const loopback=address=>['127.0.0.1','::1','::ffff:127.0.0.1'].includes(address??'');
export function createWebServer({ root, config, projectId, engineHealth, storeRoot, diagnosticBinary }) {
  const valid = validateRuntimeConfig(config, projectId);
  const publicRoot = resolve(root);
  const diagnose = createDiagnostics({root:publicRoot,engineHealth,storeRoot,binary:diagnosticBinary});
  const within = path => { const diff = relative(publicRoot, path); return diff !== '..' && !diff.startsWith('../') && !isAbsolute(diff); };
  const server=http.createServer({ requestTimeout: 15000, headersTimeout: 10000, keepAliveTimeout: 2000, maxHeaderSize: LIMITS.headers, connectionsCheckingInterval:1000, requireHostHeader:true }, async (req, res) => {
    res.setHeader('Content-Security-Policy', csp);
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('Referrer-Policy', 'no-referrer');
    res.setHeader('Permissions-Policy', 'camera=(), microphone=(), geolocation=()');
    res.setHeader('X-Frame-Options', 'DENY');
    res.setHeader('Cache-Control', 'no-store');
    res.setHeader('Cross-Origin-Resource-Policy','same-origin');
    res.setHeader('Cross-Origin-Opener-Policy','same-origin');
    const send = (status, body, type = 'application/json; charset=utf-8') => {
      res.writeHead(status, { 'Content-Type': type, 'Content-Length': Buffer.byteLength(body) });
      res.end(req.method === 'HEAD' ? undefined : body);
    };
    const deny=(status,code)=>{res.setHeader('Connection','close');send(status,JSON.stringify({error:code}));};
    const seen=new Set();
    for(let i=0;i<req.rawHeaders.length;i+=2){
      const name=req.rawHeaders[i].toLowerCase();
      if(singleton.has(name)&&seen.has(name)){deny(400,'duplicate_header');return}
      seen.add(name);
      if(proxyHeader(name)){deny(403,'invalid_authority');return}
    }
    if(req.httpVersion!=='1.1'||!seen.has('host')){deny(400,'invalid_protocol');return}
    const localAuthority = /^(?:localhost|127\.0\.0\.1|\[::1\])(?::([0-9]{1,5}))?$/i.exec(req.headers.host ?? '');
    if (!localAuthority || (localAuthority[1] && (Number(localAuthority[1]) < 1 || Number(localAuthority[1]) > 65535))) { send(403, '{"error":"invalid_host"}'); return; }
    // Local-only authority. Never delegate authorization to proxy-supplied headers.
    const actualPort = req.socket.localPort;
    if (!loopback(req.socket.localAddress) || !loopback(req.socket.remoteAddress)
        || Number(localAuthority[1] ?? 80) !== actualPort) {
      send(403, '{"error":"invalid_authority"}'); return;
    }
    const origin = req.headers.origin;
    if ((origin !== undefined && origin !== 'http://' + req.headers.host)
        || (req.headers['sec-fetch-site'] !== undefined && !['same-origin','none'].includes(req.headers['sec-fetch-site']))) {
      send(403, '{"error":"invalid_origin"}'); return;
    }
    if (!['GET', 'HEAD'].includes(req.method ?? '')) { res.setHeader('Allow','GET, HEAD');deny(405,'method_not_allowed');return; }
    if(seen.has('transfer-encoding')||seen.has('expect')||seen.has('upgrade')||(seen.has('content-length')&&req.headers['content-length']!=='0')){deny(400,'unexpected_body');return}
    let path;
    try {
      const target=req.url??'';
      if(target.length>2048||!target.startsWith('/')||target.startsWith('//')||target.includes('?')||target.includes('#')||/%(?:2f|5c|25|00)/i.test(target))throw Error();
      path=decodeURIComponent(target);
      if(!/^\/[A-Za-z0-9/_\-.]*$/.test(path)||path.includes('//')||path.split('/').some(part=>part.startsWith('.')))throw Error();
    } catch {deny(400,'invalid_path');return;}
    if (path === '/healthz') { send(200, '{"status":"ok","scope":"web-shell"}'); return; }
    if (path === '/api/v1/diagnostics/readiness') {
      try {const report=await diagnose();send(report.status==='ready'?200:503,JSON.stringify(report));}
      catch {send(503,'{"error":"diagnostics_unavailable"}');}
      return;
    }
    if (path === '/readyz') {
      try { if((await webCheck(publicRoot)).status!=='ready')throw Error(); if (engineHealth) { const d=await diagnose(); const runtimeReady=d.checks.find(c=>c.id==='engine').status==='ready'; const providersReady=d.checks.find(c=>c.id==='providers').status==='ready'; const storageReady=d.checks.find(c=>c.id==='storage').status==='ready'; const resourcesReady=d.checks.find(c=>c.id==='resources').status==='ready'; const ready=runtimeReady&&providersReady&&resourcesReady&&(!storeRoot||storageReady); send(ready?200:503, JSON.stringify({status:ready?'ready':'not_ready',scope:'local-runtime',runtimeReady,providersReady,storageReady,resourcesReady,engineReady:false,scannerReady:false})); } else send(200, '{"status":"ready","scope":"web-shell","engineReady":false}'); }
      catch { send(503, '{"status":"not_ready","scope":"web-shell"}'); }
      return;
    }
    if (path === '/api/v1/engine/health' && engineHealth) {
      try { send(200, JSON.stringify(await engineHealth())); }
      catch { send(503, '{"error":"engine_unavailable","runtimeReady":false,"scannerReady":false}'); }
      return;
    }
    if (path === '/api' || path.startsWith('/api/')) { send(503, '{"error":"engine_not_integrated"}'); return; }
    if (path === '/runtime-config.json') { send(200, JSON.stringify(valid)); return; }
    const asset = /^\/assets\/[A-Za-z0-9_-]+\.(?:js|css|svg|png|webmanifest)$/.test(path);
    if (!(asset || ['/', '/index.html', '/icon.svg', '/manifest.webmanifest', '/robots.txt'].includes(path))) { send(404, '{"error":"not_found"}'); return; }
    try {
      const rootPath=await realpath(publicRoot);
      if(rootPath!==publicRoot)throw Error();
      const filename=resolve(publicRoot,'.'+(path==='/'?'/index.html':path));
      if(!within(filename)||await realpath(filename)!==filename)throw Error();
      if(asset&&!(await lstat(resolve(publicRoot,'assets'))).isDirectory())throw Error();
      const handle=await open(filename,constants.O_RDONLY|constants.O_NOFOLLOW|constants.O_NONBLOCK);
      let bytes;
      try{const before=await handle.stat();if(!before.isFile()||before.size>LIMITS.assetBytes)throw Error();
        bytes=Buffer.alloc(before.size);let offset=0;while(offset<bytes.length){const {bytesRead}=await handle.read(bytes,offset,bytes.length-offset,offset);if(!bytesRead)throw Error();offset+=bytesRead}
        const after=await handle.stat();if(after.size!==before.size||after.mtimeMs!==before.mtimeMs||after.ctimeMs!==before.ctimeMs)throw Error();
      }finally{await handle.close()}
      res.writeHead(200, {'Content-Type':types[extname(filename)]??'application/octet-stream','Content-Length':bytes.length});
      res.end(req.method==='HEAD'?undefined:bytes);
    } catch { send(404, '{"error":"not_found"}'); }
  });
  server.maxConnections=LIMITS.connections;
  server.maxRequestsPerSocket=LIMITS.requests;
  server.maxHeadersCount=0; // do not silently truncate security-relevant raw headers; byte cap remains
  server.setTimeout(15000,socket=>socket.destroy());
  server.on('checkContinue',(req,res)=>{res.writeHead(417,{'Connection':'close','Cache-Control':'no-store','Content-Length':0});res.end()});
  server.on('checkExpectation',(req,res)=>{res.writeHead(417,{'Connection':'close','Cache-Control':'no-store','Content-Length':0});res.end()});
  for(const event of ['upgrade','connect'])server.on(event,(_req,socket)=>socket.destroy());
  server.on('clientError',(_err,socket)=>{if(socket.writable)socket.end('HTTP/1.1 400 Bad Request\r\nConnection: close\r\nCache-Control: no-store\r\nContent-Length: 0\r\n\r\n');else socket.destroy()});
  return server;
}

if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href) {
  try {
  const args = process.argv.slice(2);
  const options = { host: '127.0.0.1', port: '4173', root: 'dist/web', config: 'ops/web/runtime-config.json' };
  for (let i = 0; i < args.length; i += 2) {
    const key = args[i].slice(2);
    if (!args[i].startsWith('--') || !Object.hasOwn(options, key) || !args[i + 1]) throw new Error('Usage: node scripts/serve-web.mjs [--host 127.0.0.1] [--port 4173] [--root dist/web] [--config path]');
    options[key] = args[i + 1];
  }
  if (!['127.0.0.1', '::1'].includes(options.host)) throw new Error('Only direct loopback HTTP is supported by this profile.');
  if (!/^\d+$/.test(options.port) || +options.port < 0 || +options.port > 65535) throw new Error('Invalid port.');
  const product = JSON.parse(await readFile(new URL('../ops/web/brand.json', import.meta.url), 'utf8'));
  const config = JSON.parse(await readFile(resolve(options.config), 'utf8'));
  await stat(resolve(options.root, 'index.html'));
  const server = createWebServer({ root: options.root, config, projectId: product.slug });
  server.on('error', error => { console.error(error.code==='EADDRINUSE'?'EADDRINUSE':'Web startup failed'); process.exitCode = 1; });
  server.listen(+options.port, options.host, () => console.log(JSON.stringify({ service: product.slug + '-web', host: options.host, port: server.address().port, engineReady: false })));
  for (const signal of ['SIGINT', 'SIGTERM']) process.once(signal, () => {
    server.close(() => process.exit(0));
    setTimeout(() => { server.closeAllConnections(); process.exit(1); }, 10000).unref();
  });
  } catch { console.error('Web startup failed; verify local configuration and built assets.'); process.exitCode=1; }
}
