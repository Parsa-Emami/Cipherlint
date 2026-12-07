import { spawn, spawnSync } from 'node:child_process';
import { mkdtemp, mkdir, rm, writeFile } from 'node:fs/promises';
import { createServer } from 'node:net';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const root = fileURLToPath(new URL('../', import.meta.url));
const started=performance.now();
const durations={};
const temp = await mkdtemp(join(tmpdir(), 'oss-clone-'));
let server;

function run(command, args, cwd, options = {}) {
  const result = spawnSync(command, args, {
    cwd, encoding: 'utf8', maxBuffer: 8 * 1024 * 1024, timeout: 480000, ...options,
  });
  if (result.status !== 0) {
    throw new Error(`${command} failed: ${result.stdout ?? ''}${result.stderr ?? result.error?.message ?? ''}`);
  }
  return result.stdout.trim();
}

try {
  // Test the index so contributors can verify a proposed commit before pushing.
  const tree = run('git', ['write-tree'], root);
  const identity = {
    ...process.env,
    GIT_AUTHOR_NAME: 'Clone smoke', GIT_AUTHOR_EMAIL: 'clone@example.invalid',
    GIT_COMMITTER_NAME: 'Clone smoke', GIT_COMMITTER_EMAIL: 'clone@example.invalid',
  };
  const commit = run('git', ['commit-tree', tree, '-m', 'temporary staged source proof'], root, { env: identity });

  // Advertise the snapshot from an isolated repository. No source refs change;
  // a real transport clone collects every object, even from a shallow checkout.
  const source = join(temp, 'source.git');
  run('git', ['init', '--bare', '--quiet', source], temp);
  const objects = resolve(root, run('git', ['rev-parse', '--git-path', 'objects'], root));
  await mkdir(join(source, 'objects', 'info'), { recursive: true });
  await writeFile(join(source, 'objects', 'info', 'alternates'), objects + '\n');
  run('git', ['--git-dir=' + source, 'update-ref', 'refs/heads/snapshot', commit], temp);
  const checkout = join(temp, 'checkout');
  run('git', ['clone', '--quiet', '--no-local', '--branch', 'snapshot', source, checkout], temp);
  if (run('git', ['rev-parse', 'HEAD^{tree}'], checkout) !== tree) throw new Error('Cloned tree differs from index');
  if (!process.env.npm_execpath) throw new Error('Invoke through npm run test:clone.');
  const setupStarted=performance.now();
  run(process.execPath, [process.env.npm_execpath, 'run', 'setup'], checkout);
  durations.setup_ms=Math.round(performance.now()-setupStarted);

  const guideStarted=performance.now();
  const guideLog=run(process.execPath,['tests/release/guide-walkthrough.mjs'],checkout);
  if(!guideLog.includes('C34_GUIDE_WALKTHROUGH_PASS '))throw Error('Missing actual documented walkthrough');
  console.log(guideLog);
  durations.guide_ms=Math.round(performance.now()-guideStarted);
  let port=0;
  server=spawn(process.execPath,['scripts/start-local.mjs','--port',String(port)],{cwd:checkout,stdio:['ignore','pipe','pipe']});
  server.stderr.on('data',chunk=>process.stderr.write(chunk));
  await new Promise((ok,reject)=>{
    const timer=setTimeout(()=>reject(Error('Startup deadline')),15000);
    let data='';
    server.once('error',e=>{clearTimeout(timer);reject(e);});
    server.once('exit',()=>{clearTimeout(timer);reject(Error('Server exited'));});
    server.stdout.on('data',chunk=>{data+=chunk.toString();if(data.includes('\n')){clearTimeout(timer);try{const state=JSON.parse(data.trim());if(!Number.isInteger(state.port)||state.port<1||state.port>65535||state.runtimeReady!==true)throw Error('Invalid launch');port=state.port;ok();}catch(e){reject(e);}}});
  });
  const base = 'http://127.0.0.1:' + port;
  const health = await fetch(base + '/readyz');
  const state = await health.json();
  if (!health.ok || state.runtimeReady !== true || state.engineReady !== false || (await (await fetch(base + '/api/v1/engine/health')).json()).scannerReady !== false || (await fetch(base + '/api/v1/unimplemented')).status !== 503) {
    throw new Error('Incorrect readiness boundary');
  }
  if (!(await fetch(base)).ok) throw new Error('Workspace unavailable');
  // Run actual domain and browser acceptance inside the cloned checkout, not the producer tree.
  const browserStarted=performance.now();
  const logs=run(process.execPath,[process.env.npm_execpath,'run','test:browser','--','tests/browser/clone-to-value.spec.ts'],checkout);
  const marker=logs.split('\n').find(l=>l.includes('C30_CLONE_TO_VALUE_PASS '));
  if(!marker||!(/1 passed/.test(logs)))throw Error('Missing actual clean-clone domain workflow proof');
  durations.browser_ms=Math.round(performance.now()-browserStarted);
  console.log('C30_PRIVATE_INSTALL_PASS '+JSON.stringify({source_tree:tree,source_commit:run('git',['rev-parse','HEAD'],root),cloned_commit:commit,workflow:JSON.parse(marker.slice(marker.indexOf('{'))),scope:'real clean transport clone, setup, local CLI/browser, restart and restore'}));
  const proof=JSON.parse(marker.slice(marker.indexOf('{')));
  if(proof.no_source_execution!==true||proof.storage_restart_restore!==true||proof.negative_uat!==true||proof.no_browser_upload!==true)throw Error('Incomplete onboarding workflow evidence');
  console.log('C36_ONBOARDING_MEASUREMENT_CANDIDATE '+JSON.stringify({source_commit:run('git',['rev-parse','HEAD'],root),source_tree:tree,node:process.version,durations:{...durations,total_ms:Math.round(performance.now()-started)},workflow:proof,scope:'clean transport clone on existing host; not independent fresh host certification'}));
  console.log(JSON.stringify({
    passed: true, stagedTree: tree,
    proof: 'real git clone -> npm run setup -> supervised runtime and web startup', coreReady: false,
  }));
} finally {
  if (server && server.exitCode === null && server.signalCode === null && server.pid) {
    server.kill('SIGTERM');
    await new Promise(accept => server.once('exit', accept));
  }
  await rm(temp, { recursive: true, force: true });
}
