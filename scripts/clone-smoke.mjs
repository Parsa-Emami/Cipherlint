import { spawn, spawnSync } from 'node:child_process';
import { mkdtemp, mkdir, rm, writeFile, readFile, readdir, access, symlink } from 'node:fs/promises';
import { createHash } from 'node:crypto';
import { once } from 'node:events';
import assert from 'node:assert/strict';
import { awaitLocalStartup } from './clone-startup.mjs';
import { tmpdir, release, cpus, totalmem } from 'node:os';
import { join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const root = fileURLToPath(new URL('../', import.meta.url));
const independent=process.argv.slice(2).includes('--independent');
if(process.argv.slice(2).some(x=>x!=='--independent'))throw Error('Unknown clone option');
const started=performance.now(), durations={}, failures=[];
const digest=b=>createHash('sha256').update(b).digest('hex');
const time=(name,action)=>{const start=performance.now();try{return action()}finally{durations[name]=Math.round(performance.now()-start)}};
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
  const sourceCommit=run('git',['rev-parse','HEAD'],root);
  const tree = run('git', ['write-tree'], root);
  let sourceProof=null;
  if(independent){
    assert.equal(process.env.GITHUB_JOB,'independent','Independent certification requires dedicated fresh runner job');
    assert.equal(tree,run('git',['rev-parse','HEAD^{tree}'],root));
    assert.equal(run('git',['status','--porcelain','--untracked-files=normal'],root),'');
    for(const p of ['node_modules','target','dist'])await assert.rejects(access(join(root,p)));
    assert.ok(process.env.C36_COLD_NPM_CACHE,'Missing isolated dependency cache');
    process.env.npm_config_cache=process.env.C36_COLD_NPM_CACHE;
    for(const v of ['CARGO_HOME','npm_config_cache']){assert.ok(process.env[v]);assert.deepEqual(await readdir(process.env[v]),[]);}
    run('python3',['scripts/verify_ci_source.py'],root);
    sourceProof=JSON.parse(await readFile(join(root,'dist/ci/source.json'),'utf8'));
    assert.equal(sourceProof.commit,sourceCommit);assert.equal(sourceProof.git_tree,tree);
  }
  const cloneStarted=performance.now();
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
  durations.clone_ms=Math.round(performance.now()-cloneStarted);
  if (!process.env.npm_execpath) throw new Error('Invoke through npm run test:clone.');
  const npm=(...args)=>run(process.execPath,[process.env.npm_execpath,...args],checkout);
  const scenario=JSON.parse(await readFile(join(checkout,'tests/scenarios/clone-to-value.json'),'utf8'));
  const expected=JSON.parse(await readFile(join(checkout,scenario.c36_acceptance.fixture),'utf8'));
  if(independent){
    const noTools=join(temp,'missing-tool-path');await mkdir(noTools,{mode:0o700});
    await symlink(process.execPath,join(noTools,'node'));
    const missing=spawnSync(process.execPath,['scripts/oss-bootstrap.mjs','setup','--skip-install'],{cwd:checkout,env:{...process.env,PATH:noTools},encoding:'utf8',timeout:30000});
    assert.ifError(missing.error);assert.equal(missing.status,expected.missing_prerequisite.exit);
    assert.ok(missing.stderr.includes(expected.missing_prerequisite.diagnostic));
    await assert.rejects(access(join(checkout,'dist/local-runtime.json')));
    failures.push({case:'missing_rustup',exit:missing.status,diagnostic:expected.missing_prerequisite.diagnostic,marker_absent:true});
  }
  const actualNpm=npm('--version');
  if(independent||process.env.C37_PINNED_CLONE==='1')assert.equal(actualNpm,'11.9.0','Pinned npm required for acceptance');
  time('setup_ms',()=>npm('run','setup'));
  const doctor=JSON.parse(time('doctor_ms',()=>run(process.execPath,['scripts/oss-bootstrap.mjs','doctor'],checkout)));
  assert.equal(doctor.status,'ready');assert.equal(doctor.runtimePrepared,true);
  if(independent)time('browser_prerequisites_ms',()=>npm('exec','--','playwright','install','--with-deps','chromium'));

  const guideLog=time('guide_ms',()=>run(process.execPath,['tests/release/guide-walkthrough.mjs'],checkout));
  if(!guideLog.includes('C34_GUIDE_WALKTHROUGH_PASS '))throw Error('Missing actual documented walkthrough');
  console.log(guideLog);
  const guide=JSON.parse(guideLog.split('\n').find(l=>l.includes('C34_GUIDE_WALKTHROUGH_PASS ')).split('C34_GUIDE_WALKTHROUGH_PASS ')[1]);
  assert.equal(guide.unsafe_exit,expected.unsafe_exit);assert.equal(guide.safe_exit,expected.safe_exit);assert.equal(guide.invalid_exit,expected.invalid_exit);assert.equal(guide.cancel_exit,expected.cancel_exit);assert.equal(guide.restored,true);
  const startup=performance.now();let port=0;
  server=spawn(process.execPath,independent?[process.env.npm_execpath,'start','--','--port','0']:['scripts/start-local.mjs','--port','0'],{cwd:checkout,stdio:['ignore','pipe','pipe'],detached:independent});
  server.stderr.on('data',chunk=>process.stderr.write(chunk));
  const ready=await awaitLocalStartup(server);
  port=ready.port;
  durations.startup_ms=Math.round(performance.now()-startup);
  const base = 'http://127.0.0.1:' + port;
  const request=path=>fetch(base+path,{signal:AbortSignal.timeout(5000)});
  const health = await request('/readyz');
  const state = await health.json();
  if (!health.ok || state.runtimeReady !== true || state.engineReady !== false || (await (await request('/api/v1/engine/health')).json()).scannerReady !== false || (await request('/api/v1/unimplemented')).status !== 503) {
    throw new Error('Incorrect readiness boundary');
  }
  if (!(await request('/')).ok) throw new Error('Workspace unavailable');
  // Run actual domain and browser acceptance inside the cloned checkout, not the producer tree.
  const logs=time('browser_ms',()=>npm('run','test:browser','--','tests/browser/clone-to-value.spec.ts'));
  const marker=logs.split('\n').find(l=>l.includes('C30_CLONE_TO_VALUE_PASS '));
  if(!marker||!(/1 passed/.test(logs)))throw Error('Missing actual clean-clone domain workflow proof');
  const proof=JSON.parse(marker.slice(marker.indexOf('{')));
  for(const k of expected.required_invariants)assert.equal(proof[k],true,k);
  assert.deepEqual(proof.fixtures.map(({id,exit,status,findings})=>({id,exit,status,findings})),expected.fixtures);
  console.log('C30_PRIVATE_INSTALL_PASS '+JSON.stringify({source_tree:tree,source_commit:sourceCommit,cloned_commit:commit,workflow:proof,scope:'real clean transport clone, setup, local CLI/browser, restart and restore'}));
  if(independent){
    const provider=time('provider_negative_ms',()=>run('/bin/sh',['tests/release/security-provider.sh'],checkout));
    for(const tag of expected.provider_markers)assert.ok(provider.includes(tag),tag);
    console.log(provider);
    failures.push({case:'actual_hash_provider_unavailable',exit:3,diagnostic:'provider_unavailable',browser_not_ready:true,old_data_preserved:true});
  }
  failures.push({case:'malformed_source',exit:guide.invalid_exit,diagnostic:'syntax_error'},{case:'malformed_config',exit:expected.malformed_exit,validated_by:'C30 browser assertions'},{case:'missing_scan_root',exit:expected.missing_exit,validated_by:'C30 browser assertions'});
  const result={source_commit:sourceCommit,source_tree:tree,cloned_commit:commit,source_identity:sourceProof?.current_source_identity??null,independent_fresh_runner:independent,runner:independent?{job:process.env.GITHUB_JOB,run_id:process.env.GITHUB_RUN_ID,kernel:release(),cpus:cpus().length,memory_bytes:totalmem(),disk:run('df',['-Pk',checkout],checkout).split('\n').at(-1)}:null,tools:{node:process.version,npm:actualNpm,rust:run('rustc',['--version'],checkout),cargo:run('cargo',['--version'],checkout)},durations:{...durations,total_ms:Math.round(performance.now()-started)},guide,workflow:proof,failures,fixture_sha256:Object.fromEntries(await Promise.all([scenario.c36_acceptance.fixture,...scenario.fixtures.map(x=>x.path)].map(async p=>[p,digest(await readFile(join(checkout,p)))]))),scope:independent?'separate dedicated fresh runner; empty application dependency caches; documented source setup and local workflow; not independent human contributor':'clean transport clone on existing host; not independent fresh host'};
  console.log((independent?'C36_INDEPENDENT_CLONE_PASS ':'C36_ONBOARDING_MEASUREMENT_CANDIDATE ')+JSON.stringify(result));
  if(independent||process.env.C37_PINNED_CLONE==='1'){
    const c37Path=scenario.c37_acceptance.fixture;
    const c37Bytes=await readFile(join(checkout,c37Path));
    const c37=JSON.parse(c37Bytes);
    assert.equal(actualNpm,c37.npm);
    for(const k of c37.required_invariants)assert.equal(proof[k],true);
    assert.equal(guide.invalid_exit,c37.invalid_exit);
    assert.equal(guide.cancel_exit,c37.cancel_exit);
    console.log('C37_PINNED_CLONE_REGRESSION_PASS '+JSON.stringify({source_commit:sourceCommit,source_tree:tree,source_identity:result.source_identity,independent,actual_npm:actualNpm,fixture_sha256:digest(c37Bytes),workflow:proof,failures,guide}));
  }
  console.log(JSON.stringify({
    passed: true, stagedTree: tree,
    proof: 'real git clone -> npm run setup -> supervised runtime and web startup', coreReady: false,
  }));
} finally {
  if (server && server.exitCode === null && server.signalCode === null && server.pid) {
    const exited=once(server,'exit');
    const stop=signal=>{try{if(independent)process.kill(-server.pid,signal);else server.kill(signal)}catch(e){if(e.code!=='ESRCH')throw e}};
    stop('SIGTERM');const timer=setTimeout(()=>stop('SIGKILL'),5000);
    try{await exited}finally{clearTimeout(timer)}
  }
  await rm(temp, { recursive: true, force: true });
}
