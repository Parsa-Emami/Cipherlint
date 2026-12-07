// SPDX-License-Identifier: Apache-2.0
import {spawnSync} from 'node:child_process';
import {mkdir,mkdtemp,readFile,readdir,writeFile,rm} from 'node:fs/promises';
import {resolve,join} from 'node:path';
import {tmpdir} from 'node:os';
import {generateKeyPairSync} from 'node:crypto';
import {fileURLToPath} from 'node:url';
import {digest,signProof,verifyProof,requiredSuites} from './runtime-proof.mjs';
const root=fileURLToPath(new URL('../',import.meta.url));
const out=resolve(root,'dist/runtime-ci');
const npm=process.env.C06_NPM_CLI;
if(!npm||!process.env.C05_DISK_FULL_ROOT)throw Error('Exact npm and isolated bounded ENOSPC mount are required; see ENGINE_TESTS.md');
const revision=Number(process.env.GITHUB_RUN_ID??process.env.C06_REVISION);
if(!Number.isSafeInteger(revision)||revision<1)throw Error('Positive runtime proof revision required');
await rm(out,{recursive:true,force:true});await mkdir(out,{recursive:true});
const logs=new Map(),suites=[];
function run(command,args,opts={}){
 const p=spawnSync(command,args,{cwd:root,encoding:'utf8',maxBuffer:16*1024*1024,timeout:300000,env:{...process.env,...opts.env}});
 if(p.error)throw p.error;
 const text=(p.stdout??'')+(p.stderr??'');
 process.stdout.write(text);
 if(p.status!==0)throw Error(command+' '+args.join(' ')+' failed: '+p.status);
 return text;
}
async function suite(name,action){
 if(requiredSuites[suites.length]!==name)throw Error('Unexpected suite order: '+name);
 const result=await action();
 const bytes=Buffer.from(result);await writeFile(join(out,name+'.log'),bytes);
 logs.set(name,bytes);suites.push({name,exit_code:0,sha256:digest(bytes)});
}
const npmRun=(...args)=>run(process.execPath,[npm,...args]);
const assert=(ok,msg)=>{if(!ok)throw Error(msg);};
const tap=(files,min)=>{
 const log=run(process.execPath,['--test','--test-reporter=tap',...files]);
 const n=Number(log.match(/^# tests (\d+)$/m)?.[1]),p=Number(log.match(/^# pass (\d+)$/m)?.[1]);
 assert(n>=min&&p===n&&/^# fail 0$/m.test(log)&&/^# skipped 0$/m.test(log)&&/^# todo 0$/m.test(log),'Missing, skipped or failed test collection: '+files.join(','));
 return log;
};
const collect=async dir=>(await readdir(resolve(root,dir))).filter(x=>x.endsWith('.test.mjs')).sort().map(x=>dir+'/'+x);
await suite('source',()=>run('python3',['scripts/verify_ci_source.py']));
const source=JSON.parse(await readFile(resolve(root,'dist/ci/source.json'),'utf8'));
const expected={commit:source.commit,tree:source.git_tree,source_identity:source.current_source_identity,revision};
await suite('toolchain',()=>{
 const n=run(process.execPath,['--version']).trim(),np=npmRun('--version').trim(),r=run('rustc',['--version']).trim(),c=run('cargo',['--version']).trim();
 assert(n==='v24.19.0'&&np==='11.9.0'&&r.startsWith('rustc 1.99.1 ')&&c.startsWith('cargo 1.99.1 '),'Unpinned toolchain');
 return [n,np,r,c,run('/usr/bin/sha256sum',['--version']),run(process.execPath,['-p','process.versions.openssl'])].join('\n');
});
await suite('resources',()=>run(process.execPath,['scripts/verify-resources.mjs'])+run('python3',['scripts/verify-active-lock.py'])+run(process.execPath,['scripts/verify-reference.mjs'])+tap(['tests/resources/resource-contract.test.mjs'],10));
await suite('setup',()=>npmRun('ci','--ignore-scripts','--no-audit','--no-fund')+npmRun('run','setup','--','--skip-install')+npmRun('run','doctor'));
await suite('setup-offline',()=>npmRun('run','setup','--','--skip-install','--offline'));
await suite('rust-discovery',()=>{
 const log=run('cargo',['test','--workspace','--locked','--offline','--','--list']);
 for(const name of ['actual_grammars','cancellation_and_deadline','actual_interruption_recovery','actual_disk_full_recovery','missing_manifest_preserves_accepted_bytes','policy_pass_and_violation_distinct','scan_valid_config_never_claims_success','cancel_and_stalled_input_are_bounded','invalid_utf8_args_and_symlink_root_fail_closed','explicit_writer_unlock_with_retained_descriptor','deterministic_order_and_ignore_prefixes','symlink_and_hardlink_escape_fail_closed','actual_file_and_total_budget_and_restart','descriptor_does_not_follow_replaced_source_path','ignored_subtree_is_not_opened_and_depth_is_bounded','actual_php_reference_pair_parses','ast_spans_and_parent_indices_are_exact','malformed_and_unsupported_have_explicit_coverage','resource_depth_node_and_source_limits','parser_cancellation_and_deadline','static_double_quoted_strings_supported_interpolation_not','actual_python_reference_pair_parses','python_ast_spans_and_parents','malformed_python_and_parse_gaps','python_resource_bounds_and_cancel','store_parent_symlink_has_no_side_effect','duplicate_manifest_keys_fail_closed','crypto_ir_five_roles_both_languages','crypto_ir_malformed_unsupported_and_unknown_explicit','crypto_ir_cancellation_and_fact_limit','flow_alias_and_entropy_both_languages','flow_scope_branch_and_unknown_effects','flow_shadowing_and_overwrite_are_conservative','flow_hash_summary_and_hop_limit','flow_bounds_and_invalid_source','rule_pack_reorder_digest_and_semantic_change','rule_pack_rejects_executable_duplicate_version_and_cycles','rule_pack_bounds_deadline_and_cancel','rule_evaluation_actual_flow_and_changed_origin','rule_dependencies_are_conjunctive_and_order_independent','rule_pack_rejects_positional_structs_and_duplicate_fields','randomness_c01_reference_pair_both_languages','randomness_sink_provenance_and_direct_calls','randomness_nonsecurity_and_ambiguous_never_match','randomness_semantic_change_and_limits','randomness_generator_shape_must_return_weak_bytes','randomness_python_import_identity_and_randbytes','randomness_import_rebinding_is_unknown','key_nonce_hardcoded_and_reused_both_languages','key_nonce_fresh_nonce_and_non_aead_negative','key_nonce_rekey_scope_and_unknown_barriers','key_nonce_fixed_python_aead_constructor_not_reuse','key_nonce_redacted_deterministic_and_resource_bounds','key_nonce_duplicate_python_bindings_and_shadowing_fail_closed','key_nonce_dynamic_mode_and_missing_tag_are_unresolved','randomness_unresolved_module_call_is_effect_barrier','password_and_checksum_contexts_both_languages','missing_import_and_shadowing_do_not_claim_findings','deterministic_bounds_and_redaction','hash_kdf_reordered_pack_and_changed_context','hash_kdf_resource_and_parser_limits','tls_positive_and_negative_both_languages','tls_suppression_is_explicit_and_visible','tls_unknown_and_shadowed_fail_closed','tls_deterministic_bounds_and_cancellation','finding_hash_collision_fails_closed','finding_stability_order_and_location','finding_exact_duplicates_and_invalid_inputs','sarif_stable_fingerprints_relative_locations_and_suppression','sarif_rejects_unsafe_paths_missing_evidence_and_limits','sarif_incomplete_not_clean','baseline_hmac_known_vector','baseline_expiry_changed_code_rule_and_incomplete','baseline_invalid_entries_and_keyed_content','hash_kdf_alias_escape_and_loop_rebinding_are_unresolved','budget_actual_address_space_cpu_and_core_limits','budget_actual_deadline_discards_partial_output','budget_actual_cancel_kills_worker_and_bounds_output','budget_actual_repeated_worker_recovery','ci_actual_binary_no_token_sarif_and_incomplete','tls_alias_provenance_and_false_clean_regression','c25_parser_ir_flow_seeded_mutation','c25_known_resource_and_cancellation_regressions','c26_native_relocated_binary_and_rule_digest','c27_actual_store_grant_scope_expiry_replay_no_mutation'])assert(log.includes(name+': test'),'Missing Rust test: '+name);
 return log;
});
await suite('rust',()=>{
 const log=run('cargo',['test','--workspace','--locked','--offline']);
 const counts=[...log.matchAll(/test result: ok\. (\d+) passed; 0 failed; 0 ignored/g)].map(m=>+m[1]);
 assert(counts.reduce((a,b)=>a+b,0)>=104&&counts.filter(n=>n>0).length>=6,'Missing Rust suites');
 const fuzz=run('cargo',['test','-p','cipherlint-core','--locked','--offline','--test','regressions','--','--nocapture']);assert(fuzz.includes('C25_PARSER_FUZZ_PASS seed=25c1202612070001 cases=768'),'Missing C25 actual fuzz campaign');const c38=run('cargo',['test','-p','cipherlint-core','--locked','--offline','--lib','portable::tests::c38_','--','--nocapture']);for(const phase of ['staged','blob_published','manifest_staged','manifest_published','lost_ack'])assert(c38.includes('C38_SIGKILL_BOUNDARY_PASS phase='+phase+' '),'Missing actual C38 SIGKILL phase '+phase);for(const kind of ['records','bytes'])assert(c38.includes('C38_LOGICAL_QUOTA_PASS kind='+kind+' '),'Missing actual C38 quota '+kind);return log+fuzz+c38;
});
await suite('runtime-lifecycle',()=>{const log=tap(['tests/web/local-launch.test.mjs','tests/web/engine-readiness.test.mjs','tests/web/network-boundaries.test.mjs'],13);assert(log.includes('C32_REAL_HTTP_RESTART_PASS')&&log.includes('C32_REAL_NON_LOOPBACK_DENIAL_PASS'),'Missing C32 real socket acceptance');assert(log.includes('C29_ACTUAL_READINESS_STORAGE_RESTART_PASS')&&log.includes('C29_WEB_BOUNDARY_PASS'),'Missing C29 actual readiness');return log;});
await suite('contracts',async()=>{
 const files=(await collect('tests/contracts')).filter(x=>!x.endsWith('/storage.test.mjs'));
 assert(files.includes('tests/contracts/domain-contracts.test.mjs'),'Required contract suite absent');return tap(files,32);
});
await suite('storage',()=>{const log=tap(['tests/contracts/storage.test.mjs'],2);const boundary=run('sh',['tests/release/security-provider.sh']);assert(boundary.includes('C33_REAL_PROVIDER_OUTAGE_BROWSER_PASS'),'Missing actual C33 provider outage browser');assert(boundary.includes('C30_ACTUAL_SCAN_PROVIDER_FAILURE_PASS'),'Missing C30 actual scan provider failure');assert(boundary.includes('C29_ACTUAL_PROVIDER_FAILURE_PASS'),'Missing C29 actual provider failure');assert(boundary.includes('C27_REAL_UID_PROVIDER_BOUNDARY_PASS'),'Missing actual UID/provider failure');return log+boundary;});
await suite('runtime-integration',async()=>{
 const files=await collect('tests/runtime');assert(files.includes('tests/runtime/runtime-ci.test.mjs')&&files.includes('tests/runtime/cli-contract.test.mjs'),'Required runtime integration absent');assert(files.includes('tests/runtime/discovery.test.mjs'),'Missing C08 runtime integration');assert(files.includes('tests/runtime/php-frontend.test.mjs'),'Missing C09 PHP frontend integration');assert(files.includes('tests/runtime/python-frontend.test.mjs'),'Missing C10 Python frontend integration');assert(files.includes('tests/runtime/crypto-ir.test.mjs'),'Missing C11 IR integration');assert(files.includes('tests/runtime/data-flow.test.mjs'),'Missing C12 flow integration');assert(files.includes('tests/runtime/rule-compiler.test.mjs'),'Missing C13 rule integration');assert(files.includes('tests/runtime/randomness.test.mjs'),'Missing C14 RNG integration');assert(files.includes('tests/runtime/key-nonce.test.mjs'),'Missing C15 key nonce integration');assert(files.includes('tests/runtime/hash-kdf.test.mjs'),'Missing C16 hash KDF integration');assert(files.includes('tests/runtime/tls.test.mjs'),'Missing C17 TLS integration');assert(files.includes('tests/runtime/findings.test.mjs'),'Missing C18 findings integration');assert(files.includes('tests/runtime/sarif.test.mjs'),'Missing C19 SARIF integration');
 const previous=process.env.C19_SARIF_SCHEMA,dir=await mkdtemp(join(tmpdir(),'cipherlint-c19-schema-'));
 try{
  const schema=previous??join(dir,'sarif-schema-2.1.0.json');
  const provenance=run('/usr/bin/python3',['scripts/validate-sarif.py',previous?'--check-schema':'--fetch',schema]);
  process.env.C19_SARIF_SCHEMA=schema;assert(files.includes('tests/runtime/baseline.test.mjs'),'Missing C20 baseline integration');assert(files.includes('tests/runtime/budget.test.mjs'),'Missing C21 resource integration');assert(files.includes('tests/runtime/pinned-ci.test.mjs'),'Missing C23 pinned binary integration');assert(files.includes('tests/runtime/quality.test.mjs'),'Missing C24 quality integration');assert(files.includes('tests/runtime/fuzz.test.mjs'),'Missing C25 runtime fuzz');assert(files.includes('tests/runtime/security.test.mjs'),'Missing C27 security UAT');assert(files.includes('tests/runtime/performance.test.mjs'),'Missing C28 actual smoke benchmark');assert(files.includes('tests/runtime/compatibility-proof.test.mjs'),'Missing C33 evidence replacement test');const log=tap(files,39);assert(log.includes('C33_EVIDENCE_REPLACEMENT_PASS'),'Missing C33 evidence replacement proof');assert(log.includes('C28_SMOKE_BENCHMARK_PASS'),'Missing actual smoke benchmark');assert(log.includes('C27_HTTP_ENGINE_BOUNDARY_PASS')&&log.includes('C27_CLI_BOUNDARY_PASS'),'Missing C27 real boundaries');assert(log.includes('C25_RUNTIME_FUZZ_PASS'),'Missing C25 real runtime fuzz');assert(log.includes('C24_QUALITY_MEASURED'),'Missing actual quality measurement');assert(log.includes('C23_PINNED_BINARY_CI_PASS'),'Missing actual pinned CI acceptance');assert(log.includes('C19_OFFICIAL_SARIF_SCHEMA_PASS'),'Missing actual upstream schema validation');return provenance+log;
 }finally{if(previous===undefined)delete process.env.C19_SARIF_SCHEMA;else process.env.C19_SARIF_SCHEMA=previous;await rm(dir,{recursive:true,force:true});}
});
await suite('enospc',()=>{
 const log=run('cargo',['test','-p','cipherlint-core','--locked','--offline','--test','portable','actual_disk_full_recovery','--','--exact','--nocapture']);
 assert(log.includes('C05_REAL_ENOSPC_RECOVERY_PASS')&&log.includes('1 passed; 0 failed'),'Real ENOSPC recovery absent');return log;
});
await suite('browser',()=>{
 const log=npmRun('run','test:browser');
 assert(Number(log.match(/(?:^|\n)\s*(\d+) passed \(/)?.[1])  >=33,'Missing browser domain tests');assert(log.includes('C34_REAL_ENGINE_UNAVAILABLE_INERT_TABLE_PASS'),'Missing C34 actual unavailable-engine inert table');assert(log.includes('C33_VIEWPORT_COMPATIBILITY_PASS')&&log.includes('"width":360')&&log.includes('"width":1440'),'Missing C33 actual viewport acceptance');assert(log.includes('C30_CLONE_TO_VALUE_PASS'),'Missing C30 actual local workflow');assert(log.includes('C22 actual findings stay local')&&log.includes('C22 rejects invalid imports')&&log.includes('C22 cancelled and superseded'),'Missing C22 privacy tests');return log;
});
const fixtures=new Map();
for(const phase of ['C01','C02','C03','C04','C05','C06','C07','C08','C09','C10','C11','C12','C13','C14','C15','C16','C17','C18','C19','C20','C21','C22','C23','C24','C25','C26','C27','C28','C29','C30','C31','C32','C33','C34','C35','C36','C37','C38','C39']){
 const dir='tests/fixtures/cipherlint/'+phase;
 for(const name of (await readdir(resolve(root,dir))).sort())fixtures.set(dir+'/'+name,await readFile(resolve(root,dir,name)));
}
fixtures.set('tests/scenarios/clone-to-value.json',await readFile(resolve(root,'tests/scenarios/clone-to-value.json')));
fixtures.set('tests/scenarios/target-workload.json',await readFile(resolve(root,'tests/scenarios/target-workload.json')));
fixtures.set('fuzz/fuzz_targets/parser.rs',await readFile(resolve(root,'fuzz/fuzz_targets/parser.rs')));
fixtures.set('benchmarks/corpus-manifest.json',await readFile(resolve(root,'benchmarks/corpus-manifest.json')));
const now=Date.now();
const payload={schema_version:1,purpose:'ephemeral-runtime-ci',...expected,issued_at:now,expires_at:now+3600000,suites,fixtures:Object.fromEntries([...fixtures].map(([p,b])=>[p,digest(b)])),scanner_ready:false};
const {privateKey,publicKey}=generateKeyPairSync('ed25519');
const trustedKey=publicKey.export({type:'spki',format:'pem'});
const proof=signProof(payload,privateKey);
const accepted=verifyProof(proof,{trustedKey,expected,logs,fixtures,now});
await writeFile(join(out,'proof.json'),JSON.stringify(proof,null,2)+'\n');
await writeFile(join(out,'ephemeral-public.pem'),trustedKey);
await writeFile(join(out,'source.json'),JSON.stringify(source,null,2)+'\n');
console.log(JSON.stringify({marker:'C06_RUNTIME_PROOF_PASS',...accepted,commit:expected.commit,tree:expected.tree,suites:suites.map(s=>s.name),fixture_sha256:payload.fixtures,scope:'ephemeral integrity test, not release provenance',scanner_ready:false}));
