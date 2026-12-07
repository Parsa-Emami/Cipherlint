// SPDX-License-Identifier: Apache-2.0
import input from '../../../../contracts/input.schema.json' with {type:'json'};
import result from '../../../../contracts/result.schema.json' with {type:'json'};
import baselineEvaluation from '../../../../contracts/baseline-evaluation.schema.json' with {type:'json'};
import stableFindings from '../../../../contracts/stable-findings.schema.json' with {type:'json'};
import tlsVerification from '../../../../contracts/tls-verification.schema.json' with {type:'json'};
import hashKdf from '../../../../contracts/hash-kdf.schema.json' with {type:'json'};
import keyNonce from '../../../../contracts/key-nonce.schema.json' with {type:'json'};
import weakRandomness from '../../../../contracts/weak-randomness.schema.json' with {type:'json'};
import rulePack from '../../../../contracts/rule-pack.schema.json' with {type:'json'};
import ruleEvaluation from '../../../../contracts/rule-evaluation.schema.json' with {type:'json'};
import dataFlow from '../../../../contracts/data-flow.schema.json' with {type:'json'};
import cryptoIr from '../../../../contracts/crypto-ir.schema.json' with {type:'json'};
import pythonSyntax from '../../../../contracts/python-syntax.schema.json' with {type:'json'};
import phpSyntax from '../../../../contracts/php-syntax.schema.json' with {type:'json'};
import inventory from '../../../../contracts/inventory.schema.json' with {type:'json'};
import cliError from '../../../../contracts/cli-error.schema.json' with {type:'json'};
import policy from '../../../../contracts/policy.schema.json' with {type:'json'};
const patterns=new Map();
const scalar=s=>{for(const c of s){const n=c.codePointAt(0);if(n>=0xd800&&n<=0xdfff)fail('invalid_json');}return s;};
const fail=code=>{const e=new Error(code);e.code=code;throw e;};
const req=ok=>{if(!ok)fail('invalid_contract');};
const within=(n,min,max)=>(min===undefined||n>=min)&&(max===undefined||n<=max);
const pathOk=p=>p.split('/').every(x=>x&&x!=='.'&&x!=='..');
export function parseContractJson(text){
 if(new TextEncoder().encode(text).length>1048576)fail('size_limit');
 // Scan tokens and reject duplicate keys before returning the native parsed value.
 let pos=0,nodes=0;
 const ws=()=>{while(pos<text.length&&/[\t\n\r ]/.test(text[pos]))pos++;};
 function string(){ws();const start=pos;if(text[pos++]!=='"')fail('invalid_json');while(pos<text.length){const c=text[pos++];if(c==='\\'){pos++;continue;}if(c==='"'){try{return scalar(JSON.parse(text.slice(start,pos)));}catch{fail('invalid_json');}}}fail('invalid_json');}
 function value(depth){ws();if(++nodes>20000||depth>32)fail('size_limit');const c=text[pos];
  if(c==='{'){pos++;ws();const keys=new Set();if(text[pos]==='}'){pos++;return;}for(;;){const k=string();if(keys.has(k))fail('invalid_json');keys.add(k);ws();if(text[pos++]!==':')fail('invalid_json');value(depth+1);ws();const d=text[pos++];if(d==='}')return;if(d!==',')fail('invalid_json');}}
  if(c==='['){pos++;ws();if(text[pos]===']'){pos++;return;}for(;;){value(depth+1);ws();const d=text[pos++];if(d===']')return;if(d!==',')fail('invalid_json');}}
  if(c==='"'){string();return;}
  const token=/(?:true|false|null|-?(?:0|[1-9]\d*)(?:\.\d+)?(?:[eE][+-]?\d+)?)/y;token.lastIndex=pos;const m=token.exec(text);if(!m)fail('invalid_json');pos+=m[0].length;
 }
 value(0);ws();if(pos!==text.length)fail('invalid_json');
 try{return JSON.parse(text);}catch{fail('invalid_json');}
}
function shape(v,s){
 if(Object.hasOwn(s,'const'))return req(v===s.const);
 if(s.enum)return req(s.enum.includes(v));
 switch(s.type){
 case 'object':req(v!==null&&typeof v==='object'&&!Array.isArray(v));for(const k of s.required)req(Object.hasOwn(v,k));for(const [k,x] of Object.entries(v)){req(Object.hasOwn(s.properties,k));shape(x,s.properties[k]);}break;
 case 'array':req(Array.isArray(v)&&within(v.length,s.minItems,s.maxItems));if(s.uniqueItems)req(new Set(v.map(x=>JSON.stringify(x))).size===v.length);for(const x of v)shape(x,s.items);break;
 case 'string':req(typeof v==='string'&&within([...v].length,s.minLength,s.maxLength));if(s.pattern){if(!patterns.has(s.pattern))patterns.set(s.pattern,new RegExp(s.pattern));req(patterns.get(s.pattern).exec(v)?.[0]===v);}break;
 case 'integer':req(Number.isSafeInteger(v)&&within(v,s.minimum,s.maximum));break;
 case 'boolean':req(typeof v==='boolean');break;
 default:fail('invalid_contract');
 }
}
export function validateDomainContract(kind,text){
 const v=parseContractJson(text);
 if(!v||typeof v!=='object'||!Object.hasOwn(v,'schema_version'))fail('invalid_contract');
 if(v.schema_version!=='1')fail('unsupported_version');
 if(kind==='input'){shape(v,input);req(v.targets.every(pathOk)&&v.targets.length<=v.limits.max_files&&v.limits.max_file_bytes<=v.limits.max_total_bytes);}
 else if(kind==='result'){shape(v,result);const c=v.coverage;
 req(c.files_discovered===c.files_analyzed+c.files_skipped+c.files_failed&&c.complete===(v.status==='complete'));
 if(v.status==='complete')req(c.files_analyzed>0&&c.files_skipped===0&&c.files_failed===0&&c.diagnostics.length===0);
 if(v.status==='partial')req(c.files_analyzed>0&&c.diagnostics.length>0);
 if(v.status==='failed')req(v.findings.length===0&&c.diagnostics.length>0);
 if(v.status==='unverified')req(v.findings.length===0);
 req(v.findings.length===0||c.files_analyzed>0);
 const ids=new Set();for(const f of v.findings){req(!ids.has(f.finding_id)&&pathOk(f.path)&&(f.start.line<f.end.line||f.start.line===f.end.line&&f.start.column<=f.end.column));ids.add(f.finding_id);}
 req(c.diagnostics.every(d=>pathOk(d.path)));
 }else if(kind==='policy'){shape(v,policy);req(v.matched_findings<=v.finding_count);if(v.report_status!=='complete')req(v.status==='incomplete'&&v.exit_code===3);else if(v.matched_findings>0)req(v.status==='violation'&&v.exit_code===1);else req(v.status==='pass'&&v.exit_code===0);if(v.report_status==='failed'||v.report_status==='unverified')req(v.finding_count===0);}
 else if(kind==='inventory'){shape(v,inventory);req(v.files.length===v.file_count&&v.files.every((p,i)=>pathOk(p)&&p.split('/').length<=32&&/\.(py|php)$/.test(p)&&(i===0||v.files[i-1]<p))&&(v.file_count!==0||v.total_bytes===0));}
 else if(kind==='php-syntax'||kind==='python-syntax'){shape(v,kind==='php-syntax'?phpSyntax:pythonSyntax);const c=v.coverage;const counts={parsed:0,syntax_error:0,unsupported_syntax:0,invalid_encoding:0,resource_limit:0};req(c.file_count===v.files.length);for(let i=0;i<v.files.length;i++){const f=v.files[i];req(pathOk(f.path)&&f.path.endsWith(kind==='php-syntax'?'.php':'.py')&&f.path.split('/').length<=32&&(i===0||v.files[i-1].path<f.path));counts[f.status]++;req(f.syntax_errors+f.unsupported_nodes<=f.node_count+1);if(f.status==='parsed')req(f.node_count>0&&f.syntax_errors===0&&f.unsupported_nodes===0&&f.diagnostics.length===0);else{req(f.diagnostics.length===1&&f.diagnostics[0].code===f.status);const s=f.diagnostics[0].span;req(s.start_byte<=s.end_byte&&s.end_byte<=f.bytes&&(s.start_line<s.end_line||s.start_line===s.end_line&&s.start_column<=s.end_column));if(f.status==='syntax_error')req(f.syntax_errors>0);else if(f.status==='unsupported_syntax')req(f.syntax_errors===0&&f.unsupported_nodes>0);else req(f.node_count===0&&f.syntax_errors===0&&f.unsupported_nodes===0);}}for(const k of Object.keys(counts))req(c[k]===counts[k]);const complete=c.file_count>0&&c.parsed===c.file_count;req(v.status===(complete?'parsed':'incomplete')&&v.exit_code===(complete?0:3));}
 else if(kind==='crypto-ir'){shape(v,cryptoIr);let parsed=0,facts=0,unknown=0;const spanOk=(s,b)=>s.start_byte<=s.end_byte&&s.end_byte<=b&&(s.start_line<s.end_line||s.start_line===s.end_line&&s.start_column<=s.end_column);const roles={openssl_encrypt:['algorithm','key','nonce'],openssl_decrypt:['algorithm','key','nonce'],random_bytes:['entropy'],random_int:['entropy'],rand:['entropy'],mt_rand:['entropy'],hash:['algorithm'],hash_hmac:['algorithm','key'],curl_setopt:['tls'],'random.getrandbits':['entropy'],'random.randint':['entropy'],'random.randbytes':['entropy'],'secrets.token_bytes':['entropy'],'os.urandom':['entropy'],'hashlib.new':['algorithm'],'hashlib.md5':['algorithm'],'hashlib.sha256':['algorithm'],'AES.new':['key','algorithm','nonce'],AESGCM:['key'],'requests.get':['tls'],'requests.post':['tls']};const php=new Set(['openssl_encrypt','openssl_decrypt','random_bytes','random_int','rand','mt_rand','hash','hash_hmac','curl_setopt']);for(let i=0;i<v.files.length;i++){const f=v.files[i];req(pathOk(f.path)&&f.path.split('/').length<=32&&f.path.endsWith(f.language==='php'?'.php':'.py')&&(i===0||v.files[i-1].path<f.path));if(f.status==='parsed')parsed++;else req(f.facts.length===0&&f.unknown_calls===0);facts+=f.facts.length;unknown+=f.unknown_calls;for(let j=0;j<f.facts.length;j++){const x=f.facts[j];req(roles[x.api].includes(x.role)&&php.has(x.api)===(f.language==='php')&&spanOk(x.span,f.bytes)&&spanOk(x.call_span,f.bytes)&&x.call_span.start_byte<=x.span.start_byte&&x.span.end_byte<=x.call_span.end_byte);if(j>0){const y=f.facts[j-1];req(y.call_span.start_byte<x.call_span.start_byte||y.call_span.start_byte===x.call_span.start_byte&&(y.span.start_byte<x.span.start_byte||y.span.start_byte===x.span.start_byte&&y.span.end_byte<=x.span.end_byte));}}}req(v.coverage.file_count===v.files.length&&v.coverage.parsed===parsed&&v.coverage.fact_count===facts&&facts<=512&&v.coverage.unknown_calls===unknown);const complete=parsed>0&&parsed===v.files.length;req(v.status===(complete?'normalized':'incomplete')&&v.exit_code===(complete?0:3));}
 else if(kind==='data-flow'){shape(v,dataFlow);let origins=0;const spanOk=(s,b)=>s.start_byte<=s.end_byte&&s.end_byte<=b&&(s.start_line<s.end_line||s.start_line===s.end_line&&s.start_column<=s.end_column);for(const file of v.files){for(const item of file.facts){const o=item.origin;if(o.kind==='unknown'){origins++;req(o.spans.length===0&&o.hops===0&&o.summary==='none');}else{req(o.spans.length===1&&spanOk(o.spans[0],file.bytes)&&o.spans[0].end_byte<=item.fact.call_span.end_byte);if(o.kind==='literal')req(o.summary==='none');else if(o.kind==='entropy_candidate')req(o.summary==='entropy');else if(o.kind==='call_candidate')req(['hash','cipher'].includes(o.summary));else req(o.hops===0&&item.fact.value_kind==='api'&&o.summary!=='entropy');if(o.hops>0)req(item.fact.value_kind==='reference'&&o.spans[0].end_byte<=item.fact.span.start_byte);}}}req(origins===v.coverage.unknown_origins&&v.coverage.fact_count<=256);const {unknown_origins,...coverage}=v.coverage;const projected={...v,kind:'crypto-ir',status:v.status==='analyzed'?'normalized':'incomplete',resolution:'syntactic_candidates',coverage,files:v.files.map(f=>({...f,facts:f.facts.map(x=>x.fact)}))};validateDomainContract('crypto-ir',JSON.stringify(projected));}
 else if(kind==='rule-pack'||kind==='rule-evaluation'){shape(v,kind==='rule-pack'?rulePack:ruleEvaluation);const rs=v.pack.rules;const ids=new Set(rs.map(r=>r.id));req(ids.size===rs.length);for(let i=0;i<rs.length;i++){const r=rs[i];req(i===0||rs[i-1].id<r.id);if(Object.hasOwn(r,'entropy_quality'))req(r.origin==='entropy_candidate'&&r.summary==='entropy');req(r.requires.every((d,j)=>ids.has(d)&&(j===0||r.requires[j-1]<d)));req((['unknown','literal'].includes(r.origin)&&r.summary==='none')||(r.origin==='entropy_candidate'&&r.summary==='entropy')||(r.origin==='call_candidate'&&['hash','cipher'].includes(r.summary))||(r.origin==='api'&&r.summary!=='entropy'));}
 const order=[],done=new Set();while(order.length<rs.length){const r=rs.find(r=>!done.has(r.id)&&r.requires.every(d=>done.has(d)));req(!!r);done.add(r.id);order.push(r);}
 if(kind==='rule-evaluation'){req(rs.every(r=>!Object.hasOwn(r,'entropy_quality')));validateDomainContract('data-flow',JSON.stringify(v.flow));req(v.flow.files.length<=128&&v.flow.coverage.fact_count<=128&&v.status===(v.flow.status==='analyzed'?'evaluated':'incomplete')&&v.exit_code===v.flow.exit_code);const expected=[];for(let i=0;i<v.flow.files.length;i++){for(let j=0;j<v.flow.files[i].facts.length;j++){const x=v.flow.files[i].facts[j],hit=new Set();for(const r of order)if(r.role===x.fact.role&&r.origin===x.origin.kind&&r.summary===x.origin.summary&&r.requires.every(d=>hit.has(d)))hit.add(r.id);for(const r of rs)if(hit.has(r.id)){expected.push([i,j,r.id]);req(expected.length<=256);}}}req(v.matches.length===expected.length&&v.matches.every((m,i)=>m.file_index===expected[i][0]&&m.fact_index===expected[i][1]&&m.rule_id===expected[i][2]));}}
 else if(kind==='weak-randomness'){shape(v,weakRandomness);const weak=new Set(['rand','mt_rand','random.getrandbits','random.randint','random.randbytes']);const phpRng=new Set(['rand','mt_rand','random_bytes','random_int']);const phpSink=new Set(['openssl_encrypt','openssl_decrypt','hash_hmac']);const spanOk=(s,b)=>s.start_byte<=s.end_byte&&s.end_byte<=b&&(s.start_line<s.end_line||s.start_line===s.end_line&&s.start_column<=s.end_column);let parsed=0,keys=0,unknown=0,calls=0;const expected=[];
 for(let i=0;i<v.files.length;i++){const f=v.files[i];req(pathOk(f.path)&&f.path.split('/').length<=32&&f.path.endsWith(f.language==='php'?'.php':'.py')&&(i===0||v.files[i-1].path<f.path));if(f.status==='parsed')parsed++;else req(f.keys.length===0&&f.unknown_calls===0);keys+=f.keys.length;calls+=f.unknown_calls;
 for(let j=0;j<f.keys.length;j++){const x=f.keys[j];req(x.sink==='key-generator-return'||phpSink.has(x.sink)===(f.language==='php'));req(spanOk(x.span,f.bytes)&&spanOk(x.call_span,f.bytes)&&x.call_span.start_byte<=x.span.start_byte&&x.span.end_byte<=x.call_span.end_byte);if(j>0){const y=f.keys[j-1];req(y.call_span.start_byte<x.call_span.start_byte||y.call_span.start_byte===x.call_span.start_byte&&y.span.start_byte<=x.span.start_byte);}
 const q=x.rng==='unknown'?'unknown':weak.has(x.rng)?'weak':'secure';req(q===x.quality);if(q==='unknown'){unknown++;req(x.origin_spans.length===0&&x.hops===0);}else{req(phpRng.has(x.rng)===(f.language==='php')&&x.origin_spans.length===1&&spanOk(x.origin_spans[0],f.bytes)&&x.origin_spans[0].end_byte<=x.call_span.end_byte);if(x.hops>0)req(x.origin_spans[0].end_byte<=x.span.start_byte);if(q==='weak')expected.push([i,j,f.language]);}}}
 const c=v.coverage;req(c.file_count===v.files.length&&c.parsed===parsed&&c.key_count===keys&&keys<=256&&c.unknown_keys===unknown&&c.unknown_calls===calls);const complete=parsed>0&&parsed===v.files.length&&unknown===0;req(v.status===(complete?'evaluated':'incomplete')&&v.exit_code===(complete?0:3));req(v.findings.length===expected.length&&v.findings.every((x,i)=>x.file_index===expected[i][0]&&x.key_index===expected[i][1]&&x.remediation===(expected[i][2]==='php'?"Generate key bytes using random_bytes with the key length required by the cryptographic API.":"Generate key bytes using secrets.token_bytes with the key length required by the cryptographic API.")));}
 else if(kind==='key-nonce'){shape(v,keyNonce);const messages={"hardcoded-key":["A static string or byte literal supplies a candidate cryptographic key.","Load key material from an approved secret store or generate and manage it with a cryptographic RNG."],"fixed-aead-nonce":["A static string or byte literal supplies an AEAD nonce; repeated encryption can violate nonce uniqueness.","Generate or allocate a unique nonce for each encryption under the same key, following the AEAD API requirements."],"reused-aead-nonce":["Two recognized encryption calls in the same straight-line scope use the same observed key and nonce origins.","Allocate a fresh unique nonce for every encryption under a key; review prior ciphertext exposure and key rotation."]};const php=new Set(['openssl_encrypt','openssl_decrypt','hash_hmac']);const spanOk=(s,b)=>s.start_byte<=s.end_byte&&s.end_byte<=b&&(s.start_line<s.end_line||s.start_line===s.end_line&&s.start_column<=s.end_column);let parsed=0,count=0,unknown=0,findings=0,calls=0,unresolved=0;
 for(let i=0;i<v.files.length;i++){const f=v.files[i];req(pathOk(f.path)&&f.path.split('/').length<=32&&f.path.endsWith(f.language==='php'?'.php':'.py')&&(i===0||v.files[i-1].path<f.path));if(f.status==='parsed')parsed++;else req(f.observations.length===0&&f.findings.length===0&&f.unknown_calls===0&&f.unresolved_aead===0);count+=f.observations.length;calls+=f.unknown_calls;unresolved+=f.unresolved_aead;findings+=f.findings.length;const expected=[];
 for(let j=0;j<f.observations.length;j++){const o=f.observations[j];req(php.has(o.sink)===(f.language==='php')&&spanOk(o.span,f.bytes)&&spanOk(o.call_span,f.bytes)&&o.call_span.start_byte<=o.span.start_byte&&o.span.end_byte<=o.call_span.end_byte);req(o.role==='key'?o.sink!=='AESGCM.encrypt':['openssl_encrypt','AES.new','AESGCM.encrypt'].includes(o.sink));
 if(o.origin==='unknown'){unknown++;req(o.origin_spans.length===0&&o.reuse_of.length===0);}else req(o.origin_spans.length===1&&spanOk(o.origin_spans[0],f.bytes)&&o.origin_spans[0].end_byte<=o.call_span.end_byte);
 if(o.origin==='literal')expected.push([j,o.role==='key'?'hardcoded-key':'fixed-aead-nonce']);
 if(o.reuse_of.length){const k=o.reuse_of[0],prior=f.observations[k];req(o.role==='nonce'&&o.sink!=='AES.new'&&k<j&&prior.role==='nonce'&&prior.sink===o.sink&&prior.origin===o.origin&&prior.call_span.end_byte<=o.call_span.start_byte);expected.push([j,'reused-aead-nonce']);}}
 req(f.findings.length===expected.length&&f.findings.every((x,j)=>x.observation===expected[j][0]&&x.rule_id===expected[j][1]&&x.explanation===messages[x.rule_id][0]&&x.remediation===messages[x.rule_id][1]));}
 const c=v.coverage;req(c.file_count===v.files.length&&c.parsed===parsed&&c.observation_count===count&&count<=256&&c.unknown_origins===unknown&&c.finding_count===findings&&findings<=256&&c.unknown_calls===calls&&c.unresolved_aead===unresolved);const complete=parsed>0&&parsed===v.files.length&&unknown===0&&unresolved===0;req(v.status===(complete?'evaluated':'incomplete')&&v.exit_code===(complete?0:3));}
 else if(kind==='hash-kdf'){
 shape(v,hashKdf);const php=new Set(['md5','sha1','hash','hash_hmac','hash_pbkdf2','password_hash']);let parsed=0,count=0,unresolved=0,findings=0;
 for(let i=0;i<v.files.length;i++){const f=v.files[i];req(pathOk(f.path)&&f.path.split('/').length<=32&&f.path.endsWith(f.language==='php'?'.php':'.py')&&(i===0||v.files[i-1].path<f.path));
 if(f.status==='parsed')parsed++;else req(f.observations.length===0&&f.findings.length===0&&f.unresolved===0);
 count+=f.observations.length;unresolved+=f.unresolved;findings+=f.findings.length;const expected=[];let unknownIterations=0;
 for(let j=0;j<f.observations.length;j++){const o=f.observations[j],s=o.span;req(php.has(o.api)===(f.language==='php')&&s.start_byte<s.end_byte&&s.end_byte<=f.bytes&&(s.start_line<s.end_line||s.start_line===s.end_line&&s.start_column<=s.end_column)&&(j===0||f.observations[j-1].span.end_byte<=s.start_byte));
 const primitive=['hash_pbkdf2','hashlib.pbkdf2_hmac'].includes(o.api)?'pbkdf2':o.api==='password_hash'?'password_kdf':'fast_hash';req(o.primitive===primitive);if(primitive!=='pbkdf2')req(!Object.hasOwn(o,'iterations'));else if(!Object.hasOwn(o,'iterations'))unknownIterations++;
 if(o.context==='password_storage'){if(primitive==='fast_hash')expected.push([j,'password-fast-hash']);else if(primitive==='pbkdf2'&&Object.hasOwn(o,'iterations')&&o.iterations<=1000)expected.push([j,'password-low-work-pbkdf2']);}}
 req(f.unresolved>=unknownIterations&&f.findings.length===expected.length&&f.findings.every((x,j)=>x.observation===expected[j][0]&&x.rule_id===expected[j][1]));}
 const c=v.coverage;req(c.file_count===v.files.length&&c.parsed===parsed&&c.observation_count===count&&count<=256&&c.unresolved===unresolved&&c.finding_count===findings&&findings<=256);
 const complete=parsed>0&&parsed===v.files.length&&unresolved===0;req(v.status===(complete?'evaluated':'incomplete')&&v.exit_code===(complete?0:3));}
 else if(kind==='tls-verification'){
 shape(v,tlsVerification);let parsed=0,count=0,unresolved=0,findings=0,suppressed=0;
 for(let i=0;i<v.files.length;i++){const f=v.files[i];req(pathOk(f.path)&&f.path.split('/').length<=32&&f.path.endsWith(f.language==='php'?'.php':'.py')&&(i===0||v.files[i-1].path<f.path));if(f.status==='parsed')parsed++;else req(f.observations.length===0&&f.findings.length===0&&f.unresolved===0);
 count+=f.observations.length;unresolved+=f.unresolved;findings+=f.findings.length;const expected=[];let unknown=0;
 for(let j=0;j<f.observations.length;j++){const o=f.observations[j],s=o.span;req((o.api==='curl_setopt')===(f.language==='php')&&(f.language==='php'?['peer','host'].includes(o.option):o.option==='verify')&&s.start_byte<s.end_byte&&s.end_byte<=f.bytes&&(s.start_line<s.end_line||s.start_line===s.end_line&&s.start_column<=s.end_column));
 if(o.state==='unknown')unknown++;
 if(o.test_suppressed)req(o.state==='disabled'&&f.path.split('/').some(p=>p==='test'||p==='tests'));
 if(o.state==='disabled'){if(o.test_suppressed)suppressed++;expected.push([j,o.test_suppressed?'suppressed_test':'active']);}}
 req(f.unresolved>=unknown&&f.findings.length===expected.length&&f.findings.every((x,j)=>x.observation===expected[j][0]&&x.disposition===expected[j][1]));}
 const c=v.coverage;req(c.file_count===v.files.length&&c.parsed===parsed&&c.observation_count===count&&count<=256&&c.unresolved===unresolved&&c.finding_count===findings&&findings<=256&&c.suppressed_count===suppressed&&c.active_count===findings-suppressed);
 const complete=parsed>0&&parsed===v.files.length&&unresolved===0;req(v.status===(complete?'evaluated':'incomplete')&&v.exit_code===(complete?0:3));}
 else if(kind==='stable-findings'){
 shape(v,stableFindings);let parsed=0,unresolved=0,suppressed=0;const files=new Map(),ids=new Set(),packFor={'weak-rng-key-generation':'randomness','hardcoded-key':'key_nonce','fixed-aead-nonce':'key_nonce','reused-aead-nonce':'key_nonce','password-fast-hash':'hash_kdf','password-low-work-pbkdf2':'hash_kdf','tls-verification-disabled':'tls'};
 const sameSpan=(a,b)=>['start_byte','end_byte','start_line','end_line','start_column','end_column'].every(k=>a[k]===b[k]);
 const spanOk=(s,b)=>s.start_byte<s.end_byte&&s.end_byte<=b&&(s.start_line<s.end_line||s.start_line===s.end_line&&s.start_column<=s.end_column);
 const group=f=>[f.path,f.language,f.rule_id,f.rule_version,f.api,f.category];
 const cmp=(a,b)=>{for(let i=0;i<a.length;i++){if(a[i]<b[i])return -1;if(a[i]>b[i])return 1}return 0};
 for(let i=0;i<v.files.length;i++){const f=v.files[i];req(pathOk(f.path)&&f.path.split('/').length<=32&&f.path.endsWith(f.language==='php'?'.php':'.py')&&(i===0||v.files[i-1].path<f.path));if(f.parsed)parsed++;else req(f.unresolved===0);unresolved+=f.unresolved;files.set(f.path,f);}
 for(let i=0;i<v.findings.length;i++){const f=v.findings[i],file=files.get(f.path);req(file&&file.parsed&&file.language===f.language&&f.pack_digest===v.packs[packFor[f.rule_id]]&&!ids.has(f.id)&&spanOk(f.span,file.bytes)&&sameSpan(f.matched_facts[0],f.span)&&f.matched_facts.every(s=>spanOk(s,file.bytes)));ids.add(f.id);
 if(f.rule_id==='tls-verification-disabled')req(f.language==='php'?f.api==='curl_setopt'&&['peer','host'].includes(f.category):['requests.get','requests.post'].includes(f.api)&&f.category==='verify');
 if(f.disposition==='suppressed_test'){req(f.rule_id==='tls-verification-disabled'&&f.path.split('/').some(p=>p==='test'||p==='tests'));suppressed++;}
 const prior=v.findings[i-1],order=prior?cmp(group(prior),group(f)):-1;req(order<=0);if(order===0){req(f.occurrence===prior.occurrence+1&&(prior.span.start_byte<f.span.start_byte||prior.span.start_byte===f.span.start_byte&&prior.span.end_byte<f.span.end_byte));}else req(f.occurrence===0);}
 const c=v.coverage;req(c.file_count===v.files.length&&c.parsed===parsed&&c.unresolved===unresolved&&c.finding_count===v.findings.length&&c.suppressed_count===suppressed);
 const complete=parsed>0&&parsed===v.files.length&&unresolved===0;req(v.status===(complete?'evaluated':'incomplete')&&v.exit_code===(complete?0:3));}
 else if(kind==='cli-error'){shape(v,cliError);const expected=['cancelled','deadline_exceeded'].includes(v.code)?4:['io_error','missing_prerequisite','provider_unavailable','scanner_unavailable','unsafe_source_path','permission_denied','source_changed','file_limit','file_size_limit','total_size_limit','analysis_worker_failed'].includes(v.code)?3:2;req(v.exit_code===expected);}
 else fail('invalid_contract');
 return {schema_version:'1',status:'valid',kind};
}

/** Verify public categorical identities and bundle binding; not authentication. */
export async function validateFindingIdentities(text){
 validateDomainContract('stable-findings',text);const v=parseContractJson(text);
 if(!globalThis.crypto?.subtle)fail('provider_unavailable');
 const sha=async parts=>Array.from(new Uint8Array(await globalThis.crypto.subtle.digest('SHA-256',new TextEncoder().encode(JSON.stringify(parts))))).map(x=>x.toString(16).padStart(2,'0')).join('');
 req(v.digest===await sha(['cipherlint-findings-v1',v.packs.randomness,v.packs.key_nonce,v.packs.hash_kdf,v.packs.tls]));
 for(const f of v.findings)req(f.id==='cl1-'+await sha(['cipherlint-finding','1',f.path,f.language,f.rule_id,f.rule_version,f.api,f.category,f.occurrence]));
 return {schema_version:'1',status:'valid',kind:'stable-findings'};
}

/** Historical, structurally consistent local overlay; no source/key authentication. */
export async function validateBaselineEvaluation(text){
 const v=parseContractJson(text);shape(v,baselineEvaluation);await validateFindingIdentities(JSON.stringify(v.report));
 const b=v.baseline,report=v.report;
 req(v.status===report.status&&v.exit_code===report.exit_code&&b.decisions.length===report.findings.length);
 const entries=new Map(),seen=new Set(),macs=new Map();let suppressed=0;
 for(let i=0;i<b.entries.length;i++){const e=b.entries[i];req(e.rationale.trim()===e.rationale&&e.rationale.length>0&&e.expires_at<=b.evaluated_at+366*86400&&(i===0||b.entries[i-1].finding_id<e.finding_id));entries.set(e.finding_id,e);}
 for(let i=0;i<report.findings.length;i++){
  const f=report.findings[i],d=b.decisions[i],e=entries.get(f.id);req(d.finding_id===f.id&&!seen.has(f.id));seen.add(f.id);
  req(!macs.has(f.path)||macs.get(f.path)===d.content_mac);macs.set(f.path,d.content_mac);
  const status=!e?'active':e.expires_at<=b.evaluated_at?'expired':e.pack_digest!==f.pack_digest?'changed_rule':e.content_mac!==d.content_mac?'changed_code':report.status!=='evaluated'?'incomplete':'suppressed_baseline';
  req(d.status===status);if(status==='suppressed_baseline')suppressed++;
 }
 const unused=b.entries.filter(e=>!seen.has(e.finding_id)).map(e=>e.finding_id);
 req(JSON.stringify(unused)===JSON.stringify(b.unused_entry_ids)&&b.suppressed_count===suppressed&&b.active_count===report.findings.length-suppressed);
 return {schema_version:'1',status:'valid',kind:'baseline-evaluation'};
}
