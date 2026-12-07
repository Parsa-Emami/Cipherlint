// SPDX-License-Identifier: Apache-2.0
// Independent report arithmetic and shape validation, not provenance proof.
import {parseContractJson} from './domain-contract.mjs';
export const rules=['weak-rng-key-generation','hardcoded-key','fixed-aead-nonce','reused-aead-nonce','password-fast-hash','password-low-work-pbkdf2','tls-verification-disabled'];
const splits=['development','held-out'],languages=['php','python'];
const req=v=>{if(!v)throw Error('invalid_contract')};
const exact=(v,keys)=>req(v!==null&&typeof v==='object'&&!Array.isArray(v)&&Object.keys(v).sort().join(' ')===keys.split(' ').sort().join(' '));
const hex=s=>typeof s==='string'&&/^[a-f0-9]{64}$/.test(s);
const integer=(x,min,max)=>Number.isSafeInteger(x)&&x>=min&&x<=max;
const rounded=(n,d)=>d?Math.floor((20000*n+d)/(2*d)):-1;
function metrics(cases,rule){
 let tp=0,fp=0,fn=0,tn=0;
 for(const c of cases)for(const r of rule==='all'?rules:[rule]){
  const a=c.expected.includes(r),b=c.observed.includes(r);
  if(a&&b)tp++;else if(b)fp++;else if(a)fn++;else tn++;
 }
 return {tp,fp,fn,tn,precision_bp:rounded(tp,tp+fp),recall_bp:rounded(tp,tp+fn),f1_bp:rounded(2*tp,2*tp+fp+fn)};
}
export function validateQualityReport(text){
 const v=parseContractJson(text);
 exact(v,'schema_version kind dataset_version dataset_sha256 engine_version binary_sha256 rule_pack_digest unit label_review cases groups scan_performed');
 req(v.schema_version==='1'&&v.kind==='quality-evaluation'&&v.dataset_version==='1.0.0'&&v.unit==='case-rule-presence'&&v.label_review==='implementation-agent-self-review'&&v.scan_performed===false);
 req(hex(v.dataset_sha256)&&hex(v.binary_sha256)&&hex(v.rule_pack_digest)&&typeof v.engine_version==='string'&&/^\d+\.\d+\.\d+$/.test(v.engine_version));
 req(Array.isArray(v.cases)&&v.cases.length>=56&&v.cases.length<=128);
 const ids=new Set(),sources=new Set(),strata=new Set();
 for(let i=0;i<v.cases.length;i++){
  const c=v.cases[i];exact(c,'id split language target_rule source_sha256 expected observed finding_count status unresolved parsed');
  req(typeof c.id==='string'&&/^[a-z0-9-]{1,80}$/.test(c.id)&&!ids.has(c.id)&&(i===0||v.cases[i-1].id<c.id)&&hex(c.source_sha256)&&!sources.has(c.language+':'+c.source_sha256));
  ids.add(c.id);sources.add(c.language+':'+c.source_sha256);
  req(splits.includes(c.split)&&languages.includes(c.language)&&rules.includes(c.target_rule));
  for(const a of [c.expected,c.observed])req(Array.isArray(a)&&a.length<=7&&a.every((r,i)=>rules.includes(r)&&(i===0||a[i-1]<r)));
  req(integer(c.finding_count,c.observed.length,256)&&(c.observed.length>0||c.finding_count===0)&&integer(c.unresolved,0,25600000)&&typeof c.parsed==='boolean'&&c.status===(c.parsed&&c.unresolved===0?'evaluated':'incomplete'));
  if(!c.parsed)req(c.finding_count===0&&c.unresolved===0);
  strata.add([c.split,c.language,c.target_rule,c.expected.includes(c.target_rule)].join(':'));
 }
 req(strata.size===56);
 req(Array.isArray(v.groups)&&v.groups.length===48);
 let i=0;
 for(const split of splits)for(const language of [...languages,'all'])for(const rule of [...rules,'all']){
  const g=v.groups[i++],subset=v.cases.filter(c=>c.split===split&&(language==='all'||c.language===language));
  exact(g,'split language rule samples incomplete tp fp fn tn precision_bp recall_bp f1_bp');
  req(g.split===split&&g.language===language&&g.rule===rule&&g.samples===subset.length&&g.incomplete===subset.filter(c=>c.status==='incomplete').length);
  for(const [k,n] of Object.entries(metrics(subset,rule)))req(g[k]===n);
 }
 return v;
}
