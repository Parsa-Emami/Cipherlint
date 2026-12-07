// SPDX-License-Identifier: Apache-2.0
//! Unified read-only candidate report over the four already implemented rule families.
use cipherlint_core::{files::{Inventory,Language,SourceFile},flow,hash_kdf as hash_context,tls as tls_context,findings::{self,Candidate},portable,baseline};
use cipherlint_parsers::php::{Failure,Span,Status};
use cipherlint_rules::{compiler::{self,Compiled,Error},randomness,key_nonce,hash_kdf,tls};
use crate::{contracts,scan_cli::{emit,error,invalid_arguments},rule_frontend::fail};
use serde_json::{json,Value};
use std::{collections::BTreeMap,time::{SystemTime,UNIX_EPOCH}};
use std::{sync::atomic::{AtomicBool,Ordering},time::{Duration,Instant}};
pub struct Packs{random:Compiled,key:Compiled,hash:String,tls:Compiled,digest:String}
fn check(d:Instant,c:&AtomicBool)->Result<(),i32>{if c.load(Ordering::Acquire){Err(error("cancelled",4))}else if Instant::now()>=d{Err(error("deadline_exceeded",4))}else{Ok(())}}
fn packs(d:Instant,c:&AtomicBool)->Result<Packs,i32>{
 let random=compiler::compile(compiler::RANDOMNESS,d,c).map_err(fail)?;
 let key=compiler::compile(compiler::KEY_NONCE,d,c).map_err(fail)?;
 let hash=hash_kdf::digest(hash_kdf::PACK,d,c).map_err(fail)?;
 let tls=compiler::compile(tls::PACK,d,c).map_err(fail)?;
 let wire=serde_json::to_vec(&["cipherlint-findings-v1",random.digest(),key.digest(),&hash,tls.digest()]).map_err(|_|error("invalid_contract",2))?;
 let digest=portable::digest(&wire).map_err(|_|error("provider_unavailable",3))?;check(d,c)?;
 Ok(Packs{random,key,hash,tls,digest})
}
pub fn digest_cli(args:&[String])->i32{
 if args.len()!=1{return invalid_arguments()}
 match packs(Instant::now()+Duration::from_secs(2),&AtomicBool::new(false)){Ok(p)=>{println!("{}",p.digest);0},Err(e)=>e}
}
pub fn admit(digest:&str,d:Instant,c:&AtomicBool)->Result<Packs,i32>{let p=packs(d,c)?;if digest!=p.digest{return Err(error("invalid_contract",2))}Ok(p)}
fn parser_fail(e:Failure)->i32{error(e.code(),if e==Failure::Provider{3}else{4})}
fn identity_fail(e:findings::Error)->i32{match e{
 findings::Error::Provider=>error("provider_unavailable",3),findings::Error::Cancelled=>error("cancelled",4),findings::Error::Deadline=>error("deadline_exceeded",4),
 findings::Error::Limit=>error("size_limit",2),findings::Error::Collision|findings::Error::Invalid=>error("invalid_contract",2)
}}
fn language(s:&SourceFile)->&'static str{match s.language{Language::Php=>"php",Language::Python=>"python"}}
fn candidate(s:&SourceFile,rule:&str,digest:&str,api:&'static str,category:&'static str,span:Span,extra:&[Span],explanation:&'static str,remediation:&'static str,limitation:&'static str,disposition:&'static str)->Candidate{
 let mut matched_facts=vec![span];for x in extra{if !matched_facts.contains(x){matched_facts.push(*x)}}
 Candidate{path:s.path.clone(),language:language(s),rule_id:rule.into(),rule_version:findings::VERSION,pack_digest:digest.into(),api,category,span,matched_facts,explanation,remediation,limitation,disposition}
}
fn push(v:&mut Vec<Candidate>,x:Candidate)->Result<(),i32>{if v.len()>=findings::MAX_FINDINGS{return Err(error("size_limit",2))}v.push(x);Ok(())}
fn file(s:&SourceFile,p:&Packs,v:&mut Vec<Candidate>,d:Instant,c:&AtomicBool)->Result<(bool,usize,Option<Status>),i32>{
 check(d,c)?;
 let rng=flow::analyze_keys(s,d,c).map_err(parser_fail)?;
 let key=flow::analyze_key_nonce(s,d,c).map_err(parser_fail)?;
 let hash=hash_context::analyze(s,d,c).map_err(parser_fail)?;
 let tls=tls_context::analyze(s,d,c).map_err(parser_fail)?;
 let parsed=[rng.status,key.status,hash.status,tls.status].iter().all(|x|*x==Status::Parsed);
 if !parsed{return Ok((false,0,[rng.status,key.status,hash.status,tls.status].into_iter().find(|s|*s!=Status::Parsed)))}
 let observed=randomness::candidates(&rng.facts);
 let mut unresolved=observed.iter().filter(|x|randomness::quality(x)=="unknown").count()+key.unresolved_aead+hash.unresolved+tls.unresolved;
 for f in randomness::findings(&p.random,&rng.facts,s.language,0,256-v.len(),d,c).map_err(fail)?{
  let x=observed.get(f.key_index).ok_or_else(||fail(Error::Invalid))?;
  push(v,candidate(s,f.rule_id,p.random.digest(),x.fact.api,x.origin.entropy_api.ok_or_else(||fail(Error::Invalid))?,x.fact.span,&x.origin.spans,f.explanation,f.remediation,"Bounded candidate key provenance; not a complete data-flow analysis.","active"))?;
 }
 let (obs,kf)=key_nonce::evaluate(s,&key,&p.key,256-v.len(),d,c).map_err(fail)?;
 unresolved+=obs.iter().filter(|x|x.origin=="unknown").count();
 for f in kf{
  let x=obs.get(f.observation).ok_or_else(||fail(Error::Invalid))?;
  let mut extra=x.fact.origin.spans.clone();for &prior in &x.reuse_of{extra.push(obs.get(prior).ok_or_else(||fail(Error::Invalid))?.fact.fact.span)}
  push(v,candidate(s,&f.rule_id,p.key.digest(),x.sink,x.role,x.fact.fact.span,&extra,f.explanation,f.remediation,"Bounded key and nonce origin tracking; no interprocedural proof.","active"))?;
 }
 for f in hash_kdf::evaluate(&hash,256-v.len(),d,c).map_err(fail)?{
  let x=hash.observations.get(f.observation).ok_or_else(||fail(Error::Invalid))?;
  let (category,explanation,remediation)=match f.rule_id{
   "password-fast-hash"=>("fast-hash","Fast hashing in a candidate password storage context.","Use a dedicated salted password KDF with current approved parameters."),
   "password-low-work-pbkdf2"=>("low-work-pbkdf2","PBKDF2 uses a very low literal work factor in a candidate password storage context.","Use a dedicated password KDF and a current approved work factor."),
   _=>return Err(fail(Error::Invalid))
  };
  push(v,candidate(s,f.rule_id,&p.hash,x.api,category,x.span,&[],explanation,remediation,"Direct assignment context only; the low-work floor is not a safe-parameter recommendation.","active"))?;
 }
 for f in tls::evaluate(&tls,&p.tls,256-v.len(),d,c).map_err(fail)?{
  let x=tls.observations.get(f.observation).ok_or_else(||fail(Error::Invalid))?;
  push(v,candidate(s,&f.rule_id,p.tls.digest(),x.api,x.option,x.span,&[],"Explicit candidate TLS verification disablement.",f.remediation,"Direct known TLS APIs only; test suppression is not authenticated authorization.",f.disposition))?;
 }
 Ok((true,unresolved,None))
}
pub struct BaselineInput{key:baseline::Key,entries:Vec<baseline::Entry>,now:u64}
fn baseline_fail(e:baseline::Error)->i32{match e{baseline::Error::Invalid=>error("invalid_contract",2),baseline::Error::Limit=>error("size_limit",2),baseline::Error::Provider=>error("provider_unavailable",3),baseline::Error::Deadline=>error("deadline_exceeded",4),baseline::Error::Cancelled=>error("cancelled",4)}}
pub fn baseline_input(mut v:Value)->Result<(Value,Option<BaselineInput>),i32>{
 let now=SystemTime::now().duration_since(UNIX_EPOCH).map_err(|_|error("provider_unavailable",3))?.as_secs();
 let key=baseline::Key::parse(v["key"].as_str().ok_or_else(||error("invalid_contract",2))?).map_err(baseline_fail)?;
 let entries:Vec<baseline::Entry>=serde_json::from_value(v["entries"].take()).map_err(|_|error("invalid_contract",2))?;
 baseline::validate_entries(&entries,now).map_err(baseline_fail)?;
 Ok((v["config"].take(),Some(BaselineInput{key,entries,now})))
}
pub fn run(inventory:Inventory,p:Packs,d:Instant,c:&AtomicBool,sarif:bool,baseline_input:Option<BaselineInput>,scan:Option<(&str,&str)>)->i32{
 if inventory.files.len()>128{return error("file_limit",3)}
 let mut scan_diagnostics=Vec::new();let mut source_hashes=Vec::new();let mut macs=BTreeMap::new();let mut candidates=Vec::new();let mut files=Vec::new();let(mut parsed,mut unresolved)=(0usize,0usize);
 for s in inventory.files{
  if scan.is_some(){let h=match portable::digest(&s.bytes){Ok(h)=>h,Err(_)=>return error("provider_unavailable",3)};source_hashes.push((s.path.clone(),h));}
  let start=candidates.len();let (ok,u,parser_status)=match file(&s,&p,&mut candidates,d,c){Ok(x)=>x,Err(e)=>return e};
  if candidates.len()>start{if let Some(b)=&baseline_input{match baseline::fingerprint(&b.key,&s.path,&s.bytes,d,c){Ok(mac)=>{macs.insert(s.path.clone(),mac);},Err(e)=>return baseline_fail(e)}}}
  if scan.is_some(){if let Some(status)=parser_status{let (code,message)=match status{Status::SyntaxError=>("syntax_error","Source syntax is invalid."),Status::ResourceLimit=>("size_limit","Parser resource bound reached."),Status::InvalidEncoding=>("unsupported_syntax","Source encoding is unsupported."),_=>("unsupported_syntax","Parser did not establish supported syntax coverage.")};scan_diagnostics.push(json!({"code":code,"path":s.path,"message":message}));}else if u>0{scan_diagnostics.push(json!({"code":"unsupported_syntax","path":s.path,"message":"Unresolved candidate context; no complete analysis claim."}));}}
  if ok{parsed+=1}unresolved+=u;files.push(json!({"path":s.path,"language":language(&s),"bytes":s.bytes.len(),"parsed":ok,"unresolved":u}));
 }
 let findings=match findings::assign(candidates,d,c){Ok(v)=>v,Err(e)=>return identity_fail(e)};
 if let Err(e)=check(d,c){return e}
 let complete=parsed>0&&parsed==files.len()&&unresolved==0;let exit=if complete{0}else{3};
 let suppressed=findings.iter().filter(|x|x.candidate.disposition=="suppressed_test").count();
 let value=json!({"schema_version":"1","kind":"stable-findings","identity_version":"1","status":if complete{"evaluated"}else{"incomplete"},"exit_code":exit,"scan_performed":false,"digest":p.digest,"packs":{"randomness":p.random.digest(),"key_nonce":p.key.digest(),"hash_kdf":p.hash,"tls":p.tls.digest()},"coverage":{"file_count":files.len(),"parsed":parsed,"unresolved":unresolved,"finding_count":findings.len(),"suppressed_count":suppressed,"ignored_entries":inventory.ignored_entries,"unsupported_entries":inventory.unsupported_entries},"files":files,"findings":&findings});
 if let Some((request,threshold))=scan{
  // C04 result is a compatibility projection of the same bounded findings.
  // All candidates remain visible, including test-marked findings; no implicit suppression.
  let source_digest=match serde_json::to_vec(&("cipherlint-source-v1",source_hashes)).ok().and_then(|v|portable::digest(&v).ok()){Some(h)=>h,None=>return error("provider_unavailable",3)};
  let mut diagnostics=scan_diagnostics;
  if files.is_empty(){diagnostics.push(json!({"code":"unsupported_syntax","path":"workspace","message":"No supported source files discovered."}));}
  let rows:Vec<Value>=findings.iter().map(|f|{let x=&f.candidate;json!({"finding_id":f.id.strip_prefix("cl1-").expect("assigned identity"),"rule_id":x.rule_id,"severity":"high","confidence":"medium","language":x.language,"path":x.path,"start":{"line":x.span.start_line,"column":x.span.start_column},"end":{"line":x.span.end_line,"column":x.span.end_column},"explanation":format!("{} {}",x.explanation,x.limitation),"remediation":x.remediation})}).collect();
  let result=json!({"schema_version":"1","scan_id":request,"source_digest":source_digest,"rule_pack_digest":p.digest,"engine_version":env!("CARGO_PKG_VERSION"),"status":if complete{"complete"}else if parsed>0{"partial"}else{"failed"},"findings":rows,"coverage":{"complete":complete,"files_discovered":files.len(),"files_analyzed":parsed,"files_skipped":0,"files_failed":files.len()-parsed,"diagnostics":diagnostics}});
  let bytes=result.to_string();let b=contracts::Budget::new(d.saturating_duration_since(Instant::now()),std::sync::Arc::new(AtomicBool::new(false)));
  if let Err(e)=contracts::validate("result",bytes.as_bytes(),&b){return crate::scan_cli::contract_error(e)}
  if let Err(e)=check(d,c){return e}
  let exit=if !complete{3}else if !findings.is_empty()&&threshold!="critical"{1}else{0};
  return emit(result,exit)
 }
 let value=if let Some(b)=baseline_input{
  let now=match SystemTime::now().duration_since(UNIX_EPOCH){Ok(t) if t.as_secs()>=b.now=>t.as_secs(),_=>return error("provider_unavailable",3)};
  let outcome=match baseline::evaluate(&findings,&macs,b.entries,now,complete,d,c){Ok(v)=>v,Err(e)=>return baseline_fail(e)};
  json!({"schema_version":"1","kind":"baseline-evaluation","status":if complete{"evaluated"}else{"incomplete"},"exit_code":exit,"scan_performed":false,"report":value,"baseline":outcome})
 }else if sarif{match cipherlint_output::sarif::render(&value,&findings,env!("CARGO_PKG_VERSION"),d,c){Ok(v)=>v,Err(e)=>return match e{cipherlint_output::sarif::Error::Cancelled=>error("cancelled",4),cipherlint_output::sarif::Error::Deadline=>error("deadline_exceeded",4),cipherlint_output::sarif::Error::Limit=>error("size_limit",2),cipherlint_output::sarif::Error::Invalid=>error("invalid_contract",2)}}}else{value};
 if value.to_string().len()+1>contracts::MAX_BYTES{return error("size_limit",2)}
 if !complete{eprintln!("CipherLint: incomplete_stable_findings")}
 emit(value,exit)
}
