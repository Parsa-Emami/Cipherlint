// SPDX-License-Identifier: Apache-2.0
//! Deterministic SARIF 2.1.0 projection of locally generated C18 candidate reports.
//! Source bytes are never read or executed here. Full upstream schema is independently tested in CI.
use cipherlint_core::findings::{self,Finding};
use cipherlint_parsers::php::Span;
use serde_json::{json,Value};
use std::{collections::{BTreeMap,BTreeSet},sync::atomic::{AtomicBool,Ordering},time::Instant};
pub const SCHEMA:&str="https://docs.oasis-open.org/sarif/sarif/v2.1.0/errata01/os/schemas/sarif-schema-2.1.0.json";
pub const MAX_BYTES:usize=1_048_576;
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub enum Error{Invalid,Limit,Cancelled,Deadline}
fn check(d:Instant,c:&AtomicBool)->Result<(),Error>{if c.load(Ordering::Acquire){Err(Error::Cancelled)}else if Instant::now()>=d{Err(Error::Deadline)}else{Ok(())}}
fn hex(s:&str)->bool{s.len()==64&&s.bytes().all(|b|b.is_ascii_digit()||matches!(b,b'a'..=b'f'))}
fn rule(f:&Finding)->Option<(&'static str,&'static str)>{
 Some(match f.candidate.rule_id.as_str(){
 "weak-rng-key-generation"=>("randomness","Weak randomness for candidate cryptographic keys"),
 "hardcoded-key"=>("key_nonce","Hardcoded candidate cryptographic key"),
 "fixed-aead-nonce"=>("key_nonce","Fixed candidate AEAD nonce"),
 "reused-aead-nonce"=>("key_nonce","Repeated candidate AEAD nonce"),
 "password-fast-hash"=>("hash_kdf","Fast hash in candidate password context"),
 "password-low-work-pbkdf2"=>("hash_kdf","Low work factor in candidate password context"),
 "tls-verification-disabled"=>("tls","Explicit candidate TLS verification disablement"),
 _=>return None
 })
}
fn location(path:&str,s:&Span)->Value{
 // Tree-sitter columns are UTF-8 byte columns, not SARIF UTF-16/code point columns.
 // Avoid mislabeling them. Exact byte coordinates remain in the region/property bag.
 let end_line=if s.end_line>s.start_line&&s.end_column==1{s.end_line-1}else{s.end_line};
 json!({"physicalLocation":{"artifactLocation":{"uri":path},"region":{"startLine":s.start_line,"endLine":end_line,"byteOffset":s.start_byte,"byteLength":s.end_byte-s.start_byte,"properties":{"byteStartColumn":s.start_column,"byteEndColumnExclusive":s.end_column,"endLineExclusivePosition":s.end_line}}}})
}
pub fn render(report:&Value,findings:&[Finding],version:&str,d:Instant,c:&AtomicBool)->Result<Value,Error>{
 check(d,c)?;
 if findings.len()>findings::MAX_FINDINGS{return Err(Error::Limit)}
 if report["schema_version"]!="1"||report["kind"]!="stable-findings"||report["identity_version"]!="1"||report["scan_performed"]!=false||!matches!(report["status"].as_str(),Some("evaluated"|"incomplete"))||!report["digest"].as_str().is_some_and(hex){return Err(Error::Invalid)}
 let coverage=&report["coverage"];let files=report["files"].as_array().ok_or(Error::Invalid)?;
 if files.len()>128||coverage["file_count"].as_u64()!=Some(files.len() as u64)||coverage["finding_count"].as_u64()!=Some(findings.len() as u64){return Err(Error::Invalid)}
 let mut inventory=BTreeMap::new();let(mut parsed,mut unresolved)=(0usize,0u64);
 for file in files{check(d,c)?;
  let path=file["path"].as_str().ok_or(Error::Invalid)?;let language=file["language"].as_str().ok_or(Error::Invalid)?;
  if path.is_empty()||path.len()>512||path.split('/').count()>32||path.split('/').any(|p|p.is_empty()||p=="."||p==".."||!p.bytes().all(|b|b.is_ascii_alphanumeric()||matches!(b,b'_'|b'-'|b'.')))||!matches!(language,"php"|"python")||!path.ends_with(if language=="php"{".php"}else{".py"}){return Err(Error::Invalid)}
  let bytes=file["bytes"].as_u64().filter(|n|*n<=2_097_152).ok_or(Error::Invalid)?;let ok=file["parsed"].as_bool().ok_or(Error::Invalid)?;let u=file["unresolved"].as_u64().filter(|n|*n<=200_000).ok_or(Error::Invalid)?;
  if ok{parsed+=1}else if u!=0{return Err(Error::Invalid)}
  unresolved=unresolved.checked_add(u).ok_or(Error::Limit)?;
  if inventory.insert(path,(language,bytes,ok)).is_some(){return Err(Error::Invalid)}
 }
 let complete=parsed>0&&parsed==files.len()&&unresolved==0;
 if coverage["parsed"].as_u64()!=Some(parsed as u64)||coverage["unresolved"].as_u64()!=Some(unresolved)||report["status"]!=if complete{"evaluated"}else{"incomplete"}||report["exit_code"].as_u64()!=Some(if complete{0}else{3}){return Err(Error::Invalid)}
 let mut ids=BTreeSet::new();let mut descriptors=BTreeMap::new();let mut suppressed=0;
 for f in findings{check(d,c)?;
  let x=&f.candidate;findings::canonical(x,f.occurrence).map_err(|_|Error::Invalid)?;
  let (family,title)=rule(f).ok_or(Error::Invalid)?;
  let &(lang,size,ok)=inventory.get(x.path.as_str()).ok_or(Error::Invalid)?;
  if !ok||lang!=x.language||!f.id.strip_prefix("cl1-").is_some_and(hex)||!ids.insert(f.id.as_str())||f.identity_version!=findings::VERSION||report["packs"][family]!=x.pack_digest||x.matched_facts.iter().any(|s|s.end_byte as u64>size){return Err(Error::Invalid)}
  if x.disposition=="suppressed_test"{if family!="tls"||!x.path.split('/').any(|p|p=="test"||p=="tests"){return Err(Error::Invalid)}suppressed+=1;}
  descriptors.insert(x.rule_id.as_str(),title);
 }
 if coverage["suppressed_count"].as_u64()!=Some(suppressed){return Err(Error::Invalid)}
 let rule_index:BTreeMap<_,_>=descriptors.keys().enumerate().map(|(i,k)|(*k,i)).collect();
 let rules:Vec<Value>=descriptors.iter().map(|(id,title)|json!({"id":id,"shortDescription":{"text":title},"defaultConfiguration":{"level":"error"},"properties":{"ruleVersion":"1","precision":"medium","problem.severity":"error","tags":["security"]}})).collect();
 let mut results=Vec::new();
 for f in findings{check(d,c)?;let x=&f.candidate;
  let mut related=Vec::new();for (i,s) in x.matched_facts.iter().enumerate(){let mut loc=location(&x.path,s);loc["id"]=json!(i+1);loc["message"]=json!({"text":"Matched candidate fact"});related.push(loc);}
  let mut result=json!({"ruleId":x.rule_id,"ruleIndex":rule_index[x.rule_id.as_str()],"kind":"fail","level":"error","message":{"text":format!("{} Remediation: {} Limitation: {}",x.explanation,x.remediation,x.limitation)},"locations":[location(&x.path,&x.span)],"relatedLocations":related,"partialFingerprints":{"cipherlintFindingId/v1":f.id},"fingerprints":{"cipherlintFindingId/v1":f.id},"properties":{"stableFindingId":f.id,"identityVersion":f.identity_version,"ruleVersion":x.rule_version,"packDigest":x.pack_digest,"severity":"high","confidence":"medium","api":x.api,"category":x.category,"occurrence":f.occurrence,"disposition":x.disposition,"explanation":x.explanation,"remediation":x.remediation,"limitation":x.limitation}});
  if x.disposition=="suppressed_test"{result["suppressions"]=json!([{"kind":"inSource","status":"underReview","justification":"Explicit test-only annotation; authorization is not independently verified."}]);}
  results.push(result);
 }
 let value=json!({"$schema":SCHEMA,"version":"2.1.0","runs":[{"tool":{"driver":{"name":"CipherLint","version":version,"informationUri":"https://github.com/Parsa-Emami/Cipherlint","rules":rules,"isComprehensive":false}},"invocations":[{"executionSuccessful":complete,"exitCode":report["exit_code"],"properties":{"candidateAnalysisOnly":true}}],"results":results,"properties":{"candidateAnalysisOnly":true,"coverageStatus":report["status"],"coverage":coverage,"rulePackDigest":report["digest"],"packs":report["packs"],"identityVersion":"1","sourceAuthenticity":"unverified"}}]});
 check(d,c)?;if value.to_string().len()+1>MAX_BYTES{return Err(Error::Limit)}Ok(value)
}
