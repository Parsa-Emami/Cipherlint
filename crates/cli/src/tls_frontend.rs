// SPDX-License-Identifier: Apache-2.0
use cipherlint_core::{files::{Inventory,Language},tls as context};
use cipherlint_parsers::php::{Failure,Status};
use cipherlint_rules::{compiler::{self,Compiled},tls};
use crate::{contracts,scan_cli::{emit,error,invalid_arguments},rule_frontend::fail};
use serde_json::json;
use std::{sync::atomic::{AtomicBool,Ordering},time::{Instant,Duration}};
pub fn digest_cli(args:&[String])->i32{
 if args.len()!=1{return invalid_arguments()}
 match compiler::compile(tls::PACK,Instant::now()+Duration::from_secs(2),&AtomicBool::new(false)){
  Ok(p)=>{println!("{}",p.digest());0},Err(e)=>fail(e)
 }
}
pub fn admit(digest:&str,deadline:Instant,cancel:&AtomicBool)->Result<Compiled,i32>{
 let p=compiler::compile(tls::PACK,deadline,cancel).map_err(fail)?;
 if digest!=p.digest(){return Err(error("invalid_contract",2))}Ok(p)
}
pub fn run(inventory:Inventory,p:Compiled,deadline:Instant,cancel:&AtomicBool)->i32{
 if inventory.files.len()>128{return error("file_limit",3)}
 let(mut parsed,mut count,mut unresolved,mut findings_count,mut suppressed)=(0usize,0usize,0usize,0usize,0usize);
 let mut files=Vec::new();
 for source in inventory.files{
  let a=match context::analyze(&source,deadline,cancel){Ok(a)=>a,Err(e)=>return error(e.code(),if e==Failure::Provider{3}else{4})};
  if a.status==Status::Parsed{parsed+=1}count+=a.observations.len();unresolved+=a.unresolved;
  if count>256{return error("size_limit",2)}
  let findings=match tls::evaluate(&a,&p,256-findings_count,deadline,cancel){Ok(f)=>f,Err(e)=>return fail(e)};
  findings_count+=findings.len();suppressed+=findings.iter().filter(|f|f.disposition=="suppressed_test").count();
  files.push(json!({"path":source.path,"language":match source.language{Language::Php=>"php",Language::Python=>"python"},"bytes":source.bytes.len(),"status":a.status,"observations":a.observations,"unresolved":a.unresolved,"findings":findings}));
 }
 if cancel.load(Ordering::Acquire){return error("cancelled",4)}if Instant::now()>=deadline{return error("deadline_exceeded",4)}
 let complete=parsed>0&&parsed==files.len()&&unresolved==0;let exit=if complete{0}else{3};
 let value=json!({"schema_version":"1","kind":"tls-verification","status":if complete{"evaluated"}else{"incomplete"},"exit_code":exit,"scan_performed":false,"digest":p.digest(),"resolution":"bounded_explicit_tls_candidates","coverage":{"file_count":files.len(),"parsed":parsed,"observation_count":count,"unresolved":unresolved,"finding_count":findings_count,"suppressed_count":suppressed,"active_count":findings_count-suppressed,"ignored_entries":inventory.ignored_entries,"unsupported_entries":inventory.unsupported_entries},"files":files});
 if value.to_string().len()+1>contracts::MAX_BYTES{return error("size_limit",2)}
 if !complete{eprintln!("CipherLint: incomplete_tls_verification")}
 emit(value,exit)
}
