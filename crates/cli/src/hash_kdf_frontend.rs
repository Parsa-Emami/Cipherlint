// SPDX-License-Identifier: Apache-2.0
use cipherlint_core::{files::{Inventory,Language},hash_kdf as context};
use cipherlint_parsers::php::{Failure,Status};
use cipherlint_rules::hash_kdf;
use crate::{contracts,scan_cli::{emit,error,invalid_arguments},rule_frontend::fail};
use serde_json::json;
use std::{sync::atomic::{AtomicBool,Ordering},time::{Instant,Duration}};
pub fn digest_cli(args:&[String])->i32{
 if args.len()!=1{return invalid_arguments()}
 match hash_kdf::digest(hash_kdf::PACK,Instant::now()+Duration::from_secs(2),&AtomicBool::new(false)){
  Ok(d)=>{println!("{d}");0},Err(e)=>fail(e)
 }
}
pub fn admit(digest:&str,deadline:Instant,cancel:&AtomicBool)->Result<(),i32>{
 let actual=hash_kdf::digest(hash_kdf::PACK,deadline,cancel).map_err(fail)?;
 if digest!=actual{return Err(error("invalid_contract",2))}Ok(())
}
pub fn run(inventory:Inventory,digest:&str,deadline:Instant,cancel:&AtomicBool)->i32{
 if inventory.files.len()>128{return error("file_limit",3)}
 let(mut parsed,mut count,mut unresolved,mut finding_count)=(0usize,0usize,0usize,0usize);
 let mut files=Vec::new();
 for source in inventory.files{
  let a=match context::analyze(&source,deadline,cancel){Ok(a)=>a,Err(e)=>return error(e.code(),if e==Failure::Provider{3}else{4})};
  if a.status==Status::Parsed{parsed+=1}
  count+=a.observations.len();unresolved+=a.unresolved;
  if count>256{return error("size_limit",2)}
  let findings=match hash_kdf::evaluate(&a,256-finding_count,deadline,cancel){Ok(f)=>f,Err(e)=>return fail(e)};
  finding_count+=findings.len();
  files.push(json!({"path":source.path,"language":match source.language{Language::Php=>"php",Language::Python=>"python"},"bytes":source.bytes.len(),"status":a.status,"observations":a.observations,"unresolved":a.unresolved,"findings":findings}));
 }
 if cancel.load(Ordering::Acquire){return error("cancelled",4)}if Instant::now()>=deadline{return error("deadline_exceeded",4)}
 let complete=parsed>0&&parsed==files.len()&&unresolved==0;let exit=if complete{0}else{3};
 let value=json!({"schema_version":"1","kind":"hash-kdf","status":if complete{"evaluated"}else{"incomplete"},"exit_code":exit,"scan_performed":false,"digest":digest,"resolution":"bounded_direct_context_candidates","coverage":{"file_count":files.len(),"parsed":parsed,"observation_count":count,"unresolved":unresolved,"finding_count":finding_count,"ignored_entries":inventory.ignored_entries,"unsupported_entries":inventory.unsupported_entries},"files":files});
 if value.to_string().len()+1>contracts::MAX_BYTES{return error("size_limit",2)}
 if !complete{eprintln!("CipherLint: incomplete_hash_kdf")}
 emit(value,exit)
}
