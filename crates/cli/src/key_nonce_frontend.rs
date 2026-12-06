// SPDX-License-Identifier: Apache-2.0
use cipherlint_core::{files::{Inventory,Language},flow};
use cipherlint_parsers::php::{Failure,Status};
use cipherlint_rules::{compiler::Compiled,key_nonce};
use crate::{contracts,scan_cli::{emit,error},rule_frontend::fail};
use serde_json::json;
use std::{sync::atomic::{AtomicBool,Ordering},time::Instant};
pub fn run(inventory:Inventory,p:Compiled,deadline:Instant,cancel:&AtomicBool)->i32{
 if inventory.files.len()>128{return error("file_limit",3)}
 let(mut parsed,mut count,mut unknown,mut findings_count,mut calls,mut unresolved)=(0usize,0usize,0usize,0usize,0usize,0usize);
 let mut files=Vec::new();
 for source in inventory.files{
  let r=match flow::analyze_key_nonce(&source,deadline,cancel){Ok(r)=>r,Err(e)=>return error(e.code(),if e==Failure::Provider{3}else{4})};
  if r.status==Status::Parsed{parsed+=1}calls+=r.unknown_calls;unresolved+=r.unresolved_aead;
  let (obs,findings)=match key_nonce::evaluate(&source,&r,&p,256-findings_count,deadline,cancel){Ok(v)=>v,Err(e)=>return fail(e)};
  count+=obs.len();findings_count+=findings.len();unknown+=obs.iter().filter(|x|x.origin=="unknown").count();
  if count>256{return error("size_limit",2)}
  // Only location and categorical provenance; never serialize raw material or hashes of it.
  let observations:Vec<_>=obs.iter().map(|o|json!({"sink":o.sink,"role":o.role,"origin":o.origin,"span":o.fact.fact.span,"call_span":o.fact.fact.call_span,"origin_spans":if o.origin=="unknown"{vec![]}else{o.fact.origin.spans.clone()},"reuse_of":o.reuse_of})).collect();
  files.push(json!({"path":source.path,"language":match source.language{Language::Php=>"php",Language::Python=>"python"},"status":r.status,"bytes":source.bytes.len(),"unknown_calls":r.unknown_calls,"unresolved_aead":r.unresolved_aead,"observations":observations,"findings":findings}));
 }
 if cancel.load(Ordering::Acquire){return error("cancelled",4)}if Instant::now()>=deadline{return error("deadline_exceeded",4)}
 let complete=!files.is_empty()&&parsed==files.len()&&unknown==0&&unresolved==0;let exit=if complete{0}else{3};
 let value=json!({"schema_version":"1","kind":"key-nonce","status":if complete{"evaluated"}else{"incomplete"},"exit_code":exit,"scan_performed":false,"digest":p.digest(),"resolution":"bounded_key_nonce_provenance","coverage":{"file_count":files.len(),"parsed":parsed,"observation_count":count,"unknown_origins":unknown,"finding_count":findings_count,"unknown_calls":calls,"unresolved_aead":unresolved,"ignored_entries":inventory.ignored_entries,"unsupported_entries":inventory.unsupported_entries},"files":files});
 if value.to_string().len()+1>contracts::MAX_BYTES{return error("size_limit",2)}
 if !complete{eprintln!("CipherLint: incomplete_key_nonce")}
 emit(value,exit)
}
