// SPDX-License-Identifier: Apache-2.0
use cipherlint_core::{files::{Inventory,Language},flow};
use cipherlint_parsers::php::{Failure,Status};
use cipherlint_rules::{compiler::Compiled,randomness};
use crate::{contracts,scan_cli::{emit,error},rule_frontend::fail};
use serde_json::json;
use std::{sync::atomic::{AtomicBool,Ordering},time::Instant};
pub fn run(inventory:Inventory,p:Compiled,deadline:Instant,cancel:&AtomicBool)->i32{
 if inventory.files.len()>128{return error("file_limit",3)}
 let(mut parsed,mut keys,mut unknown,mut unrecognized)=(0usize,0usize,0usize,0usize);let mut files=Vec::new();let mut findings=Vec::new();
 for source in inventory.files{
  let r=match flow::analyze_keys(&source,deadline,cancel){Ok(r)=>r,Err(e)=>return error(e.code(),if e==Failure::Provider{3}else{4})};
  if r.status==Status::Parsed{parsed+=1}unrecognized+=r.unknown_calls;
  let observed=randomness::candidates(&r.facts);keys+=observed.len();if keys>256{return error("size_limit",2)}
  let mut file_keys=Vec::new();
  for x in observed{let quality=randomness::quality(x);if quality=="unknown"{unknown+=1}
   file_keys.push(json!({"sink":x.fact.api,"span":x.fact.span,"call_span":x.fact.call_span,"rng":x.origin.entropy_api.unwrap_or("unknown"),"quality":quality,"origin_spans":if quality=="unknown"{vec![]}else{x.origin.spans.clone()},"hops":if quality=="unknown"{0}else{x.origin.hops}}));
  }
  let m=match randomness::findings(&p,&r.facts,source.language,files.len(),256-findings.len(),deadline,cancel){Ok(m)=>m,Err(e)=>return fail(e)};findings.extend(m);
  files.push(json!({"path":source.path,"language":match source.language{Language::Php=>"php",Language::Python=>"python"},"status":r.status,"bytes":source.bytes.len(),"keys":file_keys,"unknown_calls":r.unknown_calls}));
 }
 if cancel.load(Ordering::Acquire){return error("cancelled",4)}if Instant::now()>=deadline{return error("deadline_exceeded",4)}
 let complete=!files.is_empty()&&parsed==files.len()&&unknown==0;let exit=if complete{0}else{3};
 let value=json!({"schema_version":"1","kind":"weak-randomness","status":if complete{"evaluated"}else{"incomplete"},"exit_code":exit,"scan_performed":false,"digest":p.digest(),"resolution":"bounded_key_provenance","coverage":{"file_count":files.len(),"parsed":parsed,"key_count":keys,"unknown_keys":unknown,"unknown_calls":unrecognized,"ignored_entries":inventory.ignored_entries,"unsupported_entries":inventory.unsupported_entries},"files":files,"findings":findings});
 if value.to_string().len()+1>contracts::MAX_BYTES{return error("size_limit",2)}
 if !complete{eprintln!("CipherLint: incomplete_weak_randomness")}
 emit(value,exit)
}
