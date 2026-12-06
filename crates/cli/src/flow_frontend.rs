// SPDX-License-Identifier: Apache-2.0
use cipherlint_core::{files::{Inventory,Language},flow::{self,OriginKind}};
use cipherlint_parsers::php::{Failure,Status};
use crate::scan_cli::{emit,error};
use serde_json::json;
use std::{sync::atomic::{AtomicBool,Ordering},time::Instant};
pub fn run(inventory:Inventory,deadline:Instant,cancel:&AtomicBool)->i32{
 if inventory.files.len()>256{return error("file_limit",3)}
 let(mut parsed,mut facts,mut unknown,mut origins)=(0usize,0usize,0usize,0usize);let mut files=Vec::new();
 for source in inventory.files{
  let r=match flow::analyze(&source,deadline,cancel){Ok(r)=>r,Err(e)=>return error(e.code(),if e==Failure::Provider{3}else{4})};
  if r.status==Status::Parsed{parsed+=1}
  facts+=r.facts.len();unknown+=r.unknown_calls;origins+=r.facts.iter().filter(|f|f.origin.kind==OriginKind::Unknown).count();
  if facts>256{return error("size_limit",2)}
  files.push(json!({"path":source.path,"language":match source.language{Language::Php=>"php",Language::Python=>"python"},"status":r.status,"bytes":source.bytes.len(),"facts":r.facts,"unknown_calls":r.unknown_calls}));
 }
 if cancel.load(Ordering::Acquire){return error("cancelled",4)}if Instant::now()>=deadline{return error("deadline_exceeded",4)}
 let complete=!files.is_empty()&&parsed==files.len();
 let value=json!({"schema_version":"1","kind":"data-flow","status":if complete{"analyzed"}else{"incomplete"},"exit_code":if complete{0}else{3},"scan_performed":false,"resolution":"bounded_syntactic_provenance","coverage":{"file_count":files.len(),"parsed":parsed,"fact_count":facts,"unknown_calls":unknown,"unknown_origins":origins,"ignored_entries":inventory.ignored_entries,"unsupported_entries":inventory.unsupported_entries},"files":files});
 if value.to_string().len()+1>crate::contracts::MAX_BYTES{return error("size_limit",2)}
 if !complete{eprintln!("CipherLint: incomplete_data_flow")}
 emit(value,if complete{0}else{3})
}
