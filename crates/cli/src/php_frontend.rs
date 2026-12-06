// SPDX-License-Identifier: Apache-2.0
use cipherlint_core::files::Inventory;
use cipherlint_parsers::php::{self,Status,Failure};
use crate::scan_cli::{emit,error};
use serde_json::json;
use std::{sync::atomic::AtomicBool,time::Instant};
pub fn run(inventory:Inventory,deadline:Instant,cancel:&AtomicBool)->i32{
 // Bound the wire size and browser JSON complexity before producing an outcome.
 if inventory.files.len()>512{return error("file_limit",3)}
 let(mut parsed,mut syntax,mut unsupported,mut encoding,mut limited)=(0,0,0,0,0);
 let mut files=Vec::new();
 for source in inventory.files{
  let r=match php::parse(&source.bytes,deadline,cancel){Ok(r)=>r,Err(e)=>return error(e.code(),if e==Failure::Provider{3}else{4})};
  match r.status{Status::Parsed=>parsed+=1,Status::SyntaxError=>syntax+=1,Status::UnsupportedSyntax=>unsupported+=1,Status::InvalidEncoding=>encoding+=1,Status::ResourceLimit=>limited+=1}
  files.push(json!({"path":source.path,"status":r.status,"bytes":source.bytes.len(),"node_count":r.nodes.len(),"syntax_errors":r.syntax_errors,"unsupported_nodes":r.unsupported_nodes,"diagnostics":r.diagnostics}));
 }
 if cancel.load(std::sync::atomic::Ordering::Acquire){return error("cancelled",4)}
 if Instant::now()>=deadline{return error("deadline_exceeded",4)}
 let complete=!files.is_empty()&&parsed==files.len();
 let status=if complete{"parsed"}else{"incomplete"};
 let exit=if complete{0}else{3};
 let value=json!({"schema_version":"1","kind":"php-syntax","status":status,"exit_code":exit,"scan_performed":false,"grammar":"tree-sitter-php","grammar_version":"0.24.2","coverage":{"file_count":files.len(),"parsed":parsed,"syntax_error":syntax,"unsupported_syntax":unsupported,"invalid_encoding":encoding,"resource_limit":limited,"ignored_entries":inventory.ignored_entries,"unsupported_entries":inventory.unsupported_entries},"files":files});
 if value.to_string().len()+1>crate::contracts::MAX_BYTES{return error("size_limit",2)}
 if !complete{eprintln!("CipherLint: incomplete_php_syntax")}
 emit(value,exit)
}
