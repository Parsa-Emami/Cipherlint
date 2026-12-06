// SPDX-License-Identifier: Apache-2.0
use cipherlint_core::files::{Inventory,Language};
use cipherlint_parsers::{php::{self,Status,Failure},python};
use crate::scan_cli::{emit,error};
use serde_json::json;
use std::{sync::atomic::AtomicBool,time::Instant};
pub fn run(inventory:Inventory,deadline:Instant,cancel:&AtomicBool,language:Language)->i32{
 let (kind,grammar,version,diagnostic,parse)=match language{Language::Php=>("php-syntax","tree-sitter-php","0.24.2","incomplete_php_syntax",php::parse as fn(&[u8],Instant,&AtomicBool)->Result<php::Parsed,Failure>),Language::Python=>("python-syntax","tree-sitter-python","0.25.0","incomplete_python_syntax",python::parse as fn(&[u8],Instant,&AtomicBool)->Result<php::Parsed,Failure>)};
 // Bound the wire size and browser JSON complexity before producing an outcome.
 if inventory.files.len()>512{return error("file_limit",3)}
 let(mut parsed,mut syntax,mut unsupported,mut encoding,mut limited)=(0,0,0,0,0);
 let mut files=Vec::new();
 for source in inventory.files{
  let r=match parse(&source.bytes,deadline,cancel){Ok(r)=>r,Err(e)=>return error(e.code(),if e==Failure::Provider{3}else{4})};
  match r.status{Status::Parsed=>parsed+=1,Status::SyntaxError=>syntax+=1,Status::UnsupportedSyntax=>unsupported+=1,Status::InvalidEncoding=>encoding+=1,Status::ResourceLimit=>limited+=1}
  files.push(json!({"path":source.path,"status":r.status,"bytes":source.bytes.len(),"node_count":r.nodes.len(),"syntax_errors":r.syntax_errors,"unsupported_nodes":r.unsupported_nodes,"diagnostics":r.diagnostics}));
 }
 if cancel.load(std::sync::atomic::Ordering::Acquire){return error("cancelled",4)}
 if Instant::now()>=deadline{return error("deadline_exceeded",4)}
 let complete=!files.is_empty()&&parsed==files.len();
 let status=if complete{"parsed"}else{"incomplete"};
 let exit=if complete{0}else{3};
 let value=json!({"schema_version":"1","kind":kind,"status":status,"exit_code":exit,"scan_performed":false,"grammar":grammar,"grammar_version":version,"coverage":{"file_count":files.len(),"parsed":parsed,"syntax_error":syntax,"unsupported_syntax":unsupported,"invalid_encoding":encoding,"resource_limit":limited,"ignored_entries":inventory.ignored_entries,"unsupported_entries":inventory.unsupported_entries},"files":files});
 if json_nodes(&value)>20_000||value.to_string().len()+1>crate::contracts::MAX_BYTES{return error("size_limit",2)}
 if !complete{eprintln!("CipherLint: {diagnostic}")}
 emit(value,exit)
}

fn json_nodes(v:&serde_json::Value)->usize{1+match v{serde_json::Value::Array(a)=>a.iter().map(json_nodes).sum::<usize>(),serde_json::Value::Object(o)=>o.values().map(json_nodes).sum::<usize>(),_=>0}}
