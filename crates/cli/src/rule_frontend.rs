// SPDX-License-Identifier: Apache-2.0
use cipherlint_core::{files::{Inventory,Language},flow::{self,OriginKind}};
use cipherlint_parsers::php::{Failure,Status};
use cipherlint_rules::compiler::{self,Compiled,Error,BUILTIN,RANDOMNESS,KEY_NONCE};
use crate::{contracts::{self,Budget},scan_cli::{emit,error,contract_error,invalid_arguments}};
use serde_json::json;
use std::{sync::{Arc,atomic::{AtomicBool,Ordering}},time::{Duration,Instant}};
pub(crate) fn fail(e:Error)->i32{error(e.code(),match e{Error::Cancelled|Error::Deadline=>4,Error::Provider=>3,_=>2})}
pub fn admit(digest:&str,deadline:Instant,cancel:&AtomicBool,randomness:bool,key_nonce:bool)->Result<Compiled,i32>{
 let p=compiler::compile(if key_nonce{KEY_NONCE}else if randomness{RANDOMNESS}else{BUILTIN},deadline,cancel).map_err(fail)?;
 if p.digest()!=digest{return Err(error("invalid_contract",2))}Ok(p)
}
pub fn compile_cli(args:&[String])->i32{
 if args.len()==2&&args[1]=="--help"{println!("Usage: cipherlint compile-rules --pack -|builtin|randomness|key-nonce [--cancel]");return 0}
 let (mode,cancel)=match args.iter().map(String::as_str).collect::<Vec<_>>().as_slice(){["compile-rules","--pack",mode@("-"|"builtin"|"randomness"|"key-nonce")]=>(*mode,false),["compile-rules","--pack",mode@("-"|"builtin"|"randomness"|"key-nonce"),"--cancel"]=>(*mode,true),_=>return invalid_arguments()};
 let flag=Arc::new(AtomicBool::new(cancel));let deadline=Instant::now()+Duration::from_secs(2);
 let bytes=if mode=="builtin"{BUILTIN.to_vec()}else if mode=="randomness"{RANDOMNESS.to_vec()}else if mode=="key-nonce"{KEY_NONCE.to_vec()}else{let b=Budget::new(Duration::from_secs(2),flag.clone());match contracts::read_bounded(&b){Ok(x)=>x,Err(e)=>return contract_error(e)}};
 let p=match compiler::compile(&bytes,deadline,&flag){Ok(p)=>p,Err(e)=>return fail(e)};
 emit(json!({"schema_version":"1","kind":"rule-pack","status":"compiled","exit_code":0,"scan_performed":false,"digest":p.digest(),"pack":p.pack()}),0)
}
pub fn evaluate(inventory:Inventory,p:Compiled,deadline:Instant,cancel:&AtomicBool)->i32{
 if inventory.files.len()>128{return error("file_limit",3)}
 let(mut parsed,mut facts,mut unknown,mut origins,mut matches)=(0usize,0usize,0usize,0usize,0usize);
 let mut files=Vec::new();let mut matched=Vec::new();
 for source in inventory.files{
  let r=match flow::analyze(&source,deadline,cancel){Ok(r)=>r,Err(e)=>return error(e.code(),if e==Failure::Provider{3}else{4})};
  if r.status==Status::Parsed{parsed+=1}
  facts+=r.facts.len();unknown+=r.unknown_calls;origins+=r.facts.iter().filter(|f|f.origin.kind==OriginKind::Unknown).count();
  if facts>128{return error("size_limit",2)}
  let m=match p.evaluate(&r.facts,256-matches,deadline,cancel){Ok(m)=>m,Err(e)=>return fail(e)};
  matches+=m.len();for x in m{matched.push(json!({"file_index":files.len(),"fact_index":x.fact_index,"rule_id":x.rule_id}));}
  files.push(json!({"path":source.path,"language":match source.language{Language::Php=>"php",Language::Python=>"python"},"status":r.status,"bytes":source.bytes.len(),"facts":r.facts,"unknown_calls":r.unknown_calls}));
 }
 if cancel.load(Ordering::Acquire){return error("cancelled",4)}if Instant::now()>=deadline{return error("deadline_exceeded",4)}
 let complete=!files.is_empty()&&parsed==files.len();let exit=if complete{0}else{3};
 let flow=json!({"schema_version":"1","kind":"data-flow","status":if complete{"analyzed"}else{"incomplete"},"exit_code":exit,"scan_performed":false,"resolution":"bounded_syntactic_provenance","coverage":{"file_count":files.len(),"parsed":parsed,"fact_count":facts,"unknown_calls":unknown,"unknown_origins":origins,"ignored_entries":inventory.ignored_entries,"unsupported_entries":inventory.unsupported_entries},"files":files});
 let value=json!({"schema_version":"1","kind":"rule-evaluation","status":if complete{"evaluated"}else{"incomplete"},"exit_code":exit,"scan_performed":false,"digest":p.digest(),"pack":p.pack(),"flow":flow,"matches":matched});
 if value.to_string().len()+1>contracts::MAX_BYTES{return error("size_limit",2)}
 if !complete{eprintln!("CipherLint: incomplete_rule_evaluation")}
 emit(value,exit)
}
