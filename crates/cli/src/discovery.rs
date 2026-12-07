// SPDX-License-Identifier: Apache-2.0
use crate::{contracts::{self,Budget,ScanInput,Language as InputLanguage},scan_cli::{emit,error,contract_error,invalid_arguments}};
use cipherlint_core::files::{self,Language,Limits,Error};
use serde_json::json;
use std::{path::PathBuf,sync::{Arc,atomic::AtomicBool},time::{Duration,Instant}};
pub fn run(args:&[String],worker:bool)->i32{
 let scan=args.first().map(String::as_str)==Some("scan");
 let findings=scan||args.first().map(String::as_str)==Some("check-findings");
 let tls=args.first().map(String::as_str)==Some("check-tls");
 let hash_kdf=args.first().map(String::as_str)==Some("check-hash-kdf");
 let key_nonce=args.first().map(String::as_str)==Some("check-key-nonce");
 let randomness=args.first().map(String::as_str)==Some("check-randomness");
 let rules=args.first().map(String::as_str)==Some("evaluate-rules");
 let flow=args.first().map(String::as_str)==Some("data-flow");
 let crypto=args.first().map(String::as_str)==Some("crypto-ir");
 let syntax=match args.first().map(String::as_str){Some("parse-php")=>Some(Language::Php),Some("parse-python")=>Some(Language::Python),_=>None};
 if args.len()==2&&args[1]=="--help"{println!("Usage: cipherlint {} --config - --root DIR {}[--ignore PREFIX] [--cancel]\nBounded local PHP/Python analysis; no source execution.",args[0],if scan{"[--fail-on info|low|medium|high|critical] "}else if findings{"[--format json|sarif] [--baseline] "}else{""});return 0}
 let(mut config,mut root,mut cancel,mut ignores,mut format,mut baseline)=(false,None,false,Vec::new(),None,false);let mut i=1;let mut threshold=None;
 while i<args.len(){match args[i].as_str(){
 "--config" if !config&&args.get(i+1).map(String::as_str)==Some("-")=>{config=true;i+=2},
 "--root" if root.is_none()=>{let Some(v)=args.get(i+1)else{return invalid_arguments()};if v.is_empty()||v.starts_with('-'){return invalid_arguments()}root=Some(PathBuf::from(v));i+=2},
 "--ignore" if ignores.len()<128=>{let Some(v)=args.get(i+1)else{return invalid_arguments()};if v.starts_with('-'){return invalid_arguments()}ignores.push(v.clone());i+=2},
 "--fail-on" if scan&&threshold.is_none()=>{match args.get(i+1).map(String::as_str){Some(v @ ("info"|"low"|"medium"|"high"|"critical"))=>threshold=Some(v),_=>return invalid_arguments()}i+=2},
 "--format" if findings&&!scan&&format.is_none()=>{match args.get(i+1).map(String::as_str){Some("json")=>format=Some(false),Some("sarif")=>format=Some(true),_=>return invalid_arguments()}i+=2},
 "--baseline" if findings&&!scan&&!baseline=>{baseline=true;i+=1},
 "--cancel" if !cancel=>{cancel=true;i+=1},
 _=>return invalid_arguments()
 }}
 let Some(root)=root else{return invalid_arguments()};if !config||baseline&&format==Some(true){return invalid_arguments()}
 let flag=Arc::new(AtomicBool::new(cancel));let b=Budget::new(Duration::from_secs(2),flag.clone());
 let wire=match contracts::read_bounded(&b){Ok(v)=>v,Err(e)=>return contract_error(e)};
 let value=match contracts::validate_value(if baseline{"baseline-input"}else{"input"},&wire,&b){Ok(v)=>v,Err(e)=>return contract_error(e)};
 // The public entrypoint validates the bounded envelope before starting the
 // isolated analysis worker. The worker validates again; only its complete
 // output is published. Deadline covers worker startup, discovery, parsing,
 // rule evaluation, hashing, serialization and output collection.
 if !worker{
  let cfg=if baseline{&value["config"]}else{&value};
  let Some(ms)=cfg["limits"]["deadline_ms"].as_u64()else{return error("invalid_contract",2)};
  return crate::budget_frontend::run(args,wire,Duration::from_millis(ms),&flag);
 }
 let (value,baseline)=if baseline{match crate::findings_frontend::baseline_input(value){Ok(v)=>v,Err(code)=>return code}}else{(value,None)};
 let cfg:ScanInput=match serde_json::from_value(value){Ok(v)=>v,Err(_)=>return error("invalid_contract",2)};
 let langs:Vec<_>=cfg.languages.iter().map(|l|match l{InputLanguage::Php=>Language::Php,InputLanguage::Python=>Language::Python}).collect();
 if syntax.is_some_and(|lang|langs.len()!=1||langs[0]!=lang){return error("invalid_contract",2)}
 let deadline=Instant::now()+Duration::from_millis(cfg.limits.deadline_ms);
 let compiled=if rules||randomness||key_nonce{match crate::rule_frontend::admit(&cfg.rule_pack_digest,deadline,&flag,randomness,key_nonce){Ok(p)=>Some(p),Err(code)=>return code}}else{None};
 if hash_kdf{if let Err(code)=crate::hash_kdf_frontend::admit(&cfg.rule_pack_digest,deadline,&flag){return code}}
 let tls_pack=if tls{match crate::tls_frontend::admit(&cfg.rule_pack_digest,deadline,&flag){Ok(p)=>Some(p),Err(code)=>return code}}else{None};
 if scan&&!std::fs::symlink_metadata(&root).is_ok_and(|m|m.is_dir()&&!m.file_type().is_symlink()){return error("missing_prerequisite",3)}
 let finding_packs=if findings{match crate::findings_frontend::admit(&cfg.rule_pack_digest,deadline,&flag){Ok(p)=>Some(p),Err(code)=>return code}}else{None};
 let remaining=deadline.saturating_duration_since(Instant::now());
 let limits=Limits{max_file_bytes:cfg.limits.max_file_bytes,max_total_bytes:cfg.limits.max_total_bytes,max_files:cfg.limits.max_files as usize,deadline:remaining};
 match files::discover(&root,&cfg.targets,&langs,&ignores,limits,&flag){
 Ok(v) if findings=>crate::findings_frontend::run(v,finding_packs.unwrap(),deadline,&flag,format.unwrap_or(false),baseline,if scan{Some((&cfg.request_id,threshold.unwrap_or("high")))}else{None}),
 Ok(v) if tls=>crate::tls_frontend::run(v,tls_pack.unwrap(),deadline,&flag),
 Ok(v) if hash_kdf=>crate::hash_kdf_frontend::run(v,&cfg.rule_pack_digest,deadline,&flag),
 Ok(v) if key_nonce=>crate::key_nonce_frontend::run(v,compiled.unwrap(),deadline,&flag),
 Ok(v) if randomness=>crate::randomness_frontend::run(v,compiled.unwrap(),deadline,&flag),
 Ok(v) if rules=>crate::rule_frontend::evaluate(v,compiled.unwrap(),deadline,&flag),
 Ok(v) if flow=>crate::flow_frontend::run(v,deadline,&flag),
 Ok(v) if crypto=>crate::ir_frontend::run(v,deadline,&flag),
 Ok(v) if syntax.is_some()=>crate::syntax_frontend::run(v,deadline,&flag,syntax.unwrap()),
 Ok(v)=>{let paths:Vec<_>=v.files.iter().map(|f|f.path.as_str()).collect();let value=json!({"schema_version":"1","kind":"source-inventory","status":"discovered","exit_code":0,"scan_performed":false,"files":paths,"file_count":paths.len(),"total_bytes":v.total_bytes,"ignored_entries":v.ignored_entries,"unsupported_entries":v.unsupported_entries});if value.to_string().len()+1>contracts::MAX_BYTES{return error("size_limit",2)}emit(value,0)},
 Err(e)=>error(e.code(),match e{Error::Cancelled|Error::Deadline=>4,Error::InvalidPath|Error::EntryLimit=>2,_=>3})
 }
}
