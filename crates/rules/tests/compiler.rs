// SPDX-License-Identifier: Apache-2.0
use cipherlint_rules::compiler::{compile,Error,BUILTIN,MAX_PACK_BYTES};
use cipherlint_core::{files::{Language,SourceFile},flow};
use std::{sync::atomic::AtomicBool,time::{Instant,Duration}};
use serde_json::{json,Value};
const PACK:&[u8]=include_bytes!("../../../tests/fixtures/cipherlint/C13/pack.json");
fn run(b:&[u8])->Result<cipherlint_rules::compiler::Compiled,Error>{compile(b,Instant::now()+Duration::from_secs(5),&AtomicBool::new(false))}
fn wire(v:&Value)->Vec<u8>{serde_json::to_vec(v).unwrap()}
#[test]fn rule_pack_reorder_digest_and_semantic_change(){
 let a=run(PACK).unwrap();let b=run(include_bytes!("../../../tests/fixtures/cipherlint/C13/reordered.json")).unwrap();
 assert_eq!(a.pack(),b.pack());assert_eq!(a.digest(),b.digest());assert_eq!(a.digest(),run(BUILTIN).unwrap().digest());
 let mut v:Value=serde_json::from_slice(PACK).unwrap();v["rules"][0]["role"]=json!("tls");let c=run(&wire(&v)).unwrap();assert_ne!(a.digest(),c.digest());
}
#[test]fn rule_pack_rejects_executable_duplicate_version_and_cycles(){
 for b in [include_bytes!("../../../tests/fixtures/cipherlint/C13/executable.json").as_slice(),include_bytes!("../../../tests/fixtures/cipherlint/C13/cycle.json").as_slice(),b"{",b"{\"schema_version\":\"1\",\"schema_version\":\"1\",\"rules\":[]}"]{assert_eq!(run(b).unwrap_err(),Error::Invalid);}
 let mut v:Value=serde_json::from_slice(PACK).unwrap();v["schema_version"]=json!("2");assert_eq!(run(&wire(&v)).unwrap_err(),Error::Version);v["schema_version"]=json!("1");
 v["rules"][0]["requires"]=json!(["missing"]);assert_eq!(run(&wire(&v)).unwrap_err(),Error::Invalid);v["rules"][0]["requires"]=json!(["algorithm-literal-candidate"]);assert_eq!(run(&wire(&v)).unwrap_err(),Error::Invalid);
 v["rules"][0]["requires"]=json!([]);v["rules"][0]["id"]=v["rules"][1]["id"].clone();assert_eq!(run(&wire(&v)).unwrap_err(),Error::Invalid);
}
#[test]fn rule_pack_bounds_deadline_and_cancel(){
 assert_eq!(run(&vec![b' ';MAX_PACK_BYTES+1]).unwrap_err(),Error::Limit);
 let mut v:Value=serde_json::from_slice(PACK).unwrap();v["rules"][0]["requires"]=json!(vec!["a";9]);assert_eq!(run(&wire(&v)).unwrap_err(),Error::Limit);
 let r=v["rules"][1].clone();v["rules"]=json!(vec![r;65]);assert_eq!(run(&wire(&v)).unwrap_err(),Error::Limit);
 assert_eq!(compile(PACK,Instant::now(),&AtomicBool::new(false)).unwrap_err(),Error::Deadline);assert_eq!(compile(PACK,Instant::now()+Duration::from_secs(1),&AtomicBool::new(true)).unwrap_err(),Error::Cancelled);
}
fn facts(bytes:&[u8])->Vec<flow::FlowFact>{
 let source=SourceFile{path:"x.py".into(),language:Language::Python,bytes:bytes.to_vec()};flow::analyze(&source,Instant::now()+Duration::from_secs(5),&AtomicBool::new(false)).unwrap().facts
}
#[test]fn rule_evaluation_actual_flow_and_changed_origin(){
 let p=run(PACK).unwrap();let cancel=AtomicBool::new(false);let deadline=Instant::now()+Duration::from_secs(5);
 let a=facts(b"key = 'synthetic'\nAESGCM(key)\n");let b=facts(b"key = unknown\nAESGCM(key)\n");
 let m=p.evaluate(&a,256,deadline,&cancel).unwrap();assert_eq!(m.len(),1);assert_eq!(m[0].rule_id,"key-literal-candidate");
 assert!(p.evaluate(&b,256,deadline,&cancel).unwrap().is_empty());assert_eq!(p.evaluate(&a,0,deadline,&cancel),Err(Error::Limit));
 assert_eq!(p.evaluate(&a,256,deadline,&AtomicBool::new(true)),Err(Error::Cancelled));
}
#[test]fn rule_dependencies_are_conjunctive_and_order_independent(){
 let mut v:Value=serde_json::from_slice(PACK).unwrap();let mut r=v["rules"][1].clone();r["id"]=json!("dependent-key");r["requires"]=json!(["key-literal-candidate"]);v["rules"].as_array_mut().unwrap().push(r);
 let p=run(&wire(&v)).unwrap();let a=facts(b"key = 'synthetic'\nAESGCM(key)\n");let deadline=Instant::now()+Duration::from_secs(5);let cancel=AtomicBool::new(false);
 let m=p.evaluate(&a,256,deadline,&cancel).unwrap();assert_eq!(m.iter().map(|x|x.rule_id.as_str()).collect::<Vec<_>>(),["dependent-key","key-literal-candidate"]);
 v["rules"][3]["requires"]=json!(["algorithm-literal-candidate","key-literal-candidate"]);let p=run(&wire(&v)).unwrap();assert_eq!(p.evaluate(&a,256,deadline,&cancel).unwrap().len(),1);
}

#[test]fn rule_pack_rejects_positional_structs_and_duplicate_fields(){
 for b in [br#"["1",[["rule-a","key","literal","none",[]]]]"#.as_slice(),br#"{"schema_version":"1","rules":[["rule-a","key","literal","none",[]]]}"#.as_slice(),br#"{"schema_version":"1","rules":[{"id":"a","id":"b","role":"key","origin":"literal","summary":"none","requires":[]}]}"#.as_slice()]{assert_eq!(run(b).unwrap_err(),Error::Invalid);}
 let mut v:Value=serde_json::from_slice(PACK).unwrap();let mut r=v["rules"][1].clone();r["id"]=json!("dependent-key");r["requires"]=json!(["key-literal-candidate","algorithm-literal-candidate"]);v["rules"].as_array_mut().unwrap().push(r);
 let a=run(&wire(&v)).unwrap();v["rules"][3]["requires"].as_array_mut().unwrap().reverse();v["rules"].as_array_mut().unwrap().reverse();let b=run(&wire(&v)).unwrap();assert_eq!(a.digest(),b.digest());
}
