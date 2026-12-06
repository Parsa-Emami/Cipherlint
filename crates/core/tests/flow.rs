// SPDX-License-Identifier: Apache-2.0
use cipherlint_core::{files::{Language,SourceFile},flow::{analyze,FlowResult,OriginKind,Summary},ir::Role};
use cipherlint_parsers::php::{Status,Failure};
use std::{sync::atomic::AtomicBool,time::{Duration,Instant}};
fn source(language:Language,bytes:&[u8])->SourceFile{SourceFile{path:if language==Language::Php{"src/flow.php"}else{"src/flow.py"}.into(),language,bytes:bytes.to_vec()}}
fn run(s:&SourceFile)->FlowResult{analyze(s,Instant::now()+Duration::from_secs(5),&AtomicBool::new(false)).unwrap()}
#[test]fn flow_alias_and_entropy_both_languages(){
 for s in [source(Language::Php,include_bytes!("../../../tests/fixtures/cipherlint/C12/flow.php")),source(Language::Python,include_bytes!("../../../tests/fixtures/cipherlint/C12/flow.py"))]{
  let a=run(&s);assert_eq!(a.status,Status::Parsed,"{:?}",a);assert_eq!(a.facts.len(),4);
  let key=a.facts.iter().find(|f|f.fact.role==Role::Key).unwrap();assert_eq!(key.origin.kind,OriginKind::Literal,"{:?}",a);assert_eq!(key.origin.hops,2);assert!(key.origin.spans[0].end_byte<key.fact.span.start_byte);
  let nonce=a.facts.iter().find(|f|f.fact.role==Role::Nonce).unwrap();assert_eq!(nonce.origin.kind,OriginKind::EntropyCandidate);assert_eq!(nonce.origin.summary,Summary::Entropy);assert_eq!(nonce.origin.hops,2);
  assert_eq!(a.facts.iter().find(|f|f.fact.role==Role::Algorithm).unwrap().origin.kind,OriginKind::Literal);
  assert_eq!(a,run(&s));assert!(!serde_json::to_string(&a).unwrap().contains("synthetic-secret"));
 }
}
#[test]fn flow_scope_branch_and_unknown_effects(){
 let s=source(Language::Python,b"key = 'outer'\ndef f(key):\n    AESGCM(key)\ndef g():\n    key = 'inner'\n    AESGCM(key)\nkey = 'before'\nif flag:\n    key = 'maybe'\nAESGCM(key)\nkey = 'before'\nunknown()\nAESGCM(key)\n");
 let a=run(&s);assert_eq!(a.status,Status::Parsed,"{:?}",a);
 let keys:Vec<_>=a.facts.iter().filter(|f|f.fact.role==Role::Key).map(|f|f.origin.kind).collect();
 assert_eq!(keys,[OriginKind::Unknown,OriginKind::Literal,OriginKind::Unknown,OriginKind::Unknown]);
}
#[test]fn flow_shadowing_and_overwrite_are_conservative(){
 let s=source(Language::Python,b"key = 'old'\nkey = missing\nAESGCM(key)\nsecrets = other\nnonce = secrets.token_bytes(12)\nAES.new(key, 1, nonce=nonce)\n");
 let a=run(&s);assert_eq!(a.status,Status::Parsed);for f in a.facts.iter().filter(|f|matches!(f.fact.role,Role::Key|Role::Nonce|Role::Entropy)){assert_eq!(f.origin.kind,OriginKind::Unknown,"{:?}",f);}
}
#[test]fn flow_hash_summary_and_hop_limit(){
 let s=source(Language::Php,b"<?php $a = hash('sha256', $data); $b = $a; openssl_encrypt($x, 'aes', $b, 0, $iv);");
 let a=run(&s);let key=a.facts.iter().find(|f|f.fact.role==Role::Key).unwrap();assert_eq!(key.origin.kind,OriginKind::CallCandidate);assert_eq!(key.origin.summary,Summary::Hash);
 let mut code=String::from("key = 'x'\n");for _ in 0..17{code.push_str("key = key\n")}code.push_str("AESGCM(key)\n");let a=run(&source(Language::Python,code.as_bytes()));assert_eq!(a.facts.last().unwrap().origin.kind,OriginKind::Unknown);
}
#[test]fn flow_bounds_and_invalid_source(){
 let mut code=String::new();for i in 0..1025{code.push_str(&format!("v{i} = 1\n"))}let s=source(Language::Python,code.as_bytes());let a=run(&s);assert_eq!(a.status,Status::ResourceLimit);assert!(a.facts.is_empty());
 let bad=source(Language::Python,b"def broken(:\n");let a=run(&bad);assert_ne!(a.status,Status::Parsed);assert!(a.facts.is_empty());
 assert_eq!(analyze(&s,Instant::now(),&AtomicBool::new(false)),Err(Failure::Deadline));assert_eq!(analyze(&s,Instant::now()+Duration::from_secs(1),&AtomicBool::new(true)),Err(Failure::Cancelled));
}
