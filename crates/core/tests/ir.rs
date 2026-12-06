// SPDX-License-Identifier: Apache-2.0
use cipherlint_core::{files::{Language,SourceFile},ir::{lower,Role,ValueKind}};
use cipherlint_parsers::php::{Status,Failure};
use std::{sync::atomic::AtomicBool,time::{Instant,Duration}};
fn source(language:Language,bytes:&[u8])->SourceFile{SourceFile{path:if language==Language::Php{"src/crypto.php"}else{"src/crypto.py"}.into(),language,bytes:bytes.to_vec()}}
fn run(s:&SourceFile)->cipherlint_core::ir::Lowered{lower(s,Instant::now()+Duration::from_secs(5),&AtomicBool::new(false)).unwrap()}
#[test]fn crypto_ir_five_roles_both_languages(){
 for s in [source(Language::Php,include_bytes!("../../../tests/fixtures/cipherlint/C11/crypto.php")),source(Language::Python,include_bytes!("../../../tests/fixtures/cipherlint/C11/crypto.py"))]{
  let a=run(&s);assert_eq!(a.status,Status::Parsed,"{:?}",a);assert_eq!(a.facts.len(),5,"{:?}",a);
  for role in [Role::Algorithm,Role::Key,Role::Nonce,Role::Entropy,Role::Tls]{assert!(a.facts.iter().any(|f|f.role==role));}
  for f in &a.facts{assert!(f.call_span.start_byte<=f.span.start_byte&&f.span.end_byte<=f.call_span.end_byte&&f.span.end_byte<=s.bytes.len());}
  let key=a.facts.iter().find(|f|f.role==Role::Key).unwrap();assert_eq!(key.value_kind,ValueKind::Reference);assert_eq!(&s.bytes[key.span.start_byte..key.span.end_byte],if s.language==Language::Php{b"$key".as_slice()}else{b"key".as_slice()});
  assert!(!serde_json::to_string(&a).unwrap().contains("synthetic-secret"));assert_eq!(a,run(&s));
 }
}
#[test]fn crypto_ir_malformed_unsupported_and_unknown_explicit(){
 for s in [source(Language::Python,b"def broken(:\n"),source(Language::Php,b"<?php class C {}")]{
  let a=run(&s);assert_ne!(a.status,Status::Parsed);assert!(a.facts.is_empty());
 }
 let a=run(&source(Language::Python,b"custom.random_bytes(32)\n# secrets.token_bytes(32)\n"));assert_eq!(a.status,Status::Parsed);assert_eq!(a.unknown_calls,1);assert!(a.facts.is_empty());
}
#[test]fn crypto_ir_cancellation_and_fact_limit(){
 let s=source(Language::Python,b"secrets.token_bytes(32)\n");
 assert_eq!(lower(&s,Instant::now(),&AtomicBool::new(false)),Err(Failure::Deadline));assert_eq!(lower(&s,Instant::now()+Duration::from_secs(1),&AtomicBool::new(true)),Err(Failure::Cancelled));
 let many=source(Language::Python,"secrets.token_bytes(1)\n".repeat(4200).as_bytes());let a=run(&many);assert_eq!(a.status,Status::ResourceLimit);assert!(a.facts.is_empty());
}
