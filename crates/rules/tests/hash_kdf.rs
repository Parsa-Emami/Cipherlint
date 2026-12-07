// SPDX-License-Identifier: Apache-2.0
use cipherlint_core::{files::{Language,SourceFile},hash_kdf as context};
use cipherlint_rules::{compiler::Error,hash_kdf};
use std::{sync::atomic::AtomicBool,time::{Duration,Instant}};
fn run(lang:Language,bytes:&[u8])->(context::Analysis,Vec<hash_kdf::Finding>){
 let s=SourceFile{path:"fixture".into(),language:lang,bytes:bytes.to_vec()};
 let d=Instant::now()+Duration::from_secs(5);let c=AtomicBool::new(false);
 let a=context::analyze(&s,d,&c).unwrap();let findings=hash_kdf::evaluate(&a,256,d,&c).unwrap();(a,findings)
}
#[test]fn password_and_checksum_contexts_both_languages(){
 for(lang,unsafe_src,safe_src)in[
  (Language::Php,include_bytes!("../../../tests/fixtures/cipherlint/C16/unsafe.php").as_slice(),include_bytes!("../../../tests/fixtures/cipherlint/C16/safe.php").as_slice()),
  (Language::Python,include_bytes!("../../../tests/fixtures/cipherlint/C16/unsafe.py").as_slice(),include_bytes!("../../../tests/fixtures/cipherlint/C16/safe.py").as_slice())
 ]{
  let(a,f)=run(lang,unsafe_src);assert_eq!(a.unresolved,0);assert_eq!(f.iter().map(|x|x.rule_id).collect::<Vec<_>>(),["password-fast-hash","password-low-work-pbkdf2"]);
  let(a,f)=run(lang,safe_src);assert!(f.is_empty());assert_eq!(a.unresolved,0);assert_eq!(a.observations.len(),2);
  assert!(a.observations.iter().any(|o|o.context==context::Context::FileChecksum));
 }
}
#[test]fn missing_import_and_shadowing_do_not_claim_findings(){
 for src in [b"password_hash = hashlib.sha256(password)\n".as_slice(),b"import hashlib\nhashlib = unknown\npassword_hash = hashlib.sha256(password)\n".as_slice()]{let(a,f)=run(Language::Python,src);assert!(f.is_empty());assert!(a.unresolved>0);}
}
#[test]fn deterministic_bounds_and_redaction(){
 let s=SourceFile{path:"x.php".into(),language:Language::Php,bytes:b"<?php $password_hash=hash('sha256',$password);".to_vec()};
 let d=Instant::now()+Duration::from_secs(5);let c=AtomicBool::new(false);
 let a=context::analyze(&s,d,&c).unwrap();assert_eq!(a,context::analyze(&s,d,&c).unwrap());
 assert_eq!(hash_kdf::evaluate(&a,0,d,&c),Err(Error::Limit));
 assert_eq!(hash_kdf::evaluate(&a,256,d,&AtomicBool::new(true)),Err(Error::Cancelled));
 assert_eq!(hash_kdf::evaluate(&a,256,Instant::now(),&c),Err(Error::Deadline));
 assert!(!serde_json::to_string(&a).unwrap().contains("$password"));
}
