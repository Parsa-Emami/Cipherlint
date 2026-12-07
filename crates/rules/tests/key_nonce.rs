// SPDX-License-Identifier: Apache-2.0
use cipherlint_core::{files::{Language,SourceFile},flow};
use cipherlint_rules::{compiler::{compile,Error,KEY_NONCE},key_nonce};
use std::{sync::atomic::AtomicBool,time::{Duration,Instant}};
fn run(lang:Language,bytes:&[u8])->(Vec<String>,Vec<String>){
 let s=SourceFile{path:if lang==Language::Php{"x.php"}else{"x.py"}.into(),language:lang,bytes:bytes.to_vec()};
 let d=Instant::now()+Duration::from_secs(5);let c=AtomicBool::new(false);let p=compile(KEY_NONCE,d,&c).unwrap();let r=flow::analyze_key_nonce(&s,d,&c).unwrap();
 let (obs,findings)=key_nonce::evaluate(&s,&r,&p,256,d,&c).unwrap();assert!(!serde_json::to_string(&findings).unwrap().contains("synthetic-secret"));assert!(!serde_json::to_string(&obs).unwrap().contains("synthetic-secret"));
 (findings.iter().map(|f|f.rule_id.clone()).collect(),obs.iter().map(|o|o.origin.to_owned()).collect())
}
#[test]fn key_nonce_hardcoded_and_reused_both_languages(){
 let (ids,_)=run(Language::Php,include_bytes!("../../../tests/fixtures/cipherlint/C15/unsafe.php"));
 assert_eq!(ids,["hardcoded-key","hardcoded-key","fixed-aead-nonce","fixed-aead-nonce","reused-aead-nonce"]);
 let (ids,_)=run(Language::Python,include_bytes!("../../../tests/fixtures/cipherlint/C15/unsafe.py"));assert_eq!(ids,["hardcoded-key","reused-aead-nonce"]);
}
#[test]fn key_nonce_fresh_nonce_and_non_aead_negative(){
 for(lang,source)in[(Language::Php,include_bytes!("../../../tests/fixtures/cipherlint/C15/safe.php").as_slice()),(Language::Python,include_bytes!("../../../tests/fixtures/cipherlint/C15/safe.py").as_slice()),(Language::Php,include_bytes!("../../../tests/fixtures/cipherlint/C15/non-aead.php").as_slice())]{let(ids,origins)=run(lang,source);assert!(ids.is_empty(),"{ids:?}");assert!(!origins.is_empty()&&origins.iter().all(|x|x=="entropy"),"{origins:?}");}
}
#[test]fn key_nonce_rekey_scope_and_unknown_barriers(){
 for source in [b"<?php $k=random_bytes(32); $n=random_bytes(12); openssl_encrypt($d,'aes-256-gcm',$k,0,$n,$tag); $k=random_bytes(32); openssl_encrypt($d,'aes-256-gcm',$k,0,$n,$tag);".as_slice(),b"<?php $k=random_bytes(32); $n=random_bytes(12); openssl_encrypt($d,'aes-256-gcm',$k,0,$n,$tag); unknown(); openssl_encrypt($d,'aes-256-gcm',$k,0,$n,$tag);",b"<?php $k=random_bytes(32); $n=random_bytes(12); openssl_encrypt($d,'aes-256-gcm',$k,0,$n,$n); openssl_encrypt($d,'aes-256-gcm',$k,0,$n,$tag);"]{assert!(run(Language::Php,source).0.is_empty());}
 let (ids,origins)=run(Language::Python,include_bytes!("../../../tests/fixtures/cipherlint/C15/ambiguous.py"));assert!(ids.is_empty());assert!(origins.contains(&"unknown".to_owned()));
}
#[test]fn key_nonce_fixed_python_aead_constructor_not_reuse(){
 let (ids,_)=run(Language::Python,b"from Crypto.Cipher import AES\nimport secrets\nkey=secrets.token_bytes(32)\nnonce=b'fixed'\nAES.new(key,AES.MODE_GCM,nonce=nonce)\nAES.new(key,AES.MODE_GCM,nonce=nonce)\n");
 assert_eq!(ids,["fixed-aead-nonce","fixed-aead-nonce"]);
 let (ids,_)=run(Language::Python,b"from Crypto.Cipher import AES\nimport secrets\nkey=secrets.token_bytes(32)\nAES.new(key,AES.MODE_CBC,iv=b'fixed')\n");assert!(ids.is_empty());
}
#[test]fn key_nonce_redacted_deterministic_and_resource_bounds(){
 let source=SourceFile{path:"x.php".into(),language:Language::Php,bytes:include_bytes!("../../../tests/fixtures/cipherlint/C15/unsafe.php").to_vec()};
 let c=AtomicBool::new(false);let d=Instant::now()+Duration::from_secs(5);let p=compile(KEY_NONCE,d,&c).unwrap();let r=flow::analyze_key_nonce(&source,d,&c).unwrap();let a=key_nonce::evaluate(&source,&r,&p,256,d,&c).unwrap();assert_eq!(a,key_nonce::evaluate(&source,&r,&p,256,d,&c).unwrap());
 assert_eq!(key_nonce::evaluate(&source,&r,&p,0,d,&c),Err(Error::Limit));assert_eq!(key_nonce::evaluate(&source,&r,&p,256,d,&AtomicBool::new(true)),Err(Error::Cancelled));assert_eq!(key_nonce::evaluate(&source,&r,&p,256,Instant::now(),&c),Err(Error::Deadline));
 let mut v:serde_json::Value=serde_json::from_slice(KEY_NONCE).unwrap();v["rules"].as_array_mut().unwrap().reverse();let reordered=compile(&serde_json::to_vec(&v).unwrap(),d,&c).unwrap();assert_eq!(p.digest(),reordered.digest());assert_eq!(a,key_nonce::evaluate(&source,&r,&reordered,256,d,&c).unwrap());
 let many=SourceFile{path:"x.php".into(),language:Language::Php,bytes:format!("<?php {}", "openssl_encrypt($d,'aes-256-gcm','k',0,'n',$tag);\n".repeat(257)).into_bytes()};let r=flow::analyze_key_nonce(&many,d,&c).unwrap();assert_ne!(format!("{:?}",r.status),"Parsed");assert!(r.facts.is_empty()&&r.aead.is_empty());
}
#[test]fn key_nonce_duplicate_python_bindings_and_shadowing_fail_closed(){
 let (ids,_)=run(Language::Python,b"from cryptography.hazmat.primitives.ciphers.aead import AESGCM\nAESGCM(b'fixed',key=b'other')\n");assert!(ids.is_empty());
 let (ids,_)=run(Language::Python,b"from cryptography.hazmat.primitives.ciphers.aead import AESGCM\nimport AESGCM.custom\nAESGCM(b'fixed')\n");assert!(ids.is_empty());
}

#[test]fn key_nonce_dynamic_mode_and_missing_tag_are_unresolved(){
 let d=Instant::now()+Duration::from_secs(5);let c=AtomicBool::new(false);
 for(lang,src)in[(Language::Php,b"<?php $k=random_bytes(32); $n=random_bytes(12); openssl_encrypt($d,$algo,$k,0,$n,$tag); openssl_encrypt($d,'aes-256-gcm',$k,0,$n);".as_slice()),(Language::Python,b"from Crypto.Cipher import AES\nimport secrets\nkey=secrets.token_bytes(32)\nAES.new(key,mode,nonce=b'fixed')\n".as_slice())]{
  let s=SourceFile{path:"x".into(),language:lang,bytes:src.to_vec()};let r=flow::analyze_key_nonce(&s,d,&c).unwrap();assert!(r.unresolved_aead>0);assert!(r.aead.is_empty());
 }
}
