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

#[test]fn hash_kdf_reordered_pack_and_changed_context(){
 let c=AtomicBool::new(false);let d=Instant::now()+Duration::from_secs(5);
 let digest=hash_kdf::digest(hash_kdf::PACK,d,&c).unwrap();
 let mut p:serde_json::Value=serde_json::from_slice(hash_kdf::PACK).unwrap();p["rules"].as_array_mut().unwrap().reverse();
 assert_eq!(digest,hash_kdf::digest(&serde_json::to_vec(&p).unwrap(),d,&c).unwrap());
 p["rules"][0]["max_iterations"]=serde_json::json!(1001);
 assert_eq!(hash_kdf::digest(&serde_json::to_vec(&p).unwrap(),d,&c),Err(Error::Invalid));
 let (_,bad)=run(Language::Php,b"<?php $password_hash=hash('sha256',$password);");
 let (_,safe)=run(Language::Php,b"<?php $file_checksum=hash('sha256',$file_bytes);");
 assert_eq!(bad.len(),1);assert!(safe.is_empty());
}
#[test]fn hash_kdf_resource_and_parser_limits(){
 let (a,f)=run(Language::Php,format!("<?php {}", "$password_hash=hash('sha256',$password);\n".repeat(257)).as_bytes());
 assert_eq!(format!("{:?}",a.status),"ResourceLimit");assert!(a.observations.is_empty()&&f.is_empty());
 let (a,f)=run(Language::Python,b"password_hash = (\n");assert_ne!(format!("{:?}",a.status),"Parsed");assert!(f.is_empty());
 let s=SourceFile{path:"x.py".into(),language:Language::Python,bytes:b"import hashlib\npassword_hash = hashlib.sha256(password)\n".to_vec()};
 let d=Instant::now()+Duration::from_secs(5);
 assert!(context::analyze(&s,d,&AtomicBool::new(true)).is_err());
 assert!(context::analyze(&s,Instant::now(),&AtomicBool::new(false)).is_err());
}

#[test]fn hash_kdf_alias_escape_and_loop_rebinding_are_unresolved(){
 for src in [b"import hashlib\nalias = hashlib\npassword_hash = hashlib.sha256(password)\n".as_slice(),b"import hashlib\nfor hashlib in modules:\n    pass\npassword_hash = hashlib.sha256(password)\n",b"import hashlib\nmutate(hashlib)\npassword_hash = hashlib.sha256(password)\n"]{
  let(a,f)=run(Language::Python,src);assert!(f.is_empty());assert!(a.unresolved>0);
 }
}
