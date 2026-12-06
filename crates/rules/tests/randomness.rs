// SPDX-License-Identifier: Apache-2.0
use cipherlint_core::{files::{Language,SourceFile},flow};
use cipherlint_rules::{compiler::{compile,Error,RANDOMNESS},randomness::{candidates,findings,quality}};
use std::{sync::atomic::AtomicBool,time::{Duration,Instant}};
fn run(lang:Language,bytes:&[u8])->(Vec<String>,usize){
 let s=SourceFile{path:if lang==Language::Php{"x.php"}else{"x.py"}.into(),language:lang,bytes:bytes.to_vec()};
 let d=Instant::now()+Duration::from_secs(5);let c=AtomicBool::new(false);let p=compile(RANDOMNESS,d,&c).unwrap();
 let r=flow::analyze_keys(&s,d,&c).unwrap();let keys=candidates(&r.facts);let result=findings(&p,&r.facts,lang,0,256,d,&c).unwrap();
 (keys.iter().map(|f|quality(f).to_owned()).collect(),result.len())
}
#[test]fn randomness_c01_reference_pair_both_languages(){
 for (lang,unsafe_source,safe_source) in [(Language::Php,include_bytes!("../../../tests/fixtures/cipherlint/C14/unsafe.php").as_slice(),include_bytes!("../../../tests/fixtures/cipherlint/C14/safe.php").as_slice()),(Language::Python,include_bytes!("../../../tests/fixtures/cipherlint/C14/unsafe.py").as_slice(),include_bytes!("../../../tests/fixtures/cipherlint/C14/safe.py").as_slice())]{
  assert_eq!(run(lang,unsafe_source),(vec!["weak".into()],1));assert_eq!(run(lang,safe_source),(vec!["secure".into()],0));
 }
}
#[test]fn randomness_sink_provenance_and_direct_calls(){
 for(lang,source)in[(Language::Php,include_bytes!("../../../tests/fixtures/cipherlint/C14/sink.php").as_slice()),(Language::Python,include_bytes!("../../../tests/fixtures/cipherlint/C14/sink.py").as_slice()),(Language::Python,b"from cryptography.hazmat.primitives.ciphers.aead import AESGCM\nimport random\nAESGCM(random.getrandbits(256))\n"),(Language::Php,b"<?php openssl_encrypt($x, 'aes', mt_rand(1,255), 0, $iv);")]{assert_eq!(run(lang,source),(vec!["weak".into()],1));}
 for(lang,source)in[(Language::Python,b"from cryptography.hazmat.primitives.ciphers.aead import AESGCM\nimport secrets\nkey = secrets.token_bytes(32)\nAESGCM(key)\n".as_slice()),(Language::Php,b"<?php $key = random_bytes(32); openssl_encrypt($x, 'aes', $key, 0, $iv);")]{assert_eq!(run(lang,source),(vec!["secure".into()],0));}
}
#[test]fn randomness_nonsecurity_and_ambiguous_never_match(){
 for(lang,source)in[(Language::Php,include_bytes!("../../../tests/fixtures/cipherlint/C14/nonsecurity.php").as_slice()),(Language::Python,include_bytes!("../../../tests/fixtures/cipherlint/C14/nonsecurity.py").as_slice()),(Language::Python,b"import random\nkey = random.getrandbits(256)\n"),(Language::Python,b"import random\ndef score():\n    return bytes(random.getrandbits(8) for _ in range(32))\n")]{assert_eq!(run(lang,source),(vec![],0));}
 for source in [include_bytes!("../../../tests/fixtures/cipherlint/C14/ambiguous.py").as_slice(),b"key = random.getrandbits(256)\nAESGCM(key)\n",b"from cryptography.hazmat.primitives.ciphers.aead import AESGCM\nimport random\nrandom = other\nkey = random.getrandbits(256)\nAESGCM(key)\n",b"from cryptography.hazmat.primitives.ciphers.aead import AESGCM\nimport random\nkey = random.getrandbits(256)\nkey = unknown\nAESGCM(key)\n",b"from cryptography.hazmat.primitives.ciphers.aead import AESGCM\nimport random\nkey = random.getrandbits(256)\nAESGCM = other\nAESGCM(key)\n"]{assert_eq!(run(Language::Python,source),(vec!["unknown".into()],0));}
}
#[test]fn randomness_semantic_change_and_limits(){
 let d=Instant::now()+Duration::from_secs(5);let c=AtomicBool::new(false);let p=compile(RANDOMNESS,d,&c).unwrap();
 let src=SourceFile{path:"x.py".into(),language:Language::Python,bytes:b"from cryptography.hazmat.primitives.ciphers.aead import AESGCM\nimport random\nkey = random.getrandbits(256)\nAESGCM(key)\n".to_vec()};let a=flow::analyze_keys(&src,d,&c).unwrap();
 assert_eq!(findings(&p,&a.facts,src.language,0,0,d,&c),Err(Error::Limit));assert_eq!(findings(&p,&a.facts,src.language,0,256,d,&AtomicBool::new(true)),Err(Error::Cancelled));assert_eq!(findings(&p,&a.facts,src.language,0,256,Instant::now(),&c),Err(Error::Deadline));
 let mut v:serde_json::Value=serde_json::from_slice(RANDOMNESS).unwrap();v["rules"][0]["entropy_quality"]=serde_json::json!("secure");let changed=compile(&serde_json::to_vec(&v).unwrap(),d,&c).unwrap();assert_ne!(p.digest(),changed.digest());assert!(changed.evaluate(&a.facts,256,d,&c).unwrap().is_empty());
}
#[test]fn randomness_generator_shape_must_return_weak_bytes(){
 for source in [b"import random\ndef key_bytes():\n    x = random.getrandbits(8)\n    return b'fixed'\n".as_slice(),b"import random\ndef key_bytes():\n    return bytes(random.getrandbits(8) for _ in range(32) if False)\n",b"import random\nbytes = other\ndef key_bytes():\n    return bytes(random.getrandbits(8) for _ in range(32))\n"]{assert_eq!(run(Language::Python,source),(vec!["unknown".into()],0));}
}

#[test]fn randomness_python_import_identity_and_randbytes(){
 for source in [b"from cryptography.hazmat.primitives.ciphers.aead import AESGCM\nimport random\nkey = random.randbytes(32)\nAESGCM(key)\n".as_slice(),b"from Crypto.Cipher import AES\nimport random\nAES.new(random.randbytes(32), 1)\n"]{assert_eq!(run(Language::Python,source),(vec!["weak".into()],1));}
 for source in [b"import random\nAESGCM(random.randbytes(32))\n".as_slice(),b"from custom import AESGCM\nimport random\nAESGCM(random.randbytes(32))\n",b"from cryptography.hazmat.primitives.ciphers.aead import AESGCM\nimport random\nAESGCM = custom\nAESGCM(random.randbytes(32))\n"]{assert_eq!(run(Language::Python,source),(vec!["unknown".into()],0));}
}

#[test]fn randomness_import_rebinding_is_unknown(){
 let source=b"from cryptography.hazmat.primitives.ciphers.aead import AESGCM\nimport random\nimport random.custom\nkey = random.randbytes(32)\nAESGCM(key)\n";
 assert_eq!(run(Language::Python,source),(vec!["unknown".into()],0));
}

#[test]fn randomness_unresolved_module_call_is_effect_barrier(){
 let source=b"from cryptography.hazmat.primitives.ciphers.aead import AESGCM\nimport random\nkey = random.randbytes(32)\nsecrets.token_bytes(12)\nAESGCM(key)\n";
 assert_eq!(run(Language::Python,source),(vec!["unknown".into()],0));
}
