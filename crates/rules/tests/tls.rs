// SPDX-License-Identifier: Apache-2.0
use cipherlint_core::{files::{Language,SourceFile},tls as core};
use cipherlint_rules::{compiler::{compile,Error},tls};
use std::{sync::atomic::AtomicBool,time::{Duration,Instant}};
fn run(lang:Language,path:&str,bytes:&[u8])->(core::Analysis,Vec<tls::Finding>){
 let s=SourceFile{path:path.into(),language:lang,bytes:bytes.to_vec()};
 let d=Instant::now()+Duration::from_secs(5);let c=AtomicBool::new(false);let p=compile(tls::PACK,d,&c).unwrap();let a=core::analyze(&s,d,&c).unwrap();
 let f=tls::evaluate(&a,&p,256,d,&c).unwrap();(a,f)
}
#[test]fn tls_positive_and_negative_both_languages(){
 for(lang,bad,good)in[(Language::Php,include_bytes!("../../../tests/fixtures/cipherlint/C17/unsafe.php").as_slice(),include_bytes!("../../../tests/fixtures/cipherlint/C17/safe.php").as_slice()),(Language::Python,include_bytes!("../../../tests/fixtures/cipherlint/C17/unsafe.py").as_slice(),include_bytes!("../../../tests/fixtures/cipherlint/C17/safe.py").as_slice())]{
 let(a,f)=run(lang,"src/fixture",bad);assert_eq!(a.unresolved,0);assert_eq!(f.len(),2);assert!(f.iter().all(|f|f.rule_id=="tls-verification-disabled"&&f.disposition=="active"&&!f.remediation.is_empty()));
 let(a,f)=run(lang,"src/fixture",good);assert_eq!(a.unresolved,0);assert!(f.is_empty());}
}
#[test]fn tls_suppression_is_explicit_and_visible(){
 let s=include_bytes!("../../../tests/fixtures/cipherlint/C17/suppressed.py");
 let(_,f)=run(Language::Python,"src/tests/test_tls.py",s);assert_eq!(f.len(),1);assert_eq!(f[0].disposition,"suppressed_test");
 let(_,f)=run(Language::Python,"src/app.py",s);assert_eq!(f[0].disposition,"active");
 let(_,f)=run(Language::Python,"src/tests/test_tls.py",include_bytes!("../../../tests/fixtures/cipherlint/C17/unsafe.py"));assert!(f.iter().all(|x|x.disposition=="active"));
}
#[test]fn tls_unknown_and_shadowed_fail_closed(){
 for s in [b"requests.get(url, verify=False)\n".as_slice(),b"import requests\nrequests=other\nrequests.get(url, verify=False)\n",b"import requests\nrequests.get(url, verify=flag)\n",b"import requests\nrequests.get(url, verify=False, verify=True)\n"]{let(a,f)=run(Language::Python,"src/a.py",s);assert!(a.unresolved>0);assert!(f.is_empty())}
 let(a,f)=run(Language::Php,"src/a.php",b"<?php curl_setopt($ch,CURLOPT_SSL_VERIFYHOST,1);");assert!(a.unresolved>0);assert!(f.is_empty());
}
#[test]fn tls_deterministic_bounds_and_cancellation(){
 let s=SourceFile{path:"src/a.php".into(),language:Language::Php,bytes:include_bytes!("../../../tests/fixtures/cipherlint/C17/unsafe.php").to_vec()};
 let d=Instant::now()+Duration::from_secs(5);let c=AtomicBool::new(false);let p=compile(tls::PACK,d,&c).unwrap();
 let a=core::analyze(&s,d,&c).unwrap();assert_eq!(a,core::analyze(&s,d,&c).unwrap());
 assert_eq!(tls::evaluate(&a,&p,0,d,&c),Err(Error::Limit));assert_eq!(tls::evaluate(&a,&p,256,d,&AtomicBool::new(true)),Err(Error::Cancelled));assert_eq!(tls::evaluate(&a,&p,256,Instant::now(),&c),Err(Error::Deadline));
 let(a,f)=run(Language::Php,"src/a.php",format!("<?php {}", "curl_setopt($ch,CURLOPT_SSL_VERIFYPEER,false);\n".repeat(257)).as_bytes());assert_eq!(format!("{:?}",a.status),"ResourceLimit");assert!(f.is_empty());
}

#[test]fn tls_alias_provenance_and_false_clean_regression(){
 for src in [b"import requests as client\nclient.post(url, verify=False)\n".as_slice(),b"import requests as session_api\nsession_api.get(url, verify=False)\n"]{
  let(a,f)=run(Language::Python,"src/a.py",src);assert_eq!(a.unresolved,0);assert_eq!(f.len(),1);assert_eq!(f[0].rule_id,"tls-verification-disabled");
 }
 let(a,f)=run(Language::Python,"src/a.py",b"import requests as client\nclient.get(url, verify=True)\n");assert_eq!(a.unresolved,0);assert!(f.is_empty());
 for src in [b"import requests as client\nclient=other\nclient.get(url, verify=False)\n".as_slice(),b"import requests as client\nalias=client\nalias.post(url, verify=False)\n",b"from requests import get\nget(url, verify=False)\n",b"import requests as client\nclient.get(url, verify=flag)\n",b"import requests as client\nclient.post(url, verify=False)\nimport other as client\n",b"import requests\nrequests.Session()\n"]{
  let(a,f)=run(Language::Python,"src/a.py",src);assert!(a.unresolved>0,"{src:?}");assert!(f.is_empty(),"{src:?}");
 }
}
