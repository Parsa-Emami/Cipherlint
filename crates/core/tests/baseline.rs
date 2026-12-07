// SPDX-License-Identifier: Apache-2.0
use cipherlint_core::{baseline::{self,Entry,Key,Error},findings::{self,Candidate,Finding}};
use cipherlint_parsers::php::Span;
use std::{collections::BTreeMap,sync::atomic::AtomicBool,time::{Instant,Duration}};
const NOW:u64=1_800_000_000;
fn fixture()->(Finding,BTreeMap<String,String>,Entry){
 let d=Instant::now()+Duration::from_secs(5);let c=AtomicBool::new(false);
 let s=Span{start_byte:1,end_byte:2,start_line:1,end_line:1,start_column:2,end_column:3};
 let f=findings::assign(vec![Candidate{path:"src/a.py".into(),language:"python",rule_id:"tls-verification-disabled".into(),rule_version:"1",pack_digest:"a".repeat(64),api:"requests.get",category:"verify",span:s,matched_facts:vec![s],explanation:"reason",remediation:"fix",limitation:"bounded",disposition:"active"}],d,&c).unwrap().remove(0);
 let key=Key::parse(&"ab".repeat(32)).unwrap();let mac=baseline::fingerprint(&key,&f.candidate.path,b"abc",d,&c).unwrap();
 let e=Entry{finding_id:f.id.clone(),pack_digest:f.candidate.pack_digest.clone(),content_mac:mac.clone(),rationale:"Reviewed temporary exception".into(),expires_at:NOW+1};
 (f,BTreeMap::from([("src/a.py".into(),mac)]),e)
}
#[test]fn baseline_expiry_changed_code_rule_and_incomplete(){
 let(f,m,e)=fixture();let d=Instant::now()+Duration::from_secs(5);let c=AtomicBool::new(false);
 let eval=|m:&BTreeMap<String,String>,e:Entry,t,complete|baseline::evaluate(std::slice::from_ref(&f),m,vec![e],t,complete,d,&c).unwrap();
 assert_eq!(eval(&m,e.clone(),NOW,true).suppressed_count,1);
 assert_eq!(eval(&m,e.clone(),NOW+1,true).decisions[0].status,"expired");
 assert_eq!(eval(&m,e.clone(),NOW,false).decisions[0].status,"incomplete");
 let mut changed=m.clone();changed.insert("src/a.py".into(),"b".repeat(64));
 assert_eq!(eval(&changed,e.clone(),NOW,true).decisions[0].status,"changed_code");
 let mut rule=e.clone();rule.pack_digest="c".repeat(64);
 assert_eq!(eval(&m,rule,NOW,true).decisions[0].status,"changed_rule");
 let o=baseline::evaluate(&[],&m,vec![e.clone()],NOW,true,d,&c).unwrap();assert_eq!(o.unused_entry_ids,vec![e.finding_id]);
}
#[test]fn baseline_invalid_entries_and_keyed_content(){
 let(f,m,e)=fixture();let d=Instant::now()+Duration::from_secs(5);let c=AtomicBool::new(false);
 let mut blank=e.clone();blank.rationale=" ".into();assert_eq!(baseline::validate_entries(&[blank],NOW),Err(Error::Invalid));
 assert_eq!(baseline::validate_entries(&[e.clone(),e.clone()],NOW),Err(Error::Invalid));
 let mut future=e.clone();future.expires_at=NOW+baseline::MAX_FUTURE_SECONDS+1;assert_eq!(baseline::validate_entries(&[future],NOW),Err(Error::Invalid));
 let k=Key::parse(&"ab".repeat(32)).unwrap();assert_eq!(baseline::fingerprint(&k,"src/a.py",b"abc",d,&c).unwrap(),e.content_mac);
 assert_ne!(baseline::fingerprint(&k,"src/a.py",b"abd",d,&c).unwrap(),e.content_mac);
 assert_ne!(baseline::fingerprint(&k,"src/b.py",b"abc",d,&c).unwrap(),e.content_mac);
 assert_ne!(baseline::fingerprint(&Key::parse(&"cd".repeat(32)).unwrap(),"src/a.py",b"abc",d,&c).unwrap(),e.content_mac);
 assert!(Key::parse(&"00".repeat(32)).is_err());assert!(Key::parse("bad").is_err());
 assert_eq!(baseline::evaluate(&[f.clone()],&m,vec![e.clone()],NOW,true,d,&AtomicBool::new(true)),Err(Error::Cancelled));
 assert_eq!(baseline::evaluate(&[f],&m,vec![e],NOW,true,Instant::now(),&c),Err(Error::Deadline));
}
