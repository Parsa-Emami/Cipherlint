// SPDX-License-Identifier: Apache-2.0
//! Dependency-free deterministic mutation harness, compiled by core regressions.
//! Static source only, never executed. This is not coverage-guided libFuzzer.
use cipherlint_core::{files::{Language,SourceFile},ir,flow,hash_kdf,tls};
use cipherlint_parsers::{php,python};
use php::{Failure,Span,Status};
use std::{sync::atomic::AtomicBool,time::{Duration,Instant}};
pub const SEED:u64=0x25c1_2026_1207_0001;
pub const CASES_PER_LANGUAGE:usize=384;
pub struct Rng(u64);
impl Rng{
 pub fn new(seed:u64)->Self{assert_ne!(seed,0);Self(seed)}
 fn next(&mut self)->u64{let mut x=self.0;x^=x<<13;x^=x>>7;x^=x<<17;self.0=x;x}
 fn index(&mut self,n:usize)->usize{(self.next()%n as u64)as usize}
}
pub fn mutate(seed:&[u8],rng:&mut Rng,iteration:usize)->Vec<u8>{
 let mut bytes=seed.to_vec();if iteration%16==0{return bytes}
 let tokens:[&[u8];12]=[b"\0",b"\xff",b"(",b")",b"'",b"\n",b"\\",b"[]",b"::",b"verify=False",b"/*",b"    "];
 for _ in 0..=rng.index(8){
  let at=rng.index(bytes.len()+1);
  match rng.index(6){
   0 if at<bytes.len()=>{bytes[at]^=1<<rng.index(8);},
   1 if at<bytes.len()=>{bytes.remove(at);},
   2=>{bytes.insert(at,rng.next() as u8);},
   3=>{let t=tokens[rng.index(tokens.len())];bytes.splice(at..at,t.iter().copied());},
   4=>{bytes.truncate(at);},
   _=>{let end=(at+1+rng.index(16)).min(bytes.len());let chunk=bytes[at..end].to_vec();bytes.splice(at..at,chunk);}
  }
  bytes.truncate(4096);
 }
 bytes
}
fn span(s:Span,len:usize){
 assert!(s.start_byte<=s.end_byte&&s.end_byte<=len);
 assert!(s.start_line>0&&s.end_line>0&&s.start_column>0&&s.end_column>0);
 assert!((s.start_line,s.start_column)<=(s.end_line,s.end_column));
}
fn deadline()->Instant{Instant::now()+Duration::from_secs(2)}
/// Fail on panic, invalid AST parent/span, nondeterminism or an untyped provider
/// failure. Explicit deadline/cancel are tested separately. Report never exposes source.
pub fn exercise(language:Language,bytes:&[u8]){
 let cancel=AtomicBool::new(false);
 let parse=|d|match language{Language::Php=>php::parse(bytes,d,&cancel),Language::Python=>python::parse(bytes,d,&cancel)};
 let p=parse(deadline()).expect("bounded parser provider");
 assert_eq!(p,parse(deadline()).expect("deterministic parser provider"));
 assert!(p.nodes.len()<=php::MAX_NODES);
 for(i,n)in p.nodes.iter().enumerate(){span(n.span,bytes.len());assert!(n.parent.is_none_or(|j|j<i));}
 for d in &p.diagnostics{span(d.span,bytes.len());}
 let src=SourceFile{path:if language==Language::Php{"src/sample.php"}else{"src/sample.py"}.into(),language,bytes:bytes.to_vec()};
 let ir=ir::lower(&src,deadline(),&cancel).expect("IR provider");
 assert_eq!(ir, cipherlint_core::ir::lower(&src,deadline(),&cancel).expect("deterministic IR"));
 if ir.status!=Status::Parsed{assert!(ir.facts.is_empty());}
 for f in &ir.facts{span(f.span,bytes.len());span(f.call_span,bytes.len());}
 let flow=flow::analyze_key_nonce(&src,deadline(),&cancel).expect("flow provider");
 if flow.status!=Status::Parsed{assert!(flow.facts.is_empty()&&flow.aead.is_empty());}
 for f in &flow.facts{span(f.fact.span,bytes.len());for &s in &f.origin.spans{span(s,bytes.len());}}
 let h=hash_kdf::analyze(&src,deadline(),&cancel).expect("hash provider");
 if h.status!=Status::Parsed{assert!(h.observations.is_empty());}
 for o in &h.observations{span(o.span,bytes.len());}
 let t=tls::analyze(&src,deadline(),&cancel).expect("TLS provider");
 if t.status!=Status::Parsed{assert!(t.observations.is_empty());}
 for o in &t.observations{span(o.span,bytes.len());}
}
pub fn cancellation(language:Language,bytes:&[u8]){
 let src=SourceFile{path:"sample".into(),language,bytes:bytes.to_vec()};let c=AtomicBool::new(true);let d=deadline();
 assert!(matches!(ir::lower(&src,d,&c),Err(Failure::Cancelled)));
 assert!(matches!(flow::analyze_key_nonce(&src,d,&c),Err(Failure::Cancelled)));
 assert!(matches!(hash_kdf::analyze(&src,d,&c),Err(Failure::Cancelled)));
 assert!(matches!(tls::analyze(&src,d,&c),Err(Failure::Cancelled)));
 let c=AtomicBool::new(false);let d=Instant::now();
 assert!(matches!(ir::lower(&src,d,&c),Err(Failure::Deadline)));
 assert!(matches!(flow::analyze_key_nonce(&src,d,&c),Err(Failure::Deadline)));
}
