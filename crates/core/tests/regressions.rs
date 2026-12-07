// SPDX-License-Identifier: Apache-2.0
#[path="../../../fuzz/fuzz_targets/parser.rs"]mod harness;
use cipherlint_core::files::Language;
use std::time::{Duration,Instant};
const PHP:&[&[u8]]=&[
 include_bytes!("../../../tests/fixtures/cipherlint/C01/unsafe.php"),
 include_bytes!("../../../tests/fixtures/cipherlint/C15/unsafe.php"),
 include_bytes!("../../../tests/fixtures/cipherlint/C16/unsafe.php"),
 include_bytes!("../../../tests/fixtures/cipherlint/C17/unsafe.php"),
 b"<?php function f(){return 1;}",b"<?php $a = (",b"",b"<?php \0"
];
const PY:&[&[u8]]=&[
 include_bytes!("../../../tests/fixtures/cipherlint/C01/unsafe.py"),
 include_bytes!("../../../tests/fixtures/cipherlint/C15/unsafe.py"),
 include_bytes!("../../../tests/fixtures/cipherlint/C16/unsafe.py"),
 include_bytes!("../../../tests/fixtures/cipherlint/C25/tls-alias.py"),
 b"def f():\n    return 1\n",b"x = (",b"",b"\xff"
];
#[test]fn c25_parser_ir_flow_seeded_mutation(){
 let start=Instant::now();
 for(lang,seeds)in[(Language::Php,PHP),(Language::Python,PY)]{
  let mut rng=harness::Rng::new(harness::SEED);
  for i in 0..harness::CASES_PER_LANGUAGE{
   assert!(start.elapsed()<Duration::from_secs(60),"campaign exceeded deadline");
   let bytes=harness::mutate(seeds[i%seeds.len()],&mut rng,i);
   // --nocapture rerun prints the exact synthetic case before native calls,
   // including enough information to reproduce a signal/abort.
   eprintln!("C25_CASE language={lang:?} seed={:016x} index={i} len={}",harness::SEED,bytes.len());
   let run=std::panic::catch_unwind(||harness::exercise(lang,&bytes));
   if run.is_err(){
    // Bounded greedy deletion for a reproducible Rust panic; native crashes
    // instead use the logged seed/index and a separate minimization process.
    let mut reduced=bytes.clone();let mut step=(reduced.len()/2).max(1);let mut attempts=0;
    while step>0&&attempts<64{
     let mut at=0;while at<reduced.len()&&attempts<64{
      let mut candidate=reduced.clone();let end=(at+step).min(candidate.len());candidate.drain(at..end);attempts+=1;
      if std::panic::catch_unwind(||harness::exercise(lang,&candidate)).is_err(){reduced=candidate;}else{at+=step;}
     }step/=2;
    }
    panic!("C25 minimized synthetic reproducer language={lang:?} bytes={reduced:?}");
   }
  }
 }
 println!("C25_PARSER_FUZZ_PASS seed={:016x} cases={}",harness::SEED,2*harness::CASES_PER_LANGUAGE);
}
#[test]fn c25_known_resource_and_cancellation_regressions(){
 use cipherlint_parsers::{php,python};
 use std::sync::atomic::AtomicBool;
 let c=AtomicBool::new(false);
 for(lang,src)in[(Language::Php,b"<?php $x=1;".as_slice()),(Language::Python,b"x=1\n".as_slice())]{harness::cancellation(lang,src);}
 let oversize=vec![b' ';php::MAX_SOURCE+1];let deep=format!("x={}1{}\n","(".repeat(300),")".repeat(300));
 assert_eq!(php::parse(&oversize,Instant::now()+Duration::from_secs(5),&c).unwrap().status,php::Status::ResourceLimit);
 assert_eq!(python::parse(deep.as_bytes(),Instant::now()+Duration::from_secs(5),&c).unwrap().status,php::Status::ResourceLimit);
}
