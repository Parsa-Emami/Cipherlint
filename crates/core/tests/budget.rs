// SPDX-License-Identifier: Apache-2.0
//! Real Linux resource enforcement, using fixed synthetic test programs only.
use cipherlint_core::budget::{self,Error,MAX_ADDRESS_SPACE};
use std::{process::Command,sync::atomic::AtomicBool,time::{Duration,Instant}};
fn python(script:&str)->Command{let mut c=Command::new("/usr/bin/python3");c.args(["-I","-S","-c",script]);c.env_clear();c}
fn deadline()->Instant{Instant::now()+Duration::from_secs(10)}
#[test]
fn budget_actual_address_space_cpu_and_core_limits(){
 let cmd=python("import resource\nassert resource.getrlimit(resource.RLIMIT_AS)[0] <= 536870912\nassert resource.getrlimit(resource.RLIMIT_CPU)[0] <= 11\nassert resource.getrlimit(resource.RLIMIT_CORE)==(0,0)\ntry:\n bytearray(600*1024*1024)\nexcept MemoryError:\n print('C21_REAL_RLIMIT_AS_PASS')\nelse:\n raise AssertionError('allocation unexpectedly succeeded')");
 assert_eq!(MAX_ADDRESS_SPACE,536870912);
 let out=budget::supervise(cmd,vec![],deadline(),&AtomicBool::new(false)).unwrap();
 assert_eq!(out.code,0);assert_eq!(out.stdout,b"C21_REAL_RLIMIT_AS_PASS\n");
}
#[test]
fn budget_actual_deadline_discards_partial_output(){
 let now=Instant::now();
 let result=budget::supervise(python("import time\nprint('partial',flush=True)\ntime.sleep(30)"),vec![],now+Duration::from_millis(200),&AtomicBool::new(false));
 assert!(matches!(result,Err(Error::Deadline)));assert!(now.elapsed()<Duration::from_secs(5));
}
#[test]
fn budget_actual_cancel_kills_worker_and_bounds_output(){
 let flag=AtomicBool::new(false);
 std::thread::scope(|scope|{
  scope.spawn(||{std::thread::sleep(Duration::from_millis(150));flag.store(true,std::sync::atomic::Ordering::Release);});
  assert!(matches!(budget::supervise(python("import time\ntime.sleep(30)"),vec![],deadline(),&flag),Err(Error::Cancelled)));
 });
 let out=budget::supervise(python("import sys\nsys.stdout.write('x'*1048577)"),vec![],deadline(),&AtomicBool::new(false));
 assert!(matches!(out,Err(Error::OutputLimit)));
 let out=budget::supervise(python("import os,signal\nos.kill(os.getpid(),signal.SIGKILL)"),vec![],deadline(),&AtomicBool::new(false));
 assert!(matches!(out,Err(Error::WorkerFailed)));
}
#[test]
fn budget_actual_repeated_worker_recovery(){
 for _ in 0..3{
  let out=budget::supervise(python("import sys\nsys.stdout.buffer.write(sys.stdin.buffer.read())"),b"synthetic input".to_vec(),deadline(),&AtomicBool::new(false)).unwrap();
  assert_eq!(out.code,0);assert_eq!(out.stdout,b"synthetic input");
 }
}
