// SPDX-License-Identifier: Apache-2.0
//! Linux x86_64 analysis-worker boundary. No source execution or shell invocation.
use std::{io::{self,Read,Write},os::unix::process::{CommandExt,ExitStatusExt},process::{Child,Command,Stdio},sync::{mpsc,atomic::{AtomicBool,Ordering}},thread,time::{Duration,Instant}};
pub const MAX_ADDRESS_SPACE:u64=512*1024*1024;
pub const MAX_OUTPUT:usize=1_048_576;
pub const MAX_STDERR:usize=65_536;
const MAX_CPU_SECONDS:u64=121;
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub enum Error{Provider,Deadline,Cancelled,OutputLimit,WorkerFailed}
pub struct Output{pub code:i32,pub stdout:Vec<u8>,pub stderr:Vec<u8>}
#[cfg(all(target_os="linux",target_arch="x86_64"))]
mod linux {
 use super::*;
 #[repr(C)]struct Rlimit{cur:u64,max:u64}
 unsafe extern "C"{
  fn getrlimit(resource:i32,limit:*mut Rlimit)->i32;
  fn setrlimit(resource:i32,limit:*const Rlimit)->i32;
  fn prctl(option:i32,arg2:usize,arg3:usize,arg4:usize,arg5:usize)->i32;
  fn getppid()->i32;
  fn kill(pid:i32,sig:i32)->i32;
 }
 // Linux x86_64 ABI constants; no new registry dependency.
 const RLIMIT_CPU:i32=0;const RLIMIT_CORE:i32=4;const RLIMIT_AS:i32=9;
 const PR_SET_PDEATHSIG:i32=1;const SIGKILL:i32=9;
 fn limit(resource:i32,cap:u64)->io::Result<()>{
  let mut old=Rlimit{cur:0,max:0};
  if unsafe{getrlimit(resource,&mut old)}!=0{return Err(io::Error::last_os_error())}
  // Never relax inherited limits.
  let next=Rlimit{cur:old.cur.min(cap),max:old.max.min(cap)};
  if unsafe{setrlimit(resource,&next)}!=0{return Err(io::Error::last_os_error())}Ok(())
 }
 pub(super) fn configure(cmd:&mut Command,cpu:u64){
  let parent=std::process::id() as i32;
  cmd.process_group(0);
  // Only async-signal-safe syscalls in the pre-exec hook; no locks or allocation.
  unsafe{cmd.pre_exec(move||{
   if prctl(PR_SET_PDEATHSIG,SIGKILL as usize,0,0,0)!=0{return Err(io::Error::last_os_error())}
   if getppid()!=parent{return Err(io::Error::from_raw_os_error(3))}
   limit(RLIMIT_AS,MAX_ADDRESS_SPACE)?;
   limit(RLIMIT_CORE,0)?;
   limit(RLIMIT_CPU,cpu)?;
   Ok(())
  });}
 }
 pub(super) fn kill_group(child:&mut Child){
  // The worker owns a fresh process group. Kill before reaping its leader.
  if let Ok(pid)=i32::try_from(child.id()){unsafe{kill(-pid,SIGKILL);}}
  let _=child.kill();let _=child.wait();
 }
 pub fn constrain_self()->io::Result<()>{
  limit(RLIMIT_AS,MAX_ADDRESS_SPACE)?;limit(RLIMIT_CORE,0)?;limit(RLIMIT_CPU,MAX_CPU_SECONDS)
 }
}
#[cfg(all(target_os="linux",target_arch="x86_64"))]
pub use linux::constrain_self;
#[cfg(not(all(target_os="linux",target_arch="x86_64")))]
pub fn constrain_self()->io::Result<()>{Err(io::Error::new(io::ErrorKind::Unsupported,"analysis profile requires Linux x86_64"))}
fn check(deadline:Instant,cancel:&AtomicBool)->Result<(),Error>{
 if cancel.load(Ordering::Acquire){Err(Error::Cancelled)}else if Instant::now()>=deadline{Err(Error::Deadline)}else{Ok(())}
}
fn capture<R:Read+Send+'static>(reader:R,cap:usize)->mpsc::Receiver<Result<Vec<u8>,Error>>{
 let(tx,rx)=mpsc::sync_channel(1);
 thread::spawn(move||{
  let mut out=Vec::new();let result=reader.take(cap as u64+1).read_to_end(&mut out).map_err(|_|Error::WorkerFailed).and_then(|_|if out.len()>cap{Err(Error::OutputLimit)}else{Ok(out)});
  let _=tx.send(result);
 });rx
}
fn received(rx:&mpsc::Receiver<Result<Vec<u8>,Error>>,slot:&mut Option<Vec<u8>>)->Result<(),Error>{
 if slot.is_none(){match rx.try_recv(){Ok(r)=>*slot=Some(r?),Err(mpsc::TryRecvError::Empty)=>{},Err(mpsc::TryRecvError::Disconnected)=>return Err(Error::WorkerFailed)}}Ok(())
}
/// Run a trusted analysis executable, cap its address space and CPU, and buffer
/// its complete bounded output. Source/config bytes are stdin only. No shell.
/// The caller must use only an application-owned executable/arguments.
#[cfg(all(target_os="linux",target_arch="x86_64"))]
pub fn supervise(mut cmd:Command,input:Vec<u8>,deadline:Instant,cancel:&AtomicBool)->Result<Output,Error>{
 check(deadline,cancel)?;
 if input.len()>MAX_OUTPUT{return Err(Error::OutputLimit)}
 let remaining=deadline.saturating_duration_since(Instant::now());
 let cpu=remaining.as_secs().saturating_add(1).clamp(1,MAX_CPU_SECONDS);
 cmd.stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped());
 linux::configure(&mut cmd,cpu);
 let mut child=cmd.spawn().map_err(|_|Error::Provider)?;
 let mut stdin=child.stdin.take().expect("piped stdin");
 let out=capture(child.stdout.take().expect("piped stdout"),MAX_OUTPUT);
 let err=capture(child.stderr.take().expect("piped stderr"),MAX_STDERR);
 let(tx,written)=mpsc::sync_channel(1);
 thread::spawn(move||{let r=stdin.write_all(&input);drop(stdin);let _=tx.send(r);});
 let(mut stdout,mut stderr)=(None,None);
 loop{
  let result=check(deadline,cancel).and_then(|_|received(&out,&mut stdout)).and_then(|_|received(&err,&mut stderr));
  if let Err(e)=result{linux::kill_group(&mut child);return Err(e)}
  // Wait for pipe EOF before reaping. If a descendant keeps a pipe open, the
  // deadline kills the group while the leader PID is still reserved.
  if stdout.is_some()&&stderr.is_some(){
   match child.try_wait(){
    Ok(Some(status))=>{
     check(deadline,cancel)?;
     if status.signal().is_some(){return Err(Error::WorkerFailed)}
     let code=status.code().ok_or(Error::WorkerFailed)?;
     // A worker may reject invalid input early and close stdin. Its nonzero
     // typed outcome is retained; an incomplete write can never be clean.
     let write=written.recv_timeout(deadline.saturating_duration_since(Instant::now())).map_err(|_|Error::WorkerFailed)?;
     if code==0&&write.is_err(){return Err(Error::WorkerFailed)}
     check(deadline,cancel)?;
     return Ok(Output{code,stdout:stdout.unwrap(),stderr:stderr.unwrap()})
    },
    Ok(None)=>{},Err(_)=>{linux::kill_group(&mut child);return Err(Error::WorkerFailed)}
   }
  }
  thread::sleep(Duration::from_millis(2).min(deadline.saturating_duration_since(Instant::now())));
 }
}
#[cfg(not(all(target_os="linux",target_arch="x86_64")))]
pub fn supervise(_cmd:Command,_input:Vec<u8>,_deadline:Instant,_cancel:&AtomicBool)->Result<Output,Error>{Err(Error::Provider)}
