// SPDX-License-Identifier: Apache-2.0
//! Single-host Linux private report repository; OS account is the trust boundary.
use serde::{Deserialize,Serialize};
use std::{collections::{BTreeMap,BTreeSet},fs::{self,File,OpenOptions},io::{self,Read,Write},os::unix::fs::{MetadataExt,OpenOptionsExt,DirBuilderExt},path::{Path,PathBuf},process::{Command,Stdio},time::{Duration,Instant}};
const MAX_BYTES:usize=1_048_576;
const MAX_TOTAL:u64=16*1024*1024;
const MAX_RECORDS:usize=128;
const MAX_MANIFEST:usize=256*1024;
const NOFOLLOW:i32=0x20000; // Linux O_NOFOLLOW; supported profile only.
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub enum Error{Unauthorized,Expired,Replay,Conflict,InvalidId,Limit,Busy,Corrupt,DiskFull,Io,ProviderUnavailable,CommitUncertain}
impl Error{pub fn code(self)->&'static str{match self{Self::Unauthorized=>"unauthorized",Self::Expired=>"expired",Self::Replay=>"replay",Self::Conflict=>"operation_conflict",Self::InvalidId=>"invalid_id",Self::Limit=>"storage_limit",Self::Busy=>"writer_busy",Self::Corrupt=>"corrupt_store",Self::DiskFull=>"disk_full",Self::Io=>"io_error",Self::ProviderUnavailable=>"provider_unavailable",Self::CommitUncertain=>"commit_uncertain"}}}
type R<T>=Result<T,Error>;
fn ioerr(e:io::Error)->Error{if matches!(e.raw_os_error(),Some(28)|Some(122)){Error::DiskFull}else{Error::Io}}
fn uid_from(path:&Path)->R<u32>{
 let status=fs::read_to_string(path).map_err(|_|Error::ProviderUnavailable)?;
 let line=status.lines().find(|l|l.starts_with("Uid:")).ok_or(Error::ProviderUnavailable)?;
 let ids:Vec<u32>=line.split_whitespace().skip(1).map(str::parse).collect::<Result<_,_>>().map_err(|_|Error::ProviderUnavailable)?;
 if ids.len()!=4||ids.iter().any(|x|*x!=ids[0]){return Err(Error::Unauthorized)}Ok(ids[0])
}
fn uid()->R<u32>{uid_from(Path::new("/proc/self/status"))}
pub fn valid_id(v:&str)->bool{!v.is_empty()&&v.len()<=128&&v.as_bytes()[0].is_ascii_alphanumeric()&&v.bytes().all(|b|b.is_ascii_alphanumeric()||b"_-.".contains(&b))}
fn hash_ok(v:&str)->bool{v.len()==64&&v.bytes().all(|b|b.is_ascii_digit()||(b'a'..=b'f').contains(&b))}
pub fn digest(bytes:&[u8])->R<String>{
 // Trust the OS-installed absolute executable, not PATH or shell/user arguments.
 let mut p=Command::new("/usr/bin/sha256sum").arg("-").env_clear().stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::null()).spawn().map_err(|_|Error::ProviderUnavailable)?;
 let written=p.stdin.take().ok_or(Error::ProviderUnavailable)?.write_all(bytes);
 let output=p.wait_with_output().map_err(|_|Error::ProviderUnavailable)?;
 written.map_err(|_|Error::ProviderUnavailable)?;
 let text=std::str::from_utf8(&output.stdout).map_err(|_|Error::ProviderUnavailable)?;
 let h=text.split_whitespace().next().ok_or(Error::ProviderUnavailable)?;
 if !output.status.success()||!hash_ok(h){return Err(Error::ProviderUnavailable)}Ok(h.to_owned())
}
#[derive(Debug,Clone,Serialize,Deserialize,PartialEq,Eq)]
#[serde(deny_unknown_fields)]
pub struct Receipt{pub operation_id:String,pub object_id:String,pub sha256:String,pub bytes:u64,pub owner:u32,pub generation:u64}
#[derive(Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
struct Manifest{version:u32,owner:u32,generation:u64,records:BTreeMap<String,Receipt>}
pub struct Grant{owner:u32,object:String,expires:Instant,used:bool,write:bool}
impl Grant{
 pub fn local(object:&str,write:bool)->R<Self>{if !valid_id(object){return Err(Error::InvalidId)}Ok(Self{owner:uid()?,object:object.into(),expires:Instant::now()+Duration::from_secs(30),used:false,write})}
 fn consume(&mut self,owner:u32,object:&str,write:bool)->R<()>{
  if self.used{return Err(Error::Replay)}
  if Instant::now()>=self.expires{return Err(Error::Expired)}
  if self.owner!=owner||self.object!=object||self.write!=write{return Err(Error::Unauthorized)}
  self.used=true;Ok(())
 }
}
// Explicit unlock before closing the descriptor: a concurrent fork may briefly
// inherit the open file description even when the descriptor is close-on-exec.
struct WriterLock(File);
impl Drop for WriterLock{fn drop(&mut self){let _=self.0.unlock();}}
pub struct Store{root:PathBuf,owner:u32,_lock:WriterLock,manifest:Manifest,poisoned:bool}
fn check_meta(m:&fs::Metadata,owner:u32,dir:bool)->R<()>{
 if m.uid()!=owner||m.mode()&0o7777!=if dir{0o700}else{0o600}||if dir{!m.is_dir()}else{!m.is_file()||m.nlink()!=1}{return Err(Error::Unauthorized)}Ok(())
}
fn read_private(path:&Path,owner:u32,max:usize)->R<Vec<u8>>{
 let f=OpenOptions::new().read(true).custom_flags(NOFOLLOW|0x800).open(path).map_err(ioerr)?;
 check_meta(&f.metadata().map_err(ioerr)?,owner,false)?;
 let mut b=Vec::new();f.take(max as u64+1).read_to_end(&mut b).map_err(ioerr)?;
 if b.len()>max{return Err(Error::Limit)}Ok(b)
}
fn stage(path:&Path,b:&[u8])->R<()>{
 let mut f=OpenOptions::new().write(true).create_new(true).mode(0o600).custom_flags(NOFOLLOW).open(path).map_err(ioerr)?;
 f.write_all(b).map_err(ioerr)?;f.sync_all().map_err(ioerr)
}
impl Store{
 /// Root is an explicit operator-owned local path, never a path supplied by a report or HTTP header.
 pub fn open(root:&Path)->R<Self>{Self::open_mode(root,true)}
 /// Read admission never initializes a missing store or absent manifest.
 pub fn open_existing(root:&Path)->R<Self>{Self::open_mode(root,false)}
 fn open_mode(root:&Path,create:bool)->R<Self>{
  let owner=uid()?;
  if !root.is_absolute()||root.components().any(|c|matches!(c,std::path::Component::ParentDir)){return Err(Error::Unauthorized)}
  let parent=root.parent().ok_or(Error::Unauthorized)?;
  if fs::canonicalize(parent).map_err(ioerr)?!=parent{return Err(Error::Unauthorized)}
  if !create{
   check_meta(&fs::symlink_metadata(root).map_err(|_|Error::Unauthorized)?,owner,true)?;
   check_meta(&fs::symlink_metadata(root.join("manifest.json")).map_err(|_|Error::Unauthorized)?,owner,false)?;
  }
  match fs::DirBuilder::new().mode(0o700).create(root){Ok(())=>{File::open(root.parent().ok_or(Error::Unauthorized)?).and_then(|f|f.sync_all()).map_err(ioerr)?;},Err(e) if e.kind()==io::ErrorKind::AlreadyExists=>{},Err(e)=>return Err(ioerr(e))}
  check_meta(&fs::symlink_metadata(root).map_err(ioerr)?,owner,true)?;
  if fs::canonicalize(root).map_err(ioerr)?!=root{return Err(Error::Unauthorized)}
  let lock=OpenOptions::new().read(true).write(true).create(true).truncate(false).mode(0o600).custom_flags(NOFOLLOW|0x800).open(root.join("writer.lock")).map_err(ioerr)?;
  check_meta(&lock.metadata().map_err(ioerr)?,owner,false)?;
  lock.try_lock().map_err(|_|Error::Busy)?;
  let lock=WriterLock(lock);
  let manifest=match fs::symlink_metadata(root.join("manifest.json")){
   Ok(_)=>{let bytes=read_private(&root.join("manifest.json"),owner,MAX_MANIFEST)?;let m:Manifest=serde_json::from_slice(&bytes).map_err(|_|Error::Corrupt)?;if serde_json::to_vec(&m).map_err(|_|Error::Corrupt)?!=bytes{return Err(Error::Corrupt)}m},
   Err(e) if e.kind()==io::ErrorKind::NotFound&&create=>{
    // An absent manifest must never reinterpret accepted blobs as orphans.
    // Before the first transaction only the lock and an interrupted initial stage may exist.
    for entry in fs::read_dir(root).map_err(ioerr)?{
     let entry=entry.map_err(ioerr)?;let name=entry.file_name();
     if name!="writer.lock"&&name!="manifest.stage"{return Err(Error::Corrupt)}
     check_meta(&fs::symlink_metadata(entry.path()).map_err(ioerr)?,owner,false)?;
    }
    let initial=Manifest{version:1,owner,generation:0,records:BTreeMap::new()};
    let mp=root.join("manifest.stage");
    if mp.exists(){fs::remove_file(&mp).map_err(ioerr)?;}
    stage(&mp,&serde_json::to_vec(&initial).map_err(|_|Error::Corrupt)?)?;
    fs::rename(&mp,root.join("manifest.json")).map_err(ioerr)?;
    File::open(root).and_then(|f|f.sync_all()).map_err(ioerr)?;
    initial
   },
   Err(e)=>return Err(ioerr(e))
  };
  let mut store=Self{root:root.to_owned(),owner,_lock:lock,manifest,poisoned:false};
  store.reconcile()?;Ok(store)
 }
 fn sync(&self)->R<()>{File::open(&self.root).and_then(|f|f.sync_all()).map_err(ioerr)}
 fn blob(&self,h:&str)->PathBuf{self.root.join(format!("blob-{h}"))}
 fn inspect(&self)->R<Vec<PathBuf>>{
  let m=&self.manifest;
  if m.version!=1||m.owner!=self.owner||m.records.len()>MAX_RECORDS||m.generation!=m.records.len() as u64{return Err(Error::Corrupt)}
  let mut objects=BTreeSet::new();let mut generations=BTreeSet::new();let mut refs=BTreeSet::new();let mut total=0u64;
  for (op,r) in &m.records{
   if op!=&r.operation_id||!valid_id(op)||!valid_id(&r.object_id)||!hash_ok(&r.sha256)||r.owner!=self.owner||r.generation==0||r.generation>m.generation||!generations.insert(r.generation)||!objects.insert(&r.object_id)||r.bytes==0||r.bytes>MAX_BYTES as u64{return Err(Error::Corrupt)}
   total=total.checked_add(r.bytes).ok_or(Error::Corrupt)?;if total>MAX_TOTAL{return Err(Error::Corrupt)}
   let b=read_private(&self.blob(&r.sha256),self.owner,MAX_BYTES).map_err(|_|Error::Corrupt)?;
   if b.len() as u64!=r.bytes||digest(&b)?!=r.sha256{return Err(Error::Corrupt)}
   refs.insert(format!("blob-{}",r.sha256));
  }
  let mut orphan=Vec::new();let mut count=0;
  for entry in fs::read_dir(&self.root).map_err(ioerr)?{
   let e=entry.map_err(ioerr)?;count+=1;if count>MAX_RECORDS+8{return Err(Error::Limit)}
   let name=e.file_name().into_string().map_err(|_|Error::Corrupt)?;
   check_meta(&fs::symlink_metadata(e.path()).map_err(ioerr)?,self.owner,false)?;
   match name.as_str(){
    "writer.lock"|"manifest.json"=>{},
    "blob.stage"|"manifest.stage"=>orphan.push(e.path()),
    _ if name.strip_prefix("blob-").is_some_and(hash_ok)=>{if !refs.contains(&name){orphan.push(e.path())}},
    _=>return Err(Error::Corrupt)
   }
  }
  Ok(orphan)
 }
 fn reconcile(&mut self)->R<()>{
  let orphan=self.inspect()?;
  // Only reconcile known store-owned unreferenced files after verifying every referenced byte.
  for p in orphan{fs::remove_file(p).map_err(ioerr)?;}self.sync()
 }
 /// Observational admission: no creation, recovery, deletion or sync of accepted data.
 /// The existing writer lock excludes concurrent transactions during inspection.
 pub fn readiness(root:&Path)->R<(usize,u64)>{
  let owner=uid()?;
  if !root.is_absolute()||root.components().any(|c|matches!(c,std::path::Component::ParentDir)){return Err(Error::Unauthorized)}
  check_meta(&fs::symlink_metadata(root).map_err(ioerr)?,owner,true)?;
  if fs::canonicalize(root).map_err(ioerr)?!=root{return Err(Error::Unauthorized)}
  let lock=OpenOptions::new().read(true).write(true).custom_flags(NOFOLLOW|0x800).open(root.join("writer.lock")).map_err(ioerr)?;
  check_meta(&lock.metadata().map_err(ioerr)?,owner,false)?;
  lock.try_lock().map_err(|_|Error::Busy)?;
  let lock=WriterLock(lock);
  let bytes=read_private(&root.join("manifest.json"),owner,MAX_MANIFEST)?;
  let manifest:Manifest=serde_json::from_slice(&bytes).map_err(|_|Error::Corrupt)?;
  if serde_json::to_vec(&manifest).map_err(|_|Error::Corrupt)?!=bytes{return Err(Error::Corrupt)}
  let store=Self{root:root.to_owned(),owner,_lock:lock,manifest,poisoned:false};
  if !store.inspect()?.is_empty(){return Err(Error::CommitUncertain)}
  let total=store.manifest.records.values().map(|r|r.bytes).sum::<u64>();
  if store.manifest.records.len()>=MAX_RECORDS||total>=MAX_TOTAL{return Err(Error::Limit)}
  Ok((store.manifest.records.len(),total))
 }
 pub fn put(&mut self,grant:&mut Grant,op:&str,object:&str,bytes:&[u8])->R<Receipt>{self.put_with(grant,op,object,bytes,|_|{})}
 fn put_with(&mut self,grant:&mut Grant,op:&str,object:&str,bytes:&[u8],mut checkpoint:impl FnMut(&str))->R<Receipt>{
  if self.poisoned{return Err(Error::CommitUncertain)}
  if !valid_id(op)||!valid_id(object){return Err(Error::InvalidId)}
  grant.consume(self.owner,object,true)?;
  if bytes.is_empty()||bytes.len()>MAX_BYTES{return Err(Error::Limit)}
  let h=digest(bytes)?;
  if let Some(r)=self.manifest.records.get(op){return if r.object_id==object&&r.sha256==h{Ok(r.clone())}else{Err(Error::Conflict)}}
  if self.manifest.records.values().any(|r|r.object_id==object){return Err(Error::Conflict)}
  if self.manifest.records.len()>=MAX_RECORDS||self.manifest.records.values().map(|r|r.bytes).sum::<u64>()+bytes.len() as u64>MAX_TOTAL{return Err(Error::Limit)}
  let r=Receipt{operation_id:op.into(),object_id:object.into(),sha256:h.clone(),bytes:bytes.len() as u64,owner:self.owner,generation:self.manifest.generation+1};
  let mut next=Manifest{version:1,owner:self.owner,generation:r.generation,records:self.manifest.records.clone()};
  next.records.insert(op.into(),r.clone());let encoded=serde_json::to_vec(&next).map_err(|_|Error::Corrupt)?;
  if encoded.len()>MAX_MANIFEST{return Err(Error::Limit)}
  let bp=self.root.join("blob.stage");let mp=self.root.join("manifest.stage");let dest=self.blob(&h);
  // Errors before publication leave the old manifest authoritative; reopen reconciles.
  let prepared=(||{if dest.exists(){if read_private(&dest,self.owner,MAX_BYTES)?!=bytes{return Err(Error::Corrupt)}}else{stage(&bp,bytes)?;if digest(&read_private(&bp,self.owner,MAX_BYTES)?)?!=h{return Err(Error::Corrupt)}checkpoint("staged");fs::rename(&bp,&dest).map_err(ioerr)?;self.sync()?;}
   checkpoint("blob_published");stage(&mp,&encoded)?;checkpoint("manifest_staged");fs::rename(&mp,self.root.join("manifest.json")).map_err(ioerr)?;Ok(())})();
  if let Err(e)=prepared{self.poisoned=true;return Err(e)}
  checkpoint("manifest_published");
  if self.sync().is_err(){self.poisoned=true;return Err(Error::CommitUncertain)}
  self.manifest=next;Ok(r)
 }
 pub fn get(&self,grant:&mut Grant,object:&str)->R<Vec<u8>>{
  if self.poisoned{return Err(Error::CommitUncertain)}
  grant.consume(self.owner,object,false)?;
  let r=self.manifest.records.values().find(|r|r.object_id==object).ok_or(Error::Unauthorized)?;
  let b=read_private(&self.blob(&r.sha256),self.owner,MAX_BYTES)?;
  if b.len() as u64!=r.bytes||digest(&b)?!=r.sha256{return Err(Error::Corrupt)}Ok(b)
 }
}
#[cfg(test)]
mod tests{
 use super::*;
 #[test]fn explicit_writer_unlock_with_retained_descriptor(){
  let dir=std::env::temp_dir().join(format!("cipherlint-c07-lock-{}",std::process::id()));
  let store=Store::open(&dir).unwrap();
  let retained=store._lock.0.try_clone().unwrap();
  assert!(matches!(Store::open(&dir),Err(Error::Busy)));
  drop(store);
  // A retained duplicate must not keep the old exclusive lock after normal drop.
  let reopened=Store::open(&dir).unwrap();
  assert!(matches!(Store::open(&dir),Err(Error::Busy)));
  drop(retained);drop(reopened);fs::remove_dir_all(dir).unwrap();
 }
 #[test]fn sha256_known_vector(){assert_eq!(digest(b"abc").unwrap(),"ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");}
 #[test]fn actual_identity_and_scope(){let own=uid().unwrap();assert!(uid_from(Path::new("/nonexistent-cipherlint-identity")).is_err());let mut g=Grant::local("one",true).unwrap();assert_eq!(g.consume(own,"two",true),Err(Error::Unauthorized));assert_eq!(g.consume(own.wrapping_add(1),"one",true),Err(Error::Unauthorized));assert_eq!(g.consume(own,"one",false),Err(Error::Unauthorized));assert_eq!(g.consume(own,"one",true),Ok(()));assert_eq!(g.consume(own,"one",true),Err(Error::Replay));let mut g=Grant::local("one",true).unwrap();g.expires=Instant::now();assert_eq!(g.consume(own,"one",true),Err(Error::Expired));}
 #[test]fn c27_actual_store_grant_scope_expiry_replay_no_mutation(){
  let root=std::env::temp_dir().join(format!("c27-grants-{}",std::process::id()));
  let mut s=Store::open(&root).unwrap();
  let accepted=s.put(&mut Grant::local("accepted",true).unwrap(),"original","accepted",b"accepted").unwrap();
  let before=fs::read(root.join("manifest.json")).unwrap();
  let owner=uid().unwrap();
  let mut expired=Grant::local("new",true).unwrap();expired.expires=Instant::now();
  assert_eq!(s.put(&mut expired,"new-op","new",b"denied"),Err(Error::Expired));
  let mut foreign=Grant::local("new",true).unwrap();foreign.owner=owner.wrapping_add(1);
  assert_eq!(s.put(&mut foreign,"new-op","new",b"denied"),Err(Error::Unauthorized));
  let mut wrong=Grant::local("accepted",false).unwrap();
  assert_eq!(s.put(&mut wrong,"new-op","accepted",b"denied"),Err(Error::Unauthorized));
  let mut read=Grant::local("accepted",false).unwrap();
  assert_eq!(s.get(&mut read,"new"),Err(Error::Unauthorized));
  assert_eq!(s.get(&mut read,"accepted").unwrap(),b"accepted");
  assert_eq!(s.get(&mut read,"accepted"),Err(Error::Replay));
  let mut used=Grant::local("accepted",true).unwrap();
  assert_eq!(s.put(&mut used,"original","accepted",b"accepted").unwrap(),accepted);
  assert_eq!(s.put(&mut used,"original","accepted",b"accepted"),Err(Error::Replay));
  assert_eq!(fs::read(root.join("manifest.json")).unwrap(),before);
  assert!(!s.manifest.records.contains_key("new-op"));assert!(!root.join("blob.stage").exists());
  drop(s);fs::remove_dir_all(root).unwrap();
 }
 #[test]fn crash_child(){let Ok(root)=std::env::var("C05_CRASH_TEST_ROOT")else{return};let phase=std::env::var("C05_CRASH_TEST_PHASE").unwrap();let mut s=Store::open(Path::new(&root)).unwrap();let mut g=Grant::local("new",true).unwrap();s.put_with(&mut g,"new-op","new",b"new bytes",|p|{if p==phase{std::process::exit(91)}}).unwrap();panic!("checkpoint missed");}
 #[test]fn actual_interruption_recovery(){for phase in ["staged","blob_published","manifest_staged","manifest_published"]{
  let dir=std::env::temp_dir().join(format!("cipherlint-c05-crash-{}-{phase}",std::process::id()));
  {let mut s=Store::open(&dir).unwrap();s.put(&mut Grant::local("old",true).unwrap(),"old-op","old",b"old bytes").unwrap();}
  let status=Command::new(std::env::current_exe().unwrap()).args(["--exact","portable::tests::crash_child","--nocapture"]).env("C05_CRASH_TEST_ROOT",&dir).env("C05_CRASH_TEST_PHASE",phase).status().unwrap();assert_eq!(status.code(),Some(91));
  {let mut s=Store::open(&dir).unwrap();assert_eq!(s.get(&mut Grant::local("old",false).unwrap(),"old").unwrap(),b"old bytes");
   let r=s.put(&mut Grant::local("new",true).unwrap(),"new-op","new",b"new bytes").unwrap();assert_eq!(r.generation,2);
   assert_eq!(s.get(&mut Grant::local("new",false).unwrap(),"new").unwrap(),b"new bytes");}
  fs::remove_dir_all(dir).unwrap();
 }}

 // C38: actual SIGKILL of the test writer at production transaction
 // checkpoints (no production fault-injection or user-controlled execution).
 fn c38_fixture()->serde_json::Value{serde_json::from_str(include_str!("../../../tests/fixtures/cipherlint/C38/expected.json")).unwrap()}
 #[test]fn c38_sigkill_child(){
  let Ok(root)=std::env::var("C38_TEST_ROOT")else{return};
  let phase=std::env::var("C38_TEST_PHASE").unwrap();let f=c38_fixture();
  let mut store=Store::open(Path::new(&root)).unwrap();
  let kill=||{
   let _=Command::new("/bin/kill").args(["-KILL",&std::process::id().to_string()]).status();
   panic!("SIGKILL did not terminate the test writer");
  };
  let mut grant=Grant::local("new",true).unwrap();
  let receipt=store.put_with(&mut grant,"new-op","new",f["new_bytes"].as_str().unwrap().as_bytes(),|p|{if p==phase{kill()}}).unwrap();
  assert_eq!(receipt.generation,2);
  if phase=="lost_ack"{kill()}
  panic!("checkpoint missed");
 }
 #[test]fn c38_actual_sigkill_and_lost_ack(){
  use std::os::unix::process::ExitStatusExt;
  let f=c38_fixture();let old=f["old_bytes"].as_str().unwrap().as_bytes();let new=f["new_bytes"].as_str().unwrap().as_bytes();
  for case in f["checkpoints"].as_array().unwrap(){
   let phase=case["id"].as_str().unwrap();let expected=case["generation"].as_u64().unwrap();
   let dir=std::env::temp_dir().join(format!("cipherlint-c38-{}-{phase}",std::process::id()));
   let prior;{let mut s=Store::open(&dir).unwrap();prior=s.put(&mut Grant::local("old",true).unwrap(),"old-op","old",old).unwrap();}
   let mut child=Command::new(std::env::current_exe().unwrap()).args(["--exact","portable::tests::c38_sigkill_child","--nocapture"]).env("C38_TEST_ROOT",&dir).env("C38_TEST_PHASE",phase).spawn().unwrap();
   let deadline=Instant::now()+Duration::from_secs(15);
   let status=loop{if let Some(s)=child.try_wait().unwrap(){break s}if Instant::now()>=deadline{let _=child.kill();let _=child.wait();panic!("C38 child deadline")};std::thread::sleep(Duration::from_millis(10));};
   assert_eq!(status.signal(),Some(f["kill_signal"].as_i64().unwrap() as i32));
   let before=fs::read(dir.join("manifest.json")).unwrap();
   let m:Manifest=serde_json::from_slice(&before).unwrap();assert_eq!(m.generation,expected);assert_eq!(m.records.len(),expected as usize);assert_eq!(m.records.get("old-op"),Some(&prior));
   let readiness=Store::readiness(&dir);
   assert_eq!(fs::read(dir.join("manifest.json")).unwrap(),before);
   if expected==1{assert_eq!(readiness,Err(Error::CommitUncertain));}else{assert_eq!(readiness,Ok((2,(old.len()+new.len()) as u64)));}
   {let mut s=Store::open(&dir).unwrap();
    assert_eq!(s.get(&mut Grant::local("old",false).unwrap(),"old").unwrap(),old);
    let pre=s.get(&mut Grant::local("new",false).unwrap(),"new");
    if expected==1{assert_eq!(pre,Err(Error::Unauthorized));}else{assert_eq!(pre.unwrap(),new);}
    let receipt=s.put(&mut Grant::local("new",true).unwrap(),"new-op","new",new).unwrap();
    assert_eq!(receipt.generation,f["final_generation"].as_u64().unwrap());
    let accepted=fs::read(dir.join("manifest.json")).unwrap();
    assert_eq!(s.put(&mut Grant::local("new",true).unwrap(),"new-op","new",new).unwrap(),receipt);
    assert_eq!(s.put(&mut Grant::local("new",true).unwrap(),"new-op","new",old),Err(Error::Conflict));
    assert_eq!(fs::read(dir.join("manifest.json")).unwrap(),accepted);
    assert!(!dir.join("blob.stage").exists()&&!dir.join("manifest.stage").exists());
   }
   {let s=Store::open_existing(&dir).unwrap();assert_eq!(s.manifest.generation,2);assert_eq!(s.manifest.records.len(),2);assert_eq!(s.get(&mut Grant::local("new",false).unwrap(),"new").unwrap(),new);}
   fs::remove_dir_all(dir).unwrap();
   println!("C38_SIGKILL_BOUNDARY_PASS phase={phase} observed_generation={expected} final_generation=2 no_duplicate=true");
  }
 }
 #[test]fn c38_actual_logical_quota(){
  let f=c38_fixture();assert_eq!(MAX_BYTES,f["limits"]["report_bytes"].as_u64().unwrap() as usize);assert_eq!(MAX_TOTAL,f["limits"]["logical_total_bytes"].as_u64().unwrap());assert_eq!(MAX_RECORDS,f["limits"]["records"].as_u64().unwrap() as usize);assert_eq!(MAX_MANIFEST,f["limits"]["manifest_bytes"].as_u64().unwrap() as usize);
  for (label,count,size) in [("records",MAX_RECORDS,1),("bytes",(MAX_TOTAL/MAX_BYTES as u64) as usize,MAX_BYTES)]{
   let dir=std::env::temp_dir().join(format!("cipherlint-c38-quota-{}-{label}",std::process::id()));
   let bytes=vec![b'x';size];
   {let mut s=Store::open(&dir).unwrap();let mut first=None;
    for n in 0..count{let id=format!("item-{n}");let receipt=s.put(&mut Grant::local(&id,true).unwrap(),&id,&id,&bytes).unwrap();if n==0{first=Some(receipt);}}
    let accepted=fs::read(dir.join("manifest.json")).unwrap();
    assert_eq!(s.put(&mut Grant::local("extra",true).unwrap(),"extra","extra",b"x"),Err(Error::Limit));
    assert_eq!(s.put(&mut Grant::local("item-0",true).unwrap(),"item-0","item-0",&bytes).unwrap(),first.unwrap());
    assert_eq!(fs::read(dir.join("manifest.json")).unwrap(),accepted);
   }
   assert_eq!(Store::readiness(&dir),Err(Error::Limit));
   {let s=Store::open_existing(&dir).unwrap();assert_eq!(s.manifest.records.len(),count);assert_eq!(s.get(&mut Grant::local("item-0",false).unwrap(),"item-0").unwrap(),bytes);}
   fs::remove_dir_all(dir).unwrap();println!("C38_LOGICAL_QUOTA_PASS kind={label} count={count} bytes_per_record={size}");
  }
 }
}
