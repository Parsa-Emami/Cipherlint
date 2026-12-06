// SPDX-License-Identifier: Apache-2.0
//! Bounded Linux source snapshot, descriptor-relative, never executes source.
use std::{collections::BTreeSet,fs::{self,File,Metadata,OpenOptions},io::{self,Read},os::{fd::AsRawFd,unix::fs::{MetadataExt,OpenOptionsExt}},path::{Path,PathBuf,Component},sync::atomic::{AtomicBool,Ordering},time::{Duration,Instant}};
const O_PATH:i32=0x200000;
const O_NOFOLLOW:i32=0x20000;
const MAX_ENTRIES:usize=100_000;
const MAX_DEPTH:usize=32;
const DEFAULT_IGNORES:[&str;6]=[".git","node_modules","vendor","__pycache__",".venv",".hg"];
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub enum Error{InvalidPath,Missing,Unsafe,Permission,Io,Changed,FileLimit,FileSize,TotalSize,EntryLimit,Deadline,Cancelled}
impl Error{pub fn code(self)->&'static str{match self{Self::InvalidPath=>"invalid_contract",Self::Missing=>"missing_prerequisite",Self::Unsafe=>"unsafe_source_path",Self::Permission=>"permission_denied",Self::Io=>"io_error",Self::Changed=>"source_changed",Self::FileLimit=>"file_limit",Self::FileSize=>"file_size_limit",Self::TotalSize=>"total_size_limit",Self::EntryLimit=>"size_limit",Self::Deadline=>"deadline_exceeded",Self::Cancelled=>"cancelled"}}}
type R<T>=Result<T,Error>;
fn io_error(e:io::Error)->Error{match e.kind(){io::ErrorKind::NotFound=>Error::Missing,io::ErrorKind::PermissionDenied=>Error::Permission,_=>Error::Io}}
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
pub enum Language{Php,Python}
#[derive(Clone,Copy)]
pub struct Limits{pub max_file_bytes:u64,pub max_total_bytes:u64,pub max_files:usize,pub deadline:Duration}
pub struct SourceFile{pub path:String,pub language:Language,pub bytes:Vec<u8>}
pub struct Inventory{pub files:Vec<SourceFile>,pub total_bytes:u64,pub ignored_entries:u64,pub unsupported_entries:u64}
fn path_ok(p:&str)->bool{!p.is_empty()&&p.len()<=512&&p.split('/').count()<=MAX_DEPTH&&p.split('/').all(|x|!x.is_empty()&&x!="."&&x!=".."&&x.bytes().all(|b|b.is_ascii_alphanumeric()||b"_.-".contains(&b)))}
fn fd_path(f:&File)->PathBuf{PathBuf::from(format!("/proc/self/fd/{}",f.as_raw_fd()))}
fn path_handle(p:&Path)->R<File>{OpenOptions::new().read(true).custom_flags(O_PATH|O_NOFOLLOW).open(p).map_err(io_error)}
fn metadata(f:&File)->R<Metadata>{f.metadata().map_err(io_error)}
fn mount_id(f:&File)->R<u64>{
 let text=fs::read_to_string(format!("/proc/self/fdinfo/{}",f.as_raw_fd())).map_err(io_error)?;
 text.lines().find_map(|l|l.strip_prefix("mnt_id:").and_then(|n|n.trim().parse().ok())).ok_or(Error::Io)
}
fn same(a:&Metadata,b:&Metadata)->bool{a.dev()==b.dev()&&a.ino()==b.ino()&&a.mode()==b.mode()&&a.nlink()==b.nlink()&&a.len()==b.len()&&a.mtime()==b.mtime()&&a.mtime_nsec()==b.mtime_nsec()&&a.ctime()==b.ctime()&&a.ctime_nsec()==b.ctime_nsec()}
fn root_handle(root:&Path)->R<File>{
 let mut h=path_handle(Path::new(if root.is_absolute(){"/"}else{"."}))?;
 for c in root.components(){match c{Component::RootDir|Component::CurDir=>{},Component::Normal(n)=>{h=path_handle(&fd_path(&h).join(n))?;let m=metadata(&h)?;if !m.is_dir(){return Err(Error::Unsafe)}},_=>return Err(Error::InvalidPath)}}
 if !metadata(&h)?.is_dir(){return Err(Error::Unsafe)}Ok(h)
}
struct Walker<'a>{limits:Limits,started:Instant,cancel:&'a AtomicBool,languages:&'a [Language],ignores:&'a [String],device:u64,mount:u64,enumerated:usize,seen:BTreeSet<String>,out:Inventory}
impl Walker<'_>{
 fn check(&self)->R<()>{if self.cancel.load(Ordering::Acquire){Err(Error::Cancelled)}else if self.started.elapsed()>=self.limits.deadline{Err(Error::Deadline)}else{Ok(())}}
 fn ignored(&self,p:&str)->bool{p.split('/').any(|x|DEFAULT_IGNORES.contains(&x))||self.ignores.iter().any(|i|p==i||p.strip_prefix(i).is_some_and(|s|s.starts_with('/')))}
 fn admit(&mut self,p:&str)->R<bool>{self.check()?;if !path_ok(p){return Err(Error::InvalidPath)}if self.seen.contains(p){return Ok(false)}if self.seen.len()>=MAX_ENTRIES{return Err(Error::EntryLimit)}self.seen.insert(p.to_owned());Ok(true)}
 fn target(&mut self,root:&File,p:&str)->R<()>{
  if self.ignored(p){if self.admit(p)?{self.out.ignored_entries+=1;}return Ok(())}
  let mut dir=root.try_clone().map_err(io_error)?;
  let mut parts=p.split('/').peekable();
  while let Some(part)=parts.next(){self.check()?;let h=path_handle(&fd_path(&dir).join(part))?;let m=metadata(&h)?;if m.dev()!=self.device||mount_id(&h)?!=self.mount||m.file_type().is_symlink(){return Err(Error::Unsafe)}if parts.peek().is_some(){if !m.is_dir(){return Err(Error::Unsafe)}dir=h;}else{return self.visit(h,p)}}
  Err(Error::InvalidPath)
 }
 fn visit(&mut self,h:File,p:&str)->R<()>{
  if !self.admit(p)?{return Ok(())}
  if self.ignored(p){self.out.ignored_entries+=1;return Ok(())}
  let m=metadata(&h)?;
  if m.dev()!=self.device||mount_id(&h)?!=self.mount||m.file_type().is_symlink(){return Err(Error::Unsafe)}
  if m.is_dir(){
   if m.mode()&0o444==0||m.mode()&0o111==0{return Err(Error::Permission)}
   let mut names=Vec::new();
   for e in fs::read_dir(fd_path(&h)).map_err(io_error)?{self.check()?;let e=e.map_err(io_error)?;if self.enumerated>=MAX_ENTRIES{return Err(Error::EntryLimit)}self.enumerated+=1;let name=e.file_name().into_string().map_err(|_|Error::InvalidPath)?;let full=format!("{p}/{name}");if !path_ok(&full){return Err(Error::InvalidPath)}names.push(name);}
   names.sort_unstable();
   for name in names{self.check()?;let full=format!("{p}/{name}");if self.ignored(&full){if self.admit(&full)?{self.out.ignored_entries+=1;}continue}let child=path_handle(&fd_path(&h).join(&name))?;self.visit(child,&full)?;}
   if !same(&m,&metadata(&h)?){return Err(Error::Changed)}return Ok(())
  }
  // Never open special files or multi-linked files for reading.
  if !m.is_file()||m.nlink()!=1{return Err(Error::Unsafe)}
  let language=match Path::new(p).extension().and_then(|x|x.to_str()){Some("php")=>Language::Php,Some("py")=>Language::Python,_=>{self.out.unsupported_entries+=1;return Ok(())}};
  if !self.languages.contains(&language){self.out.unsupported_entries+=1;return Ok(())}
  if m.mode()&0o444==0{return Err(Error::Permission)}
  if self.out.files.len()>=self.limits.max_files{return Err(Error::FileLimit)}
  if m.len()>self.limits.max_file_bytes{return Err(Error::FileSize)}
  if m.len()>self.limits.max_total_bytes-self.out.total_bytes{return Err(Error::TotalSize)}
  // The only followed link is our own procfs descriptor; the source pathname is never reopened.
  let mut reader=File::open(fd_path(&h)).map_err(io_error)?;
  if !same(&m,&metadata(&reader)?){return Err(Error::Changed)}
  let mut bytes=Vec::with_capacity(m.len() as usize);let mut buf=[0u8;8192];
  loop{self.check()?;let n=reader.read(&mut buf).map_err(io_error)?;if n==0{break}let next=bytes.len() as u64+n as u64;if next>self.limits.max_file_bytes{return Err(Error::FileSize)}if next>self.limits.max_total_bytes-self.out.total_bytes{return Err(Error::TotalSize)}bytes.extend_from_slice(&buf[..n]);}
  if bytes.len() as u64!=m.len()||!same(&m,&metadata(&reader)?){return Err(Error::Changed)}
  self.out.total_bytes+=bytes.len() as u64;self.out.files.push(SourceFile{path:p.to_owned(),language,bytes});Ok(())
 }
}
pub fn discover(root:&Path,targets:&[String],languages:&[Language],ignores:&[String],limits:Limits,cancel:&AtomicBool)->R<Inventory>{
 if targets.is_empty()||targets.len()>10_000||languages.is_empty()||languages.len()>2||ignores.len()>128||targets.iter().chain(ignores).any(|p|!path_ok(p))||limits.max_files==0||limits.max_files>10_000||limits.max_file_bytes==0||limits.max_file_bytes>2_097_152||limits.max_total_bytes<limits.max_file_bytes||limits.max_total_bytes>104_857_600||limits.deadline>Duration::from_secs(120){return Err(Error::InvalidPath)}
 let started=Instant::now();if cancel.load(Ordering::Acquire){return Err(Error::Cancelled)}if limits.deadline.is_zero(){return Err(Error::Deadline)}
 let root=root_handle(root)?;let device=metadata(&root)?.dev();let mount=mount_id(&root)?;
 let mut walker=Walker{limits,started,cancel,languages,ignores,device,mount,enumerated:0,seen:BTreeSet::new(),out:Inventory{files:vec![],total_bytes:0,ignored_entries:0,unsupported_entries:0}};
 let mut ordered=targets.to_vec();ordered.sort_unstable();ordered.dedup();
 // Overlapping explicit targets are visited only once; failure never returns partial inventory.
 for p in ordered{if !walker.seen.contains(&p){walker.target(&root,&p)?;}}
 walker.check()?;walker.out.files.sort_unstable_by(|a,b|a.path.cmp(&b.path));Ok(walker.out)
}

#[cfg(test)]
mod tests{
 use super::*;
 #[test]fn descriptor_does_not_follow_replaced_source_path(){
  use std::os::unix::fs::symlink;
  let dir=std::env::temp_dir().join(format!("c08-descriptor-{}",std::process::id()));
  fs::create_dir(&dir).unwrap();let original=dir.join("source.py");let moved=dir.join("moved.py");let external=dir.join("other.py");
  fs::write(&original,b"selected").unwrap();fs::write(&external,b"not selected").unwrap();
  let root=root_handle(&dir).unwrap();let h=path_handle(&fd_path(&root).join("source.py")).unwrap();
  assert_eq!(mount_id(&root).unwrap(),mount_id(&h).unwrap());
  fs::rename(&original,&moved).unwrap();symlink(&external,&original).unwrap();
  assert!(metadata(&path_handle(&fd_path(&root).join("source.py")).unwrap()).unwrap().file_type().is_symlink());
  assert_eq!(fs::read(fd_path(&h)).unwrap(),b"selected");fs::remove_dir_all(dir).unwrap();
 }
}
