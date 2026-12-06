// SPDX-License-Identifier: Apache-2.0
use cipherlint_core::files::{discover,Limits,Language,Error};
use std::{fs,path::PathBuf,sync::atomic::{AtomicBool,AtomicUsize,Ordering},time::Duration,os::unix::fs::{symlink,PermissionsExt}};
static NEXT:AtomicUsize=AtomicUsize::new(0);
struct Temp(PathBuf);
impl Temp{fn new()->Self{let p=std::env::temp_dir().join(format!("c08-files-{}-{}",std::process::id(),NEXT.fetch_add(1,Ordering::Relaxed)));fs::create_dir(&p).unwrap();Self(p)}fn write(&self,p:&str,b:&[u8]){let p=self.0.join(p);fs::create_dir_all(p.parent().unwrap()).unwrap();fs::write(p,b).unwrap();}}
impl Drop for Temp{fn drop(&mut self){let _=fs::remove_dir_all(&self.0);}}
fn limits()->Limits{Limits{max_file_bytes:2_097_152,max_total_bytes:104_857_600,max_files:10000,deadline:Duration::from_secs(10)}}
fn list(t:&Temp,targets:&[&str],ignores:&[&str],lim:Limits,flag:&AtomicBool)->Result<cipherlint_core::files::Inventory,Error>{discover(&t.0,&targets.iter().map(|s|s.to_string()).collect::<Vec<_>>(),&[Language::Php,Language::Python],&ignores.iter().map(|s|s.to_string()).collect::<Vec<_>>(),lim,flag)}
#[test]fn deterministic_order_and_ignore_prefixes(){
 let a=Temp::new();let b=Temp::new();let rows=[("src/z.py",b"z".as_slice()),("src/a.php",b"a".as_slice()),("src/vendor/x.php",b"v".as_slice()),("src/skip/x.py",b"s".as_slice()),("src/skip2/y.py",b"y".as_slice()),("src/readme.txt",b"r".as_slice())];
 for (p,bytes) in rows{a.write(p,bytes)}for(p,bytes)in rows.into_iter().rev(){b.write(p,bytes)}
 for t in [&a,&b]{let v=list(t,&["src/z.py","src"],&["src/skip"],limits(),&AtomicBool::new(false)).unwrap();assert_eq!(v.files.iter().map(|f|f.path.as_str()).collect::<Vec<_>>(),["src/a.php","src/skip2/y.py","src/z.py"]);assert_eq!(v.total_bytes,3);assert_eq!(v.ignored_entries,2);assert_eq!(v.unsupported_entries,1);assert_eq!(v.files[0].language,Language::Php);assert_eq!(v.files[2].bytes,b"z");}
}
#[test]fn symlink_and_hardlink_escape_fail_closed(){
 let t=Temp::new();let outside=Temp::new();outside.write("secret.py",b"private");t.write("src/a.py",b"a");
 symlink(outside.0.join("secret.py"),t.0.join("src/link.py")).unwrap();
 assert!(matches!(list(&t,&["src"],&[],limits(),&AtomicBool::new(false)),Err(Error::Unsafe)));
 fs::remove_file(t.0.join("src/link.py")).unwrap();symlink(&outside.0,t.0.join("src/linkdir")).unwrap();
 assert!(matches!(list(&t,&["src/linkdir/secret.py"],&[],limits(),&AtomicBool::new(false)),Err(Error::Unsafe)));
 fs::remove_file(t.0.join("src/linkdir")).unwrap();fs::hard_link(outside.0.join("secret.py"),t.0.join("src/hard.py")).unwrap();
 assert!(matches!(list(&t,&["src"],&[],limits(),&AtomicBool::new(false)),Err(Error::Unsafe)));
}
#[test]fn traversal_missing_permission_and_special_files(){
 let t=Temp::new();t.write("src/a.py",b"a");
 for target in ["../a.py","/etc/passwd","src/../a.py","src//a.py"]{assert!(matches!(list(&t,&[target],&[],limits(),&AtomicBool::new(false)),Err(Error::InvalidPath)));}
 assert!(matches!(list(&t,&["missing"],&[],limits(),&AtomicBool::new(false)),Err(Error::Missing)));
 let p=t.0.join("src/a.py");fs::set_permissions(&p,fs::Permissions::from_mode(0o000)).unwrap();assert!(matches!(list(&t,&["src"],&[],limits(),&AtomicBool::new(false)),Err(Error::Permission)));fs::set_permissions(&p,fs::Permissions::from_mode(0o600)).unwrap();
 let sock=t.0.join("src/socket.py");let _s=std::os::unix::net::UnixListener::bind(sock).unwrap();assert!(matches!(list(&t,&["src"],&[],limits(),&AtomicBool::new(false)),Err(Error::Unsafe)));
}
#[test]fn actual_file_and_total_budget_and_restart(){
 let t=Temp::new();t.write("src/a.py",b"123");t.write("src/b.php",b"456");
 let mut lim=limits();lim.max_files=1;assert!(matches!(list(&t,&["src"],&[],lim,&AtomicBool::new(false)),Err(Error::FileLimit)));
 lim=limits();lim.max_file_bytes=2;assert!(matches!(list(&t,&["src"],&[],lim,&AtomicBool::new(false)),Err(Error::FileSize)));
 lim.max_file_bytes=3;lim.max_total_bytes=5;assert!(matches!(list(&t,&["src"],&[],lim,&AtomicBool::new(false)),Err(Error::TotalSize)));
 let flag=AtomicBool::new(true);assert!(matches!(list(&t,&["src"],&[],limits(),&flag),Err(Error::Cancelled)));flag.store(false,Ordering::Release);
 lim=limits();lim.deadline=Duration::ZERO;assert!(matches!(list(&t,&["src"],&[],lim,&flag),Err(Error::Deadline)));
 let v=list(&t,&["src"],&[],limits(),&flag).unwrap();assert_eq!(v.total_bytes,6);assert_eq!(v.files.len(),2);assert_eq!(fs::read(t.0.join("src/a.py")).unwrap(),b"123");
}
#[test]fn root_symlink_and_invalid_names_rejected(){
 let t=Temp::new();let link=Temp::new();t.write("src/a.py",b"a");symlink(&t.0,link.0.join("alias")).unwrap();
 assert!(matches!(discover(&link.0.join("alias"),&["src".into()],&[Language::Python],&[],limits(),&AtomicBool::new(false)),Err(Error::Unsafe)));
 t.write("src/a b.py",b"x");assert!(matches!(list(&t,&["src"],&[],limits(),&AtomicBool::new(false)),Err(Error::InvalidPath)));
}
#[test]fn language_selection_and_empty_inventory_are_explicit(){
 let t=Temp::new();t.write("src/a.py",b"a");t.write("src/b.php",b"b");let v=discover(&t.0,&["src".into()],&[Language::Python],&[],limits(),&AtomicBool::new(false)).unwrap();assert_eq!(v.files.len(),1);assert_eq!(v.unsupported_entries,1);
 let v=list(&t,&["src"],&["src"],limits(),&AtomicBool::new(false)).unwrap();assert_eq!(v.files.len(),0);assert_eq!(v.total_bytes,0);assert_eq!(v.ignored_entries,1);
}

#[test]fn ignored_subtree_is_not_opened_and_depth_is_bounded(){
 let t=Temp::new();let outside=Temp::new();outside.write("external.py",b"private");t.write("src/a.py",b"a");
 symlink(&outside.0,t.0.join("src/vendor")).unwrap();
 let v=list(&t,&["src"],&[],limits(),&AtomicBool::new(false)).unwrap();assert_eq!(v.files.len(),1);assert_eq!(v.ignored_entries,1);
 let deep=format!("src/{}/a.py",vec!["d";32].join("/"));t.write(&deep,b"x");
 assert!(matches!(list(&t,&["src"],&[],limits(),&AtomicBool::new(false)),Err(Error::InvalidPath)));
}
