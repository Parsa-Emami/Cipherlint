use cipherlint_core::portable::{Store,Grant,Error};
use std::{fs,io::Write,path::PathBuf,os::unix::fs::{symlink,PermissionsExt},sync::atomic::{AtomicUsize,Ordering}};
static NEXT:AtomicUsize=AtomicUsize::new(0);
struct Temp(PathBuf);
impl Temp{fn new()->Self{let p=std::env::temp_dir().join(format!("cipherlint-c05-{}-{}",std::process::id(),NEXT.fetch_add(1,Ordering::Relaxed)));Self(p)}}
impl Drop for Temp{fn drop(&mut self){let _=fs::remove_dir_all(&self.0);}}
#[test]fn atomic_write_restart_idempotency_conflict(){let t=Temp::new();let first;{let mut s=Store::open(&t.0).unwrap();first=s.put(&mut Grant::local("a",true).unwrap(),"op","a",b"hello").unwrap();assert_eq!(s.put(&mut Grant::local("a",true).unwrap(),"op","a",b"hello").unwrap(),first);assert_eq!(s.put(&mut Grant::local("a",true).unwrap(),"op","a",b"other"),Err(Error::Conflict));assert_eq!(s.put(&mut Grant::local("a",true).unwrap(),"op2","a",b"other"),Err(Error::Conflict));assert!(matches!(Store::open(&t.0),Err(Error::Busy)));}let s=Store::open(&t.0).unwrap();assert_eq!(s.get(&mut Grant::local("a",false).unwrap(),"a").unwrap(),b"hello");}
#[test]fn corrupt_missing_and_permissions_fail_closed(){for mode in ["corrupt","missing","wide","symlink"]{let t=Temp::new();let r;{let mut s=Store::open(&t.0).unwrap();r=s.put(&mut Grant::local("a",true).unwrap(),"op","a",b"hello").unwrap();}let p=t.0.join(format!("blob-{}",r.sha256));match mode{"corrupt"=>fs::write(&p,b"other").unwrap(),"missing"=>fs::remove_file(&p).unwrap(),"wide"=>fs::set_permissions(&p,fs::Permissions::from_mode(0o644)).unwrap(),_=>{fs::remove_file(&p).unwrap();symlink("/etc/passwd",&p).unwrap();}}assert!(Store::open(&t.0).is_err());assert!(t.0.join("manifest.json").exists());}}
#[test]fn scope_and_size_rejected(){let t=Temp::new();let mut s=Store::open(&t.0).unwrap();assert_eq!(s.put(&mut Grant::local("b",true).unwrap(),"op","a",b"hello"),Err(Error::Unauthorized));assert_eq!(s.put(&mut Grant::local("a",true).unwrap(),"../op","a",b"hello"),Err(Error::InvalidId));assert_eq!(s.put(&mut Grant::local("a",true).unwrap(),"op","a",&vec![0;1_048_577]),Err(Error::Limit));let manifest:serde_json::Value=serde_json::from_slice(&fs::read(t.0.join("manifest.json")).unwrap()).unwrap();assert_eq!(manifest["generation"],0);}
#[test]fn actual_disk_full_recovery(){let Ok(root)=std::env::var("C05_DISK_FULL_ROOT")else{eprintln!("Explicit bounded filesystem test requires C05_DISK_FULL_ROOT; CI runs it separately.");return};let p=PathBuf::from(root);let t=Temp(p.join("store"));let old;{let mut s=Store::open(&t.0).unwrap();old=s.put(&mut Grant::local("old",true).unwrap(),"old-op","old",b"original").unwrap();let mut fill=fs::File::create(p.join("fill")).unwrap();let block=[0u8;4096];let mut exhausted=false;for _ in 0..1024{if let Err(e)=fill.write_all(&block){assert_eq!(e.raw_os_error(),Some(28));exhausted=true;break;}}assert!(exhausted,"expected isolated bounded ENOSPC mount");assert_eq!(s.put(&mut Grant::local("new",true).unwrap(),"new-op","new",&vec![7;65536]),Err(Error::DiskFull));}fs::remove_file(p.join("fill")).unwrap();let mut s=Store::open(&t.0).unwrap();assert_eq!(s.get(&mut Grant::local("old",false).unwrap(),"old").unwrap(),b"original");assert_eq!(s.put(&mut Grant::local("old",true).unwrap(),"old-op","old",b"original").unwrap(),old);assert_eq!(s.put(&mut Grant::local("new",true).unwrap(),"new-op","new",&vec![7;65536]).unwrap().generation,2);println!("C05_REAL_ENOSPC_RECOVERY_PASS");}

#[test]fn missing_manifest_preserves_accepted_bytes(){
 let t=Temp::new();let r;{let mut s=Store::open(&t.0).unwrap();r=s.put(&mut Grant::local("a",true).unwrap(),"op","a",b"hello").unwrap();}
 let blob=t.0.join(format!("blob-{}",r.sha256));fs::remove_file(t.0.join("manifest.json")).unwrap();
 assert!(matches!(Store::open(&t.0),Err(Error::Corrupt)));assert_eq!(fs::read(blob).unwrap(),b"hello");
}

#[test]fn store_parent_symlink_has_no_side_effect(){
 let base=std::env::temp_dir().join(format!("c10-store-parent-{}",std::process::id()));
 fs::create_dir(&base).unwrap();let real=base.join("real");fs::create_dir(&real).unwrap();
 std::os::unix::fs::symlink(&real,base.join("alias")).unwrap();
 assert!(matches!(Store::open(&base.join("alias/store")),Err(Error::Unauthorized)));assert!(!real.join("store").exists());
 fs::remove_dir_all(base).unwrap();
}

#[test]fn duplicate_manifest_keys_fail_closed(){
 let root=std::env::temp_dir().join(format!("c10-manifest-{}",std::process::id()));
 {let mut s=Store::open(&root).unwrap();s.put(&mut Grant::local("one",true).unwrap(),"op","one",b"accepted").unwrap();}
 let path=root.join("manifest.json");let original=fs::read_to_string(&path).unwrap();let record=original.split_once("\"records\":{").unwrap().1.strip_suffix("}}").unwrap();let duplicate=original.replacen("\"records\":{",&format!("\"records\":{{{record},"),1);assert_ne!(original,duplicate);fs::write(&path,duplicate).unwrap();
 assert!(matches!(Store::open(&root),Err(Error::Corrupt)));assert!(fs::read_dir(&root).unwrap().any(|e|e.unwrap().file_name().to_string_lossy().starts_with("blob-")));
 fs::write(&path,original).unwrap();let s=Store::open(&root).unwrap();assert_eq!(s.get(&mut Grant::local("one",false).unwrap(),"one").unwrap(),b"accepted");drop(s);fs::remove_dir_all(root).unwrap();
}
