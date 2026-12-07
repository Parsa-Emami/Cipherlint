// SPDX-License-Identifier: Apache-2.0
use std::{fs,io::Write,os::unix::fs::PermissionsExt,path::{Path,PathBuf},process::{Command,Stdio,Output}};
use serde_json::Value;
struct Temp(PathBuf);
impl Drop for Temp{fn drop(&mut self){let _=fs::remove_dir_all(&self.0);}}
fn call(exe:&Path,cwd:&Path,args:&[&str],wire:&[u8])->Output{
 let mut p=Command::new(exe).args(args).current_dir(cwd).env_clear().env("PATH","/usr/bin:/bin").stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().unwrap();
 let _=p.stdin.take().unwrap().write_all(wire);p.wait_with_output().unwrap()
}
#[test]fn c26_native_relocated_binary_and_rule_digest(){
 let root=Temp(std::env::temp_dir().join(format!("cipherlint-c26-install-{}",std::process::id())));fs::create_dir(&root.0).unwrap();
 let original=Path::new(env!("CARGO_BIN_EXE_cipherlint"));let exe=root.0.join("cipherlint");fs::copy(original,&exe).unwrap();fs::set_permissions(&exe,fs::Permissions::from_mode(0o500)).unwrap();
 let d=call(&exe,&root.0,&["findings-digest"],b"");assert!(d.status.success());assert_eq!(d.stdout,call(original,&root.0,&["findings-digest"],b"").stdout);
 assert_eq!(call(&exe,&root.0,&["--version"],b"").stdout,b"cipherlint 0.1.0\n");
 fs::create_dir(root.0.join("src")).unwrap();let file=root.0.join("src/sample.py");
 let mut cfg:Value=serde_json::from_slice(include_bytes!("../../../tests/fixtures/cipherlint/C26/config.json")).unwrap();cfg["rule_pack_digest"]=String::from_utf8(d.stdout).unwrap().trim().into();let wire=serde_json::to_vec(&cfg).unwrap();
 let args=["check-findings","--config","-","--root",root.0.to_str().unwrap()];
 for (source,code,count) in [(include_bytes!("../../../tests/fixtures/cipherlint/C26/unsafe.py").as_slice(),0,1),(include_bytes!("../../../tests/fixtures/cipherlint/C26/safe.py").as_slice(),0,0),(include_bytes!("../../../tests/fixtures/cipherlint/C26/invalid.py").as_slice(),3,0)]{
  fs::write(&file,source).unwrap();let o=call(&exe,&root.0,&args,&wire);assert_eq!(o.status.code(),Some(code),"{o:?}");assert_eq!(o.stdout,call(original,&root.0,&args,&wire).stdout);
  let v:Value=serde_json::from_slice(&o.stdout).unwrap();assert_eq!(v["digest"],cfg["rule_pack_digest"]);assert_eq!(v["findings"].as_array().unwrap().len(),count);assert_eq!(v["scan_performed"],false);
 }
 let marker=root.0.join("executed");fs::write(&file,format!("open({}, 'w').write('unsafe')\n",serde_json::to_string(marker.to_str().unwrap()).unwrap())).unwrap();let _=call(&exe,&root.0,&args,&wire);assert!(!marker.exists());
 cfg["rule_pack_digest"]="a".repeat(64).into();assert_eq!(call(&exe,&root.0,&args,&serde_json::to_vec(&cfg).unwrap()).status.code(),Some(2));
}
