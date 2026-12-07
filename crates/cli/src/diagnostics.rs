// SPDX-License-Identifier: Apache-2.0
//! Read-only local probes. No user input execution, no arbitrary provider path.
use cipherlint_core::portable::{self,Store};
use serde_json::json;
use std::path::Path;
pub fn run(args:&[String])->i32{
 let command=args.first().map(String::as_str);
 match (command,args){
  (Some("diagnose"),[_])=>{
   let grammars=super::verify_providers().is_ok();
   let hash=portable::digest(b"abc").is_ok_and(|v|v=="ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
   let platform=cfg!(all(target_os="linux",target_arch="x86_64"));
   let budget=platform&&cipherlint_core::budget::constrain_self().is_ok();
   let ok=grammars&&hash&&budget;
   println!("{}",json!({"schema_version":"1","kind":"engine-diagnostics","status":if ok{"ready"}else{"not_ready"},"engine_version":env!("CARGO_PKG_VERSION"),"grammars":grammars,"hash_provider":hash,"resource_limits":budget,"scanner_ready":false}));
   if ok{0}else{3}
  },
  (Some("diagnose"),[_,flag,root]) if flag=="--store"=>{
   match Store::readiness(Path::new(root)){
    Ok((records,bytes))=>{println!("{}",json!({"schema_version":"1","kind":"storage-diagnostics","status":"ready","code":"ok","records":records,"bytes":bytes,"scanner_ready":false}));0},
    Err(e)=>{println!("{}",json!({"schema_version":"1","kind":"storage-diagnostics","status":"not_ready","code":e.code(),"records":null,"bytes":null,"scanner_ready":false}));3}
   }
  },
  _=>crate::scan_cli::invalid_arguments()
 }
}
