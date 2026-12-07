// SPDX-License-Identifier: Apache-2.0
use cipherlint_core::portable::{Store,Grant,valid_id};
use std::{io::{self,Write},path::Path,sync::{Arc,atomic::AtomicBool},time::Duration};
fn error(code:&str)->i32{eprintln!("{}",serde_json::json!({"schema_version":"1","status":"error","code":code}));2}
pub fn put(root:&str,op:&str,object:&str)->i32{
 if !valid_id(op)||!valid_id(object){return error("invalid_id")}
 let budget=crate::contracts::Budget::new(Duration::from_secs(2),Arc::new(AtomicBool::new(false)));
 let b=match crate::contracts::read_bounded(&budget){Ok(b)=>b,Err(e)=>return error(e.code())};
 if let Err(e)=crate::contracts::validate("result",&b,&budget){return error(e.code())}
 let mut g=match Grant::local(object,true){Ok(g)=>g,Err(e)=>return error(e.code())};
 let mut s=match Store::open(Path::new(root)){Ok(s)=>s,Err(e)=>return error(e.code())};
 match s.put(&mut g,op,object,&b){Ok(r)=>{println!("{}",serde_json::json!({"schema_version":"1","status":"stored","receipt":r}));0},Err(e)=>error(e.code())}
}
pub fn get(root:&str,object:&str)->i32{
 let mut g=match Grant::local(object,false){Ok(g)=>g,Err(e)=>return error(e.code())};
 if !Path::new(root).is_dir(){return error("unauthorized")}
 let s=match Store::open_existing(Path::new(root)){Ok(s)=>s,Err(e)=>return error(e.code())};
 match s.get(&mut g,object){Ok(b)=>{let budget=crate::contracts::Budget::new(Duration::from_secs(2),Arc::new(AtomicBool::new(false)));if let Err(e)=crate::contracts::validate("result",&b,&budget){return error(e.code())}if io::stdout().write_all(&b).is_err(){return error("io_error")}0},Err(e)=>error(e.code())}
}
