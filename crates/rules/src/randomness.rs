// SPDX-License-Identifier: Apache-2.0
//! C14 rule projection. Findings describe candidate weak RNG data paths, not full scans.
use crate::compiler::{Compiled,Error};
use cipherlint_core::{files::{Language,SourceFile},flow::{self,FlowFact,EntropyQuality,entropy_quality},ir::Role};
use serde::Serialize;
use std::{sync::atomic::AtomicBool,time::Instant};
pub const RULE_ID:&str="weak-rng-key-generation";
pub fn candidates(facts:&[FlowFact])->Vec<&FlowFact>{facts.iter().filter(|f|f.fact.role==Role::Key).collect()}
pub fn quality(f:&FlowFact)->&'static str{match f.origin.entropy_api.and_then(entropy_quality){Some(EntropyQuality::Weak)=>"weak",Some(EntropyQuality::Secure)=>"secure",None=>"unknown"}}
pub const EXPLANATION:&str="A recognized non-cryptographic random generator supplies a candidate cryptographic key. Predictable randomness can weaken key material. Review the actual callee and data path.";
pub fn remediation(language:Language)->&'static str{match language{Language::Php=>"Generate key bytes using random_bytes with the key length required by the cryptographic API.",Language::Python=>"Generate key bytes using secrets.token_bytes with the key length required by the cryptographic API."}}
#[derive(Debug,Clone,PartialEq,Eq,Serialize)]
pub struct Finding{pub file_index:usize,pub key_index:usize,pub rule_id:&'static str,pub severity:&'static str,pub confidence:&'static str,pub explanation:&'static str,pub remediation:&'static str}
pub fn findings(p:&Compiled,facts:&[FlowFact],language:Language,file_index:usize,max:usize,deadline:Instant,cancel:&AtomicBool)->Result<Vec<Finding>,Error>{
 let keys:Vec<_>=candidates(facts).into_iter().cloned().collect();
 let matches=p.evaluate(&keys,max,deadline,cancel)?;
 matches.into_iter().map(|m|{if m.rule_id!=RULE_ID||quality(&keys[m.fact_index])!="weak"{return Err(Error::Invalid)}
 Ok(Finding{file_index,key_index:m.fact_index,rule_id:RULE_ID,severity:"high",confidence:"medium",explanation:EXPLANATION,remediation:remediation(language)})}).collect()
}
