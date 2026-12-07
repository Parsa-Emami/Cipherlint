// SPDX-License-Identifier: Apache-2.0
use crate::compiler::{self,Compiled,Error};
use cipherlint_core::{tls::{Analysis,State},flow::{FlowFact,Origin,OriginKind,Summary},ir::{Fact,Role,ValueKind}};
use serde::Serialize;
use std::{sync::atomic::{AtomicBool,Ordering},time::Instant};
pub const PACK:&[u8]=include_bytes!("../../../rules/tls.yaml");
pub const REMEDIATION:&str="Enable certificate and hostname verification; configure the appropriate trusted CA bundle for private or test endpoints.";
#[derive(Debug,Clone,PartialEq,Eq,Serialize)]
pub struct Finding{pub observation:usize,pub rule_id:String,pub severity:&'static str,pub confidence:&'static str,pub disposition:&'static str,pub remediation:&'static str}
fn check(d:Instant,c:&AtomicBool)->Result<(),Error>{if c.load(Ordering::Acquire){Err(Error::Cancelled)}else if Instant::now()>=d{Err(Error::Deadline)}else{Ok(())}}
pub fn evaluate(a:&Analysis,p:&Compiled,max:usize,d:Instant,c:&AtomicBool)->Result<Vec<Finding>,Error>{
 check(d,c)?;let expected=compiler::compile(PACK,d,c)?;
 if p.digest()!=expected.digest(){return Err(Error::Invalid)}
 if a.observations.len()>256{return Err(Error::Limit)}
 let mut facts=Vec::new();let mut owners=Vec::new();
 for(i,o)in a.observations.iter().enumerate(){check(d,c)?;if o.state!=State::Disabled{continue}
  facts.push(FlowFact{fact:Fact{api:o.api,role:Role::Tls,value_kind:ValueKind::Literal,span:o.span,call_span:o.span},origin:Origin{kind:OriginKind::Literal,spans:vec![o.span],hops:0,summary:Summary::None,entropy_api:None}});owners.push(i);
 }
 let mut out=Vec::new();for m in p.evaluate(&facts,max,d,c)?{let i=owners[m.fact_index];out.push(Finding{observation:i,rule_id:m.rule_id,severity:"high",confidence:"medium",disposition:if a.observations[i].test_suppressed{"suppressed_test"}else{"active"},remediation:REMEDIATION})}
 check(d,c)?;Ok(out)
}
