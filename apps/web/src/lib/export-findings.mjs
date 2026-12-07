// SPDX-License-Identifier: Apache-2.0
import {validateFindingIdentities} from './domain-contract.mjs';
const schema='https://docs.oasis-open.org/sarif/sarif/v2.1.0/errata01/os/schemas/sarif-schema-2.1.0.json';
const titles=Object.freeze({
 'weak-rng-key-generation':'Weak randomness for candidate cryptographic keys',
 'hardcoded-key':'Hardcoded candidate cryptographic key',
 'fixed-aead-nonce':'Fixed candidate AEAD nonce',
 'reused-aead-nonce':'Repeated candidate AEAD nonce',
 'password-fast-hash':'Fast hash in candidate password context',
 'password-low-work-pbkdf2':'Low work factor in candidate password context',
 'tls-verification-disabled':'Explicit candidate TLS verification disablement'
});
const location=(path,s)=>({physicalLocation:{artifactLocation:{uri:path},region:{startLine:s.start_line,endLine:s.end_line>s.start_line&&s.end_column===1?s.end_line-1:s.end_line,byteOffset:s.start_byte,byteLength:s.end_byte-s.start_byte,properties:{byteStartColumn:s.start_column,byteEndColumnExclusive:s.end_column,endLineExclusivePosition:s.end_line}}}});
/** Only the validated local C18 wire may be projected. No network, source lookup or arbitrary URI resolution. */
export async function exportFindings(text,format){
 if(typeof text!=='string'||new TextEncoder().encode(text).byteLength>1048576)throw Error('size_limit');
 await validateFindingIdentities(text);
 if(format==='json')return text;
 if(format!=='sarif')throw Error('invalid_contract');
 const v=JSON.parse(text),ids=[...new Set(v.findings.map(f=>f.rule_id))].sort();
 const rules=ids.map(id=>({id,shortDescription:{text:titles[id]},defaultConfiguration:{level:'error'},properties:{ruleVersion:'1',precision:'medium','problem.severity':'error',tags:['security']}}));
 const results=v.findings.map(f=>{
  const r={ruleId:f.rule_id,ruleIndex:ids.indexOf(f.rule_id),kind:'fail',level:'error',message:{text:f.explanation+' Remediation: '+f.remediation+' Limitation: '+f.limitation},locations:[location(f.path,f.span)],relatedLocations:f.matched_facts.map((s,i)=>({...location(f.path,s),id:i+1,message:{text:'Matched candidate fact'}})),partialFingerprints:{'cipherlintFindingId/v1':f.id},fingerprints:{'cipherlintFindingId/v1':f.id},properties:{stableFindingId:f.id,identityVersion:f.identity_version,ruleVersion:f.rule_version,packDigest:f.pack_digest,severity:'high',confidence:'medium',api:f.api,category:f.category,occurrence:f.occurrence,disposition:f.disposition,explanation:f.explanation,remediation:f.remediation,limitation:f.limitation}};
  if(f.disposition==='suppressed_test')r.suppressions=[{kind:'inSource',status:'underReview',justification:'Explicit test-only annotation; authorization is not independently verified.'}];
  return r;
 });
 // C18 imports do not bind an engine build version; do not invent one here.
 const report={$schema:schema,version:'2.1.0',runs:[{tool:{driver:{name:'CipherLint',informationUri:'https://github.com/Parsa-Emami/Cipherlint',rules,isComprehensive:false}},invocations:[{executionSuccessful:v.status==='evaluated',exitCode:v.exit_code,properties:{candidateAnalysisOnly:true}}],results,properties:{candidateAnalysisOnly:true,coverageStatus:v.status,coverage:v.coverage,rulePackDigest:v.digest,packs:v.packs,identityVersion:'1',sourceAuthenticity:'unverified'}}]};
 const wire=JSON.stringify(report)+'\n';if(new TextEncoder().encode(wire).byteLength>1048576)throw Error('size_limit');return wire;
}
