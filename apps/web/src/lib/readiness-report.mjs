// SPDX-License-Identifier: Apache-2.0
const permitted={
 web:{ready:['ok'],not_ready:['web_missing']},
 engine:{ready:['ok'],not_ready:['engine_unavailable']},
 providers:{ready:['ok'],not_ready:['provider_unavailable']},
 storage:{ready:['ok'],not_configured:['storage_not_configured'],not_ready:['storage_unavailable','unauthorized','writer_busy','corrupt_store','storage_limit','disk_full','io_error','provider_unavailable','commit_uncertain']},
 resources:{ready:['ok'],not_ready:['resource_unavailable']}
};
const exact=(v,keys)=>v&&typeof v==='object'&&!Array.isArray(v)&&Object.keys(v).sort().join(',')===keys.split(',').sort().join(',');
export function validateReadinessReport(v){
 if(!exact(v,'schema_version,kind,status,checks,free_disk_bytes,scanner_ready')||v.schema_version!=='1'||v.kind!=='readiness-diagnostics'||v.scanner_ready!==false||!Array.isArray(v.checks)||v.checks.length!==5||!(v.free_disk_bytes===null||Number.isSafeInteger(v.free_disk_bytes)&&v.free_disk_bytes>=0))throw Error('invalid_diagnostics');
 const ids=Object.keys(permitted);
 for(let i=0;i<ids.length;i++){const c=v.checks[i],id=ids[i];if(!exact(c,'id,status,code')||c.id!==id||!Object.hasOwn(permitted[id],c.status)||!permitted[id][c.status].includes(c.code))throw Error('invalid_diagnostics')}
 if(v.status!==(v.checks.every(c=>c.status==='ready')?'ready':'not_ready'))throw Error('invalid_diagnostics');
 return v;
}
export const remediation=Object.freeze({
 ok:'Probe passed.',web_missing:'Rebuild the local web assets with npm run setup.',
 engine_unavailable:'Run npm run doctor, then restart the local runtime.',
 provider_unavailable:'Verify the bundled grammars, offline rules and OS SHA-256 provider.',
 storage_not_configured:'Start with --store ABSOLUTE_ROOT to inspect an existing private report store.',
 storage_unavailable:'Check the local runtime and private store; run cipherlint diagnose --store ROOT.',
 unauthorized:'Check ownership, private permissions and canonical path.',
 writer_busy:'Finish the active storage transaction and retry.',
 corrupt_store:'Keep the current data; restore only from a verified copy using documented recovery.',
 storage_limit:'The store reached its bounded capacity; export and use a separate private store.',
 disk_full:'Free disk space without deleting accepted report data.',
 io_error:'Verify the store exists and the filesystem is accessible.',
 commit_uncertain:'Preserve accepted data; use documented store recovery before retrying.',
 resource_unavailable:'Use the supported Linux x86_64 profile with required resource limits.'
});
