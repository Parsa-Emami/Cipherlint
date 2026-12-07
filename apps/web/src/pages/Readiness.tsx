// SPDX-License-Identifier: Apache-2.0
import {useEffect,useRef,useState} from 'react';
import {validateReadinessReport,remediation} from '../lib/readiness-report.mjs';
type Check={id:string;status:string;code:keyof typeof remediation};
type Report={status:string;checks:Check[];free_disk_bytes:number|null};
export default function Readiness(){
 const [report,setReport]=useState<Report|null>(null),[error,setError]=useState(false),[busy,setBusy]=useState(false);
 const active=useRef<AbortController|null>(null);
 useEffect(()=>()=>active.current?.abort(),[]);
 async function check(){
  if(active.current)return;const c=new AbortController();active.current=c;setBusy(true);setError(false);setReport(null);
  try{const r=await fetch('/api/v1/diagnostics/readiness',{cache:'no-store',credentials:'omit',signal:AbortSignal.any([c.signal,AbortSignal.timeout(4500)])});if(![200,503].includes(r.status))throw Error();const wire=await r.text();if(new TextEncoder().encode(wire).length>4096)throw Error();const v=validateReadinessReport(JSON.parse(wire));if((r.status===200)!==(v.status==='ready'))throw Error();if(!c.signal.aborted)setReport(v as Report);}
  catch{if(!c.signal.aborted)setError(true);}
  finally{if(active.current===c){active.current=null;if(!c.signal.aborted)setBusy(false);}}
 }
 return <section className="panel" aria-label="Local diagnostics"><h2>Readiness diagnostics</h2><p>Inspect local runtime, offline providers and an operator-selected private report store. No source scan, repair or upload.</p><button type="button" disabled={busy} onClick={()=>void check()}>{busy?'Checking…':'Check readiness'}</button>
 {error&&<p role="alert">Diagnostics unavailable. Run npm run doctor locally.</p>}
 {report&&<div data-testid="readiness-outcome" aria-live="polite"><p><strong>{report.status==='ready'?'All configured probes passed':'Not fully ready'}</strong> · Scanner not available.</p><ul>{report.checks.map(c=><li key={c.id}><strong>{c.id}: {c.status.replaceAll('_',' ')}</strong> — {remediation[c.code]}</li>)}</ul><p>Free disk: {report.free_disk_bytes===null?'unmeasured':(report.free_disk_bytes/1073741824).toFixed(2)+' GiB'} (4 GiB target advisory). Point-in-time observation, not a write guarantee.</p></div>}</section>
}
