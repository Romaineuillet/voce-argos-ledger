import {decide} from './store.mjs';
import {sdkScopeMatches,SDK_RELEASE_PINS} from './sdk-scope.mjs';
export const PIN='MCowBQYDK2VwAyEAu+Wcha8oTzx4cfllCDdmgin86mWUMF5xcgbgRjNC7Bg=';
const bytes=s=>Uint8Array.from(atob(s),c=>c.charCodeAt(0));
const text=s=>new TextEncoder().encode(s);
const digest=async raw=>Array.from(new Uint8Array(await crypto.subtle.digest('SHA-256',raw)),b=>b.toString(16).padStart(2,'0')).join('');
function must(condition){if(!condition)throw Error('denied')}
const hex=(v,n)=>typeof v==='string'&&v.length===n&&/^[a-f0-9]+$/.test(v);
async function open(envelope,spki){
 const {payload,signature}=envelope;
 must(Object.keys(envelope).sort().join(',')==='payload,signature'&&typeof payload==='string'&&text(payload).length<=65536);
 must(typeof signature==='string'&&/^[A-Za-z0-9_-]{86}$/.test(signature));
 const sig=bytes(signature.replaceAll('-','+').replaceAll('_','/')+'==');
 must(btoa(String.fromCharCode(...sig)).replaceAll('+','-').replaceAll('/','_').slice(0,-2)===signature);
 const key=await crypto.subtle.importKey('spki',bytes(spki),'Ed25519',false,['verify']);
 must(await crypto.subtle.verify('Ed25519',key,sig,text(payload)));
 const parsed=JSON.parse(payload);
 must(JSON.stringify(parsed)===payload); // reject ambiguous/duplicate JSON fields
 return parsed;
}
export async function authorize(storage,input,pin,attestor){
 try{
 const {operation,trust,verdict}=input;
 must(['verify','consume','refresh'].includes(operation)&&attestor&&await digest(bytes(pin))!==await digest(bytes(attestor)));
 const t=await open(trust,attestor);
 const fp=await digest(bytes(pin)), hash=await digest(text(trust.payload));
 must(t.schema==='argos-trust-v1'&&t.fingerprint===fp&&hex(t.ledger,40)&&hex(t.releaseDigest,64));
 must(Number.isSafeInteger(t.epoch)&&t.epoch>0&&typeof t.enabled==='boolean'&&Array.isArray(t.revokedNonces));
 must(t.revokedNonces.length<=32&&t.revokedNonces.every(n=>typeof n==='string'&&/^[a-f0-9]{32,64}$/.test(n)));
 const sql=storage.sql;
 storage.transactionSync(()=>{
   const now=Date.now();
   must(Number.isSafeInteger(t.checked)&&Number.isSafeInteger(t.until)&&t.checked<=now&&now<t.until&&t.until-t.checked<=300000);
   const [old]=sql.exec('SELECT epoch,stamp FROM watermark WHERE id=1').toArray();
   must(!old||old.epoch<t.epoch||(old.epoch===t.epoch&&old.stamp===hash));
   if(old?.epoch===t.epoch)return;
   sql.exec('INSERT OR REPLACE INTO watermark VALUES(1,?,?)',t.epoch,hash);
   for(const n of t.revokedNonces)sql.exec('INSERT OR IGNORE INTO revoked VALUES(?)',n);
   if(!t.enabled)sql.exec('INSERT OR IGNORE INTO retired VALUES(?)',fp);
   sql.exec('INSERT OR REPLACE INTO authority VALUES(1,?,?,?,?,?,?,?)',+t.enabled,t.checked,t.until,t.epoch,fp,t.ledger,t.releaseDigest);
 });
 if(operation==='refresh'||!t.enabled)return false;
 const v=await open(verdict,pin);
 must(await digest(text(verdict.payload))===t.releaseDigest);
 must(v.schema==='voce-argos-release-v1'&&v.repository==='voceassociation/github'&&v.verdict==='PASS'&&Array.isArray(v.anomalies)&&!v.anomalies.length);
 // Release contract: both signatures and the independently measured publisher
 // input must agree on every execution-specific field. Rollback has no approved
 // immutable-version policy yet; reject it instead of accepting extra fields.
 const fields=['headSha','baseSha','mergeSha','target','artifact','environment','action','targetVersionId'];
 must(fields.every(k=>Object.hasOwn(v,k)&&Object.hasOwn(t,k)&&Object.hasOwn(input,k)&&v[k]===t[k]&&v[k]===input[k]));
 must(hex(v.mergeSha,40)&&hex(v.artifact,64)&&v.environment==='production'&&
      v.action==='DEPLOY'&&v.targetVersionId===null);
 must(v.scope===t.scope&&typeof t.scope==='string'&&t.scope.length>0&&Number.isSafeInteger(v.pr)&&v.pr>0&&v.pr===t.pr); // Explicit release allowlist. PR 171 is restricted to its reviewed candidate and web Worker.
 const legacy=v.scope==='durable-rotation-release'&&v.pr===152&&t.target==='voce-agent-federation';
 const mcp=v.scope==='mcp-excellence-predictive-intelligence'&&v.pr===171&&t.target==='github'&&
   v.headSha==='1eec13599c7cbd72aa43a0182a2b5961282b6dff'&&v.baseSha==='89a53996f85372548bfe98e6d086382cd7e4d60c'&&v.mergeSha==='4cf975f6bcf902f0aebc4b019fbe1b52f2a8abab'&&
   v.target===t.target&&hex(v.artifact,64)&&v.artifact===t.artifact;
 // SDK paths remain denied while reviewed, immutable actual pins are absent.
 const sdk=sdkScopeMatches(v,t,input,SDK_RELEASE_PINS[v.pr]);
 must(legacy||mcp||sdk);
 must(hex(v.headSha,40)&&hex(v.baseSha,40)&&v.headSha===t.headSha&&v.baseSha===t.baseSha);
 must(input.headSha===v.headSha&&input.baseSha===v.baseSha&&input.pr===v.pr&&input.target===t.target&&(sdk||['github','voce-compute-trial','voce-agent-federation','voce-pqc-staging'].includes(t.target)));
 must(v.scope!=='durable-rotation-release'||t.target==='voce-agent-federation');
 must(Array.isArray(v.evidence)&&v.evidence.length&&v.evidence.every(u=>typeof u==='string'&&u.startsWith('https://github.com/voceassociation/github/')));
 must(Array.isArray(v.ci)&&v.ci.length>=2&&JSON.stringify(v.ci)===JSON.stringify(t.ci)&&new Set(v.ci.map(c=>String(c.runId))).size===v.ci.length);
 must(v.ci.every(c=>/^[1-9][0-9]*$/.test(String(c.runId))&&c.conclusion==='success'&&hex(c.artifactSha256,64)));
 must(t.artifact===input.artifact&&v.ci.some(c=>c.artifactSha256===t.artifact));
 must(typeof v.issuedAt==='string'&&typeof v.expiresAt==='string'&&v.issuedAt.endsWith('Z')&&v.expiresAt.endsWith('Z'));
 return decide(storage,{operation,fingerprint:fp,epoch:t.epoch,ledger:t.ledger,releaseDigest:t.releaseDigest,nonce:v.nonce,issued:Date.parse(v.issuedAt),expires:Date.parse(v.expiresAt)});
 }catch{return false}
}
