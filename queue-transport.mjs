// Independent transport candidate. No signing, deployment, or credential administration.
const enc=new TextEncoder();
const hex=(s,n)=>typeof s==='string'&&s.length===n&&/^[a-f0-9]+$/.test(s);
const keys=(x,k)=>x&&typeof x==='object'&&!Array.isArray(x)&&Object.keys(x).sort().join(',')===k.split(',').sort().join(',');
const fail=()=>{throw Error('ARGOS HOLD')};
const must=(v)=>{if(!v)fail()};
const b64=s=>Uint8Array.from(atob(s),c=>c.charCodeAt(0));
const digest=async s=>Array.from(new Uint8Array(await crypto.subtle.digest('SHA-256',enc.encode(s))),x=>x.toString(16).padStart(2,'0')).join('');
export const MAX_BYTES=48000, MAX_AGE=120000;
async function open(e,spki){
  must(keys(e,'payload,signature')&&enc.encode(JSON.stringify(e)).length<=MAX_BYTES&&typeof e.payload==='string'&&enc.encode(e.payload).length<=MAX_BYTES&&typeof e.signature==='string'&&/^[A-Za-z0-9_-]{86}$/.test(e.signature)&&typeof spki==='string');
  const sig=b64(e.signature.replaceAll('-','+').replaceAll('_','/')+'==');
  must(btoa(String.fromCharCode(...sig)).replaceAll('+','-').replaceAll('/','_').replace(/=+$/,'')===e.signature);
  const k=await crypto.subtle.importKey('spki',b64(spki),'Ed25519',false,['verify']);
  must(await crypto.subtle.verify('Ed25519',k,sig,enc.encode(e.payload)));
  const p=JSON.parse(e.payload);
  must(JSON.stringify(p)===e.payload); // rejects duplicate fields and ambiguous serialization
  return p;
}
function fresh(p,now){
  must(Number.isSafeInteger(p.issued)&&Number.isSafeInteger(p.expires)&&p.issued<=now&&now<p.expires&&p.expires-p.issued<=MAX_AGE);
}
export async function requestEnvelope(e,key,now=Date.now()){
  const p=await open(e,key);
  must(keys(p,'schema,audience,id,issued,expires,input')&&p.schema==='argos-queue-request-v1'&&p.audience==='voce-argos-independent'&&hex(p.id,64));
  fresh(p,now);
  const i=p.input;
  must(keys(i,'operation,pr,headSha,baseSha,mergeSha,target,artifact,environment,action,targetVersionId,verdict,trust')&&i.operation==='verify'&&Number.isSafeInteger(i.pr)&&hex(i.headSha,40)&&hex(i.baseSha,40)&&hex(i.mergeSha,40)&&hex(i.artifact,64)&&i.environment==='production'&&i.action==='DEPLOY'&&i.targetVersionId===null);
  must((i.pr===152&&i.target==='voce-agent-federation')||(i.pr===171&&i.target==='github'));
  return {id:p.id,requestDigest:await digest(e.payload),expires:p.expires,input:i};
}
export async function receiptEnvelope(e,key,request,now=Date.now()){
  const p=await open(e,key);
  must(keys(p,'schema,audience,id,requestDigest,decision,issued,expires')&&p.schema==='argos-queue-receipt-v1'&&p.audience==='voce-protected-publisher'&&p.id===request.id&&p.requestDigest===request.requestDigest&&['verified','denied'].includes(p.decision));
  fresh(p,now);
  must(p.expires<=request.expires&&now<request.expires);
  return p; // advisory verification only; never release permission
}
export function transportSchema(sql){
  sql.exec('CREATE TABLE IF NOT EXISTS queue_seen(id TEXT PRIMARY KEY, digest TEXT NOT NULL, expires INTEGER NOT NULL)');
  sql.exec('CREATE TABLE IF NOT EXISTS queue_daily(day INTEGER PRIMARY KEY, count INTEGER NOT NULL)');
}
export function claimRequest(storage,r,now=Date.now()){
  must(hex(r.id,64)&&hex(r.requestDigest,64)&&Number.isSafeInteger(r.expires)&&r.expires>now&&r.expires-now<=MAX_AGE);
  return storage.transactionSync(()=>{
    if(storage.sql.exec('SELECT id FROM queue_seen WHERE id=?',r.id).toArray().length)return false;
    const day=Math.floor(now/86400000);
    const [row]=storage.sql.exec('SELECT count FROM queue_daily WHERE day=?',day).toArray();
    if(row?.count>=100)return false;
    storage.sql.exec('INSERT INTO queue_daily VALUES(?,1) ON CONFLICT(day) DO UPDATE SET count=count+1',day);
    storage.sql.exec('INSERT INTO queue_seen VALUES(?,?,?)',r.id,r.requestDigest,r.expires);
    return true;
  });
}
// Queue account intentionally is VOCE, never ARGOS. Token has Queues-only scope on VOCE.
// Independent broker polls requests and sends advisory receipts; it never accepts an arbitrary URL.
export function queueClient({account,requestQueue,responseQueue,token,fetcher=fetch}){
  must(account==='3dbe18eeba621a992dd5b3b2a9e2a5dc'&&hex(requestQueue,32)&&hex(responseQueue,32)&&requestQueue!==responseQueue&&typeof token==='string'&&token.length>0);
  async function call(q,action,body){
    const raw=JSON.stringify(body);
    must(enc.encode(raw).length<=MAX_BYTES);
    const resp=await fetcher('https://api.cloudflare.com/client/v4/accounts/'+account+'/queues/'+q+'/messages'+action,{method:'POST',headers:{'content-type':'application/json',authorization:'Bearer '+token},body:raw,redirect:'error',signal:AbortSignal.timeout(10000)});
    must(resp.ok);
    const result=await resp.json();
    must(result.success===true);
    return result.result;
  }
  return {
    pull:()=>call(requestQueue,'/pull',{batch_size:1,visibility_timeout_ms:60000}),
    ack:lease=>{must(typeof lease==='string'&&lease.length>0&&lease.length<=1024);return call(requestQueue,'/ack',{acks:[{lease_id:lease}],retries:[]})},
    reply:envelope=>call(responseQueue,'',{body:envelope})
  };
}
// No automatic retry after a reservation. If transport or signing fails, the request
// remains consumed at transport level and no affirmative receipt is available.
export async function processRequest({envelope,requestKey,receiptKey,storage,check,signReceipt,reply,now=Date.now()}){
  must(typeof requestKey==='string'&&typeof receiptKey==='string'&&requestKey!==receiptKey);
  must(await digest(atob(requestKey))!==await digest(atob(receiptKey)));
  const r=await requestEnvelope(envelope,requestKey,now);
  if(!claimRequest(storage,r,Date.now()))return false;
  let decision='denied';
  try{if(await check(r.input)===true)decision='verified'}catch{}
  const issued=Date.now();
  must(issued<r.expires);
  const p={schema:'argos-queue-receipt-v1',audience:'voce-protected-publisher',id:r.id,requestDigest:r.requestDigest,decision,issued,expires:r.expires};
  const response=await signReceipt(p); // externally held receipt key; NOT a Worker operation
  const verified=await receiptEnvelope(response,receiptKey,r,Date.now());
  must(JSON.stringify(verified)===JSON.stringify(p));
  await reply(response);
  return true;
}
