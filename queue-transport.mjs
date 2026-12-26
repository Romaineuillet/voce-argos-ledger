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
// Isolated ARGOS account: the dedicated Queues-only credential can touch no VOCE resources.
// Cloudflare HTTP pull returns JSON message bodies as RFC 4648 base64, not objects.
const object=x=>x!==null&&typeof x==='object'&&!Array.isArray(x);
const leaseId=x=>typeof x==='string'&&x.length>0&&x.length<=1024&&/^[!-~]+$/.test(x);
const decoder=()=>new TextDecoder('utf-8',{fatal:true,ignoreBOM:true});
const envelopeShape=e=>keys(e,'payload,signature')&&typeof e.payload==='string'&&typeof e.signature==='string'&&/^[A-Za-z0-9_-]{86}$/.test(e.signature)&&enc.encode(JSON.stringify(e)).length<=MAX_BYTES;
const MAX_API_BYTES=128000;
async function boundedJson(resp){
  must(resp.ok&&resp.body&&typeof resp.body.getReader==='function');
  const reader=resp.body.getReader(), chunks=[];
  let size=0;
  try{
    for(;;){const {done,value}=await reader.read();if(done)break;
      must(value instanceof Uint8Array);size+=value.length;must(size<=MAX_API_BYTES);chunks.push(value);
    }
  }catch(e){try{await reader.cancel()}catch{}throw e}finally{reader.releaseLock()}
  const bytes=new Uint8Array(size);let offset=0;
  for(const chunk of chunks){bytes.set(chunk,offset);offset+=chunk.length}
  return JSON.parse(decoder().decode(bytes));
}
function decodeMessage(m){
  must(object(m)&&leaseId(m.lease_id)&&object(m.metadata)&&Object.hasOwn(m.metadata,'CF-Content-Type')&&m.metadata['CF-Content-Type']==='json'&&typeof m.body==='string');
  const b=m.body;
  must(b.length>0&&b.length<=4*Math.ceil(MAX_BYTES/3)&&/^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/.test(b));
  const raw=atob(b);must(btoa(raw)===b&&raw.length<=MAX_BYTES);
  const json=decoder().decode(Uint8Array.from(raw,c=>c.charCodeAt(0)));
  const envelope=JSON.parse(json);
  must(envelopeShape(envelope)&&JSON.stringify(envelope)===json);
  return {lease:m.lease_id,envelope};
}
function queueClientForPin({account,requestQueue,responseQueue,token,fetcher=fetch},pin){
  must(hex(account,32)&&hex(requestQueue,32)&&hex(responseQueue,32)&&requestQueue!==responseQueue&&typeof token==='string'&&token.length>0);
  async function call(q,action,body){
    must(await digest(account)===pin);
    const raw=JSON.stringify(body);
    must(enc.encode(raw).length<=MAX_BYTES);
    const resp=await fetcher('https://api.cloudflare.com/client/v4/accounts/'+account+'/queues/'+q+'/messages'+action,{method:'POST',headers:{'content-type':'application/json',authorization:'Bearer '+token},body:raw,redirect:'error',signal:AbortSignal.timeout(10000)});
    const result=await boundedJson(resp);
    must(object(result)&&result.success===true&&(!Object.hasOwn(result,'errors')||(Array.isArray(result.errors)&&result.errors.length===0))&&object(result.result));
    return result.result;
  }
  async function pull(q){
    const r=await call(q,'/pull',{batch_size:1,visibility_timeout_ms:60000});
    must(Array.isArray(r.messages)&&r.messages.length<=1);
    return r.messages.length===0?null:decodeMessage(r.messages[0]);
  }
  async function ack(q,lease){
    must(leaseId(lease));const r=await call(q,'/ack',{acks:[{lease_id:lease}],retries:[]});
    must(r.ackCount===1&&r.retryCount===0&&(!Object.hasOwn(r,'warnings')||(object(r.warnings)&&Object.keys(r.warnings).length===0)));
    return true;
  }
  async function push(q,envelope){
    must(envelopeShape(envelope));await call(q,'',{body:envelope,content_type:'json'});return true;
  }
  return {
    pushRequest:envelope=>push(requestQueue,envelope),
    pull:()=>pull(requestQueue),
    ack:lease=>ack(requestQueue,lease),
    reply:envelope=>push(responseQueue,envelope),
    pullReceipt:()=>pull(responseQueue),
    ackReceipt:lease=>ack(responseQueue,lease)
  };
}
// No automatic retry after a reservation. If transport or signing fails, the request
// remains consumed at transport level and no affirmative receipt is available.
// Production always uses the fixed authority pin. Fixture uses fake account/queues/token only.
export function queueClient(options){return queueClientForPin(options,'af30ed3e39d2c7dabb01437f181f91d12ad15f75687e9be0d08a9c3aad23988b')}
export function queueClientFixture(fetcher){
  must(typeof fetcher==='function');
  return queueClientForPin({account:'f'.repeat(32),requestQueue:'1'.repeat(32),responseQueue:'2'.repeat(32),token:'fixture-not-a-credential',fetcher},'352302489bc2fcf025cf00cda8308033f97ac87712ce90b4d7cd72c58e4c3af9');
}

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

// v2 consumption is separate from the advisory v1 protocol. The private
// independent broker signs a receipt ONLY for the exact payload returned here.
export async function processConsumeV2({envelope,requestKey,pin,attestor,storage,check}){
  const identities=[requestKey,pin,attestor];
  must(identities.every(k=>typeof k==='string'&&k.length>0));
  const normalized=identities.map(k=>btoa(String.fromCharCode(...b64(k))));
  must(new Set(normalized).size===3);
  const p=await open(envelope,requestKey);
  must(keys(p,'schema,audience,id,issued,expires,input')&&p.schema==='argos-consume-request-v2'&&p.audience==='voce-argos-independent'&&hex(p.id,64));
  fresh(p,Date.now());
  const i=p.input;
  must(keys(i,'operation,pr,headSha,baseSha,mergeSha,target,artifact,environment,action,targetVersionId,verdict,trust')&&i.operation==='consume'&&i.pr===171&&i.target==='github'&&i.environment==='production'&&i.action==='DEPLOY'&&i.targetVersionId===null&&hex(i.headSha,40)&&hex(i.baseSha,40)&&hex(i.mergeSha,40)&&hex(i.artifact,64)&&keys(i.verdict,'payload,signature')&&keys(i.trust,'payload,signature'));
  const r={id:p.id,requestDigest:await digest(envelope.payload),expires:p.expires};
  if(!claimRequest(storage,r,Date.now()))return null;
  if(Date.now()>=p.expires)return null;
  const decision=await check(i); // only the local ReleaseStore verifier
  must(decision===true||decision===false);
  const issued=Date.now();must(issued>=p.issued&&issued<p.expires);
  return {schema:'argos-consume-receipt-v2',audience:'voce-protected-publisher',id:p.id,requestDigest:r.requestDigest,decision:decision?'consumed':'denied',issued,expires:p.expires};
}

// Transport-only signing exception: key is distinct from the two release keys
// and request signing key. No caller-supplied receipt, verdict, or trust signing.
export async function nativeConsume({envelope,requestKey,pin,attestor,receiptKey,receiptPrivate,consume,reply}) {
  const identities=[requestKey,pin,attestor,receiptKey];
  const canonical=k=>{must(typeof k==='string');const raw=b64(k);must(btoa(String.fromCharCode(...raw))===k);return k};
  must(new Set(identities.map(canonical)).size===4);
  const pub=await crypto.subtle.importKey('spki',b64(receiptKey),'Ed25519',false,['verify']);
  const key=await crypto.subtle.importKey('pkcs8',b64(canonical(receiptPrivate)),'Ed25519',false,['sign']);
  // Validate custody/configuration before any irreversible consume.
  const probe=enc.encode('argos-transport-receipt-key-proof-v1');
  must(await crypto.subtle.verify('Ed25519',pub,await crypto.subtle.sign('Ed25519',key,probe),probe));
  const request=await open(envelope,requestKey);
  must(request.schema==='argos-consume-request-v2'&&request.audience==='voce-argos-independent');
  fresh(request,Date.now());
  const receipt=await consume(envelope); // private, actual ReleaseStore RPC
  if(receipt===null)return false;
  must(keys(receipt,'schema,audience,id,requestDigest,decision,issued,expires')&&
       receipt.schema==='argos-consume-receipt-v2'&&receipt.audience==='voce-protected-publisher'&&
       receipt.id===request.id&&receipt.requestDigest===await digest(envelope.payload)&&
       ['consumed','denied'].includes(receipt.decision)&&receipt.issued>=request.issued&&receipt.expires===request.expires);
  fresh(receipt,Date.now());
  const payload=JSON.stringify(receipt);
  const sig=new Uint8Array(await crypto.subtle.sign('Ed25519',key,enc.encode(payload)));
  must(await crypto.subtle.verify('Ed25519',pub,sig,enc.encode(payload)));
  const signature=btoa(String.fromCharCode(...sig)).replaceAll('+','-').replaceAll('/','_').replace(/=+$/,'');
  await reply({payload,signature});
  return true;
}
