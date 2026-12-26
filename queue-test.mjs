import assert from 'node:assert/strict';
import {generateKeyPairSync,sign,verify,createHash} from 'node:crypto';
import {DatabaseSync} from 'node:sqlite';
import {mkdtempSync,rmSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {requestEnvelope,receiptEnvelope,transportSchema,claimRequest,queueClient,queueClientFixture,processRequest,nativeConsume,processConsumeV2} from './queue-transport.mjs';
const a=generateKeyPairSync('ed25519'),b=generateKeyPairSync('ed25519');
const pub=k=>k.publicKey.export({type:'spki',format:'der'}).toString('base64');
const seal=(k,p)=>{const payload=JSON.stringify(p);return {payload,signature:sign(null,Buffer.from(payload),k.privateKey).toString('base64url')}};
const now=Date.now(), p={schema:'argos-queue-request-v1',audience:'voce-argos-independent',id:'a'.repeat(64),issued:now-100,expires:now+60000,input:{operation:'verify',pr:171,headSha:'a'.repeat(40),baseSha:'b'.repeat(40),mergeSha:'e'.repeat(40),environment:'production',action:'DEPLOY',targetVersionId:null,target:'github',artifact:'c'.repeat(64),verdict:{},trust:{}}};
const env=seal(a,p),r=await requestEnvelope(env,pub(a));
for(const v of [{...p,audience:'other'},{...p,expires:now-1},{...p,issued:now+1},{...p,input:{...p.input,operation:'consume'}},{...p,input:{...p.input,target:'voce-compute-trial'}}])await assert.rejects(requestEnvelope(seal(a,v),pub(a),now));
await assert.rejects(requestEnvelope(env,pub(b)));
await assert.rejects(requestEnvelope({...env,payload:env.payload+' '},pub(a)));
const dir=mkdtempSync(tmpdir()+'/queue-');let db=new DatabaseSync(dir+'/state');
const sql={exec(q,...params){const rows=db.prepare(q).all(...params);return {toArray:()=>rows}}};
const storage={sql,transactionSync(f){db.exec('BEGIN IMMEDIATE');try{const v=f();db.exec('COMMIT');return v}catch(e){db.exec('ROLLBACK');throw e}}};
transportSchema(sql);
let result;const options={envelope:env,requestKey:pub(a),receiptKey:pub(b),storage,check:async()=>true,signReceipt:async x=>seal(b,x),reply:async x=>{result=x}};
assert.equal((await Promise.all(Array.from({length:16},()=>processRequest(options)))).filter(Boolean).length,1);
assert.equal((await receiptEnvelope(result,pub(b),r)).decision,'verified');
await assert.rejects(receiptEnvelope(result,pub(a),r));await assert.rejects(receiptEnvelope(result,pub(b),{...r,id:'b'.repeat(64)}));
db.close();db=new DatabaseSync(dir+'/state');transportSchema(sql);assert.equal(await processRequest(options),false);
const p2={...p,id:'b'.repeat(64)},r2=await requestEnvelope(seal(a,p2),pub(a));
await assert.rejects(processRequest({...options,envelope:seal(a,p2),reply:async()=>{throw Error('offline')}}));assert.equal(claimRequest(storage,r2),false);
const p3={...p,id:'c'.repeat(64)};await processRequest({...options,envelope:seal(a,p3),check:async()=>{throw Error('unavailable')}});
assert.equal((await receiptEnvelope(result,pub(b),await requestEnvelope(seal(a,p3),pub(a)))).decision,'denied');
// Local HTTP adapter fixture. No network calls, deployment, or production credentials.
const calls=[], queues=new Map([['1'.repeat(32),[]],['2'.repeat(32),[]]]);
const response=(result,extra={})=>new Response(JSON.stringify({success:true,result,...extra}));
const message=(envelope,lease='lease-1')=>({body:Buffer.from(JSON.stringify(envelope)).toString('base64'),lease_id:lease,metadata:{'CF-Content-Type':'json'}});
const c={account:'f'.repeat(32),requestQueue:'1'.repeat(32),responseQueue:'2'.repeat(32),token:'fixture-not-a-credential',fetcher:async (u,o)=>{
  const path=u.split('/'), queue=queues.get(path[8]);assert.ok(queue);
  const action=path[10]||'push',body=JSON.parse(o.body);calls.push({u,o,action,body});
  if(action==='push'){assert.equal(body.content_type,'json');queue.push(message(body.body,'lease-'+calls.length));return response({})}
  if(action==='pull'){assert.deepEqual(body,{batch_size:1,visibility_timeout_ms:60000});return response({messages:queue.slice(0,1)})}
  assert.equal(action,'ack');assert.deepEqual(body.retries,[]);assert.equal(body.acks.length,1);
  const i=queue.findIndex(m=>m.lease_id===body.acks[0].lease_id);if(i<0)return response({ackCount:0,retryCount:0});
  queue.splice(i,1);return response({ackCount:1,retryCount:0});
}};
await assert.rejects(queueClient({...c,account:'0'.repeat(32)}).pull());
const q=queueClientFixture(c.fetcher);
// On demand, verify the real account pin with a fake HTTP endpoint and fixture token.
if(process.env.ARGOS_QUEUE_ACCOUNT_ID){
  const pinned=queueClient({...c, account:process.env.ARGOS_QUEUE_ACCOUNT_ID, fetcher:async()=>response({messages:[]})});
  assert.equal(await pinned.pull(),null);
  console.log('PASS real authority account pin (no network)');
}
assert.equal(await q.pull(),null);
const fixture=seal(a,{...p,id:'f'.repeat(64)}), rf=await requestEnvelope(fixture,pub(a));
assert.equal(await q.pushRequest(fixture),true);
const received=await q.pull();assert.deepEqual(received.envelope,fixture);
assert.equal((await requestEnvelope(received.envelope,pub(a))).requestDigest,rf.requestDigest);
assert.equal(await processRequest({...options,envelope:received.envelope,reply:q.reply}),true);
assert.equal(await processRequest({...options,envelope:received.envelope,reply:q.reply}),false);
assert.equal(await q.ack(received.lease),true);
const receipt=await q.pullReceipt(),advisory=receipt.envelope;
assert.equal((await receiptEnvelope(advisory,pub(b),rf)).decision,'verified');
assert.equal(await q.ackReceipt(receipt.lease),true);
assert.equal(await q.pullReceipt(),null);
assert.ok(calls.every(({u,o})=>u.startsWith('https://api.cloudflare.com/client/v4/accounts/'+c.account)&&o.redirect==='error'));
assert.deepEqual(calls.map(x=>x.action),['pull','push','pull','push','ack','pull','ack','pull']);
// A wrongly signed message is transportable, but not authorized or acknowledged by the verifier.
const forged=seal(a,{...JSON.parse(advisory.payload)});await q.reply(forged);
const wrong=await q.pullReceipt();await assert.rejects(receiptEnvelope(wrong.envelope,pub(b),rf));
assert.deepEqual(await q.pullReceipt(),wrong); // no implicit dequeue/ack on pull or rejection
const m=message(env), api=(result,extra)=>queueClientFixture(async()=>response(result,extra));
const badBodies=[m.body.replace(/.$/,'!'),' '+m.body,m.body.replace(/=+$/,'')+'===',
  Buffer.from([0xc3,0x28]).toString('base64'),Buffer.from('not JSON').toString('base64'),
  Buffer.from('{"payload":"bad","payload":'+JSON.stringify(env.payload)+',"signature":'+JSON.stringify(env.signature)+'}').toString('base64'),
  Buffer.from(JSON.stringify({...env,extra:true})).toString('base64'),Buffer.alloc(48001).toString('base64'),
  'AB==' // nonzero padding bits; canonical re-encoding must reject
];
for(const bad of [
  ...badBodies.map(body=>({...m,body})),
  {...m,body:env},{...m,metadata:{}},{...m,metadata:null},{...m,metadata:{'CF-Content-Type':'bytes'}},
  {...m,metadata:{'CF-Content-Type':'text'}},{...m,metadata:{'cf-content-type':'json'}},{...m,lease_id:''},
  {...m,lease_id:'bad\nlease'},{...m,lease_id:'x'.repeat(1025)}
]) await assert.rejects(api({messages:[bad]}).pull());
for(const result of [{},{messages:null},{messages:[m,m]}])await assert.rejects(api(result).pullReceipt());
for(const result of [{},{ackCount:0,retryCount:0},{ackCount:1,retryCount:1},{ackCount:1,retryCount:0,warnings:{lease:'expired'}}])await assert.rejects(api(result).ack('lease'));
await assert.rejects(api({ackCount:1,retryCount:0}).ackReceipt('bad\nlease'));
await assert.rejects(api({}, {errors:[{message:'failure'}]}).reply(advisory));
await assert.rejects(queueClientFixture(async()=>new Response('{}',{status:403})).pull());
await assert.rejects(queueClientFixture(async()=>new Response(JSON.stringify({success:false,result:{}}))).pushRequest(env));
await assert.rejects(queueClientFixture(async()=>new Response('x'.repeat(128001))).pull());
await assert.rejects(queueClientFixture(async()=>{throw Error('offline')}).pull());
await assert.rejects(q.reply({...env,payload:'x'.repeat(49000)}));
await assert.rejects(q.pushRequest({...env,extra:true}));
for(let i=0;i<96;i++)assert.equal(claimRequest(storage,{...r,id:i.toString(16).padStart(64,'0')}),true);assert.equal(claimRequest(storage,{...r,id:'d'.repeat(64)}),false);
db.close();rmSync(dir,{recursive:true});
console.log('PASS queues: signatures, expiry, audience, correlation, verify-only, 1/16 claim, persistence, unavailable verifier, lost response, daily cap, fixed host and account, API failure');
console.log('PASS HTTP adapter: symmetric push/pull/ack, strict RFC4648/metadata/UTF-8/size, signature verification before ack, invalid responses and ack warnings rejected');

// Real SQLite consume and two release signatures; receipt key is fixture-only.
const {schema}=await import('./store.mjs');
const {authorize}=await import('./verify.mjs');
const offline=generateKeyPairSync('ed25519'), attestor=generateKeyPairSync('ed25519'), request=generateKeyPairSync('ed25519'), receiptPair=generateKeyPairSync('ed25519');
const hash=x=>createHash('sha256').update(x).digest('hex');
const t0=Date.now();
const ctx={pr:171,headSha:'1eec13599c7cbd72aa43a0182a2b5961282b6dff',baseSha:'89a53996f85372548bfe98e6d086382cd7e4d60c',mergeSha:'4cf975f6bcf902f0aebc4b019fbe1b52f2a8abab',target:'github',artifact:'1'.repeat(64),environment:'production',action:'DEPLOY',targetVersionId:null};
const ci=[1,2].map(runId=>({runId,conclusion:'success',artifactSha256:String(runId).repeat(64)}));
const v={...ctx,scope:'mcp-excellence-predictive-intelligence',ci,schema:'voce-argos-release-v1',repository:'voceassociation/github',verdict:'PASS',anomalies:[],nonce:'a'.repeat(32),issuedAt:new Date(t0-1000).toISOString(),expiresAt:new Date(t0+120000).toISOString(),evidence:['https://github.com/voceassociation/github/pull/171']};
const verdict=seal(offline,v);
const trust=seal(attestor,{...ctx,ci,scope:v.scope,schema:'argos-trust-v1',fingerprint:hash(Buffer.from(pub(offline),'base64')),ledger:'d'.repeat(40),releaseDigest:hash(verdict.payload),checked:t0,until:t0+120000,enabled:true,epoch:1,revokedNonces:[]});
const req={schema:'argos-consume-request-v2',audience:'voce-argos-independent',id:'b'.repeat(64),issued:t0,expires:t0+100000,input:{...ctx,operation:'consume',verdict,trust}};
db=new DatabaseSync(':memory:');schema(sql);transportSchema(sql);
const replies=[];
const opts={envelope:seal(request,req),requestKey:pub(request),pin:pub(offline),attestor:pub(attestor),receiptKey:pub(receiptPair),receiptPrivate:receiptPair.privateKey.export({format:'der',type:'pkcs8'}).toString('base64'),consume:e=>processConsumeV2({envelope:e,requestKey:pub(request),pin:pub(offline),attestor:pub(attestor),storage,check:i=>authorize(storage,i,pub(offline),pub(attestor))}),reply:async e=>replies.push(e)};
await assert.rejects(nativeConsume({...opts,receiptKey:pub(offline)}));
await assert.rejects(nativeConsume({...opts,receiptPrivate:request.privateKey.export({format:'der',type:'pkcs8'}).toString('base64')}));
assert.equal(sql.exec('SELECT count(*) AS n FROM used').toArray()[0].n,0);
await assert.rejects(nativeConsume({...opts,envelope:seal(attestor,req)}));
assert.equal((await Promise.all(Array.from({length:16},()=>nativeConsume(opts)))).filter(Boolean).length,1);
assert.equal(replies.length,1);assert.equal(JSON.parse(replies[0].payload).decision,'consumed');
assert.ok(verify(null,Buffer.from(replies[0].payload),receiptPair.publicKey,Buffer.from(replies[0].signature,'base64url')));
assert.ok(!verify(null,Buffer.from(replies[0].payload),offline.publicKey,Buffer.from(replies[0].signature,'base64url')));
assert.equal(await nativeConsume(opts),false);
const retry={...req,id:'c'.repeat(64)};
assert.equal(await nativeConsume({...opts,envelope:seal(request,retry)}),true);
assert.equal(JSON.parse(replies[1].payload).decision,'denied');
await assert.rejects(nativeConsume({...opts,consume:async()=>({schema:'voce-argos-release-v1',verdict:'PASS'})}));
assert.equal(replies.length,2);assert.equal(sql.exec('SELECT count(*) AS n FROM used').toArray()[0].n,1);
db.close();
console.log('PASS native transport: distinct receiptPair key, mismatched key and forged request denied before consumption, 1/16 signed receiptPair, replay, non-release signing contract');
