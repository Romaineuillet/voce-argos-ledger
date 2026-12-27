import './sdk-scope.test.mjs';
import {DatabaseSync} from 'node:sqlite';
import {mkdtempSync,rmSync} from 'node:fs';
import {tmpdir} from 'node:os';
import assert from 'node:assert/strict';
import {schema,decide} from './store.mjs';
const dir=mkdtempSync(tmpdir()+'/argos-');
let db=new DatabaseSync(dir+'/state');
const sql={exec(q,...args){const rows=db.prepare(q).all(...args);return {toArray:()=>rows}}};
const storage={sql,transactionSync(fn){db.exec('BEGIN IMMEDIATE');try{const r=fn();db.exec('COMMIT');return r}catch(e){db.exec('ROLLBACK');throw e}}};
const req={operation:'consume',fingerprint:'a',ledger:'b',epoch:1,releaseDigest:'c',issued:5,expires:200,nonce:'a'.repeat(32)};
schema(sql);
assert.equal(decide(storage,req,10),false);
db.exec("INSERT INTO authority VALUES(1,1,1,300,1,'a','b','c')");
for(const change of [{expires:10},{epoch:0},{ledger:'bad'},{releaseDigest:'bad'},{issued:15},{fingerprint:'bad'}])assert.equal(decide(storage,{...req,...change},10),false);
db.prepare('INSERT INTO revoked VALUES(?)').run(req.nonce);
assert.equal(decide(storage,req,10),false);
req.nonce='b'.repeat(32);
assert.equal(decide(storage,{...req,operation:'verify'},10),true);
assert.equal(decide(storage,req,10),true);
db.close();db=new DatabaseSync(dir+'/state');schema(sql);
assert.equal(decide(storage,req,10),false);
assert.equal(decide(storage,{...req,nonce:'a'.repeat(32)},10),false);
db.close();rmSync(dir,{recursive:true});console.log('PASS SQLite adapter offline, reopen, revoked, stale, expiry, replay');

import {authorize,PIN} from './verify.mjs';
import {generateKeyPairSync,sign,createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
const hash=x=>createHash('sha256').update(x).digest('hex');
assert.equal(hash(Buffer.from(PIN,'base64')),'819deea2db70ddf58efa9e15b07b746299f2b1916c7c906dd4be6583800b783c');
const config=JSON.parse(readFileSync('wrangler.jsonc','utf8'));
assert.equal(config.name,'voce-argos-independent');
assert.equal(config.workers_dev,false);
assert.deepEqual(config.migrations,[{tag:'v1',new_sqlite_classes:['ReleaseStore']}]);
db=new DatabaseSync(':memory:');schema(sql);
const key=()=>generateKeyPairSync('ed25519');
const pub=k=>k.publicKey.export({format:'der',type:'spki'}).toString('base64');
function seal(k,obj){const payload=JSON.stringify(obj);return {payload,signature:sign(null,Buffer.from(payload),k.privateKey).toString('base64url')}}
const a=key(),b=key(),now=Date.now();
const ctx={pr:152,headSha:'a'.repeat(40),baseSha:'b'.repeat(40),mergeSha:'9'.repeat(40),environment:'production',action:'DEPLOY',targetVersionId:null};
const ci=[1,2].map(runId=>({runId,conclusion:'success',artifactSha256:String(runId).repeat(64)}));
const v={...ctx,target:'voce-agent-federation',artifact:ci[0].artifactSha256,scope:'durable-rotation-release',ci,schema:'voce-argos-release-v1',repository:'voceassociation/github',verdict:'PASS',anomalies:[],nonce:'c'.repeat(32),issuedAt:new Date(now-1000).toISOString(),expiresAt:new Date(now+60000).toISOString(),evidence:['https://github.com/voceassociation/github/pull/152']};
const verdict=seal(a,v);
const request={...ctx,operation:'consume',artifact:ci[0].artifactSha256,target:'voce-agent-federation',verdict};
const state={...ctx,artifact:request.artifact,target:'voce-agent-federation',ci,scope:v.scope,schema:'argos-trust-v1',fingerprint:hash(Buffer.from(pub(a),'base64')),ledger:'d'.repeat(40),releaseDigest:hash(verdict.payload),checked:now,until:now+60000,enabled:true,epoch:1,revokedNonces:[]};
const check=(s={},r={})=>authorize(storage,{...request,trust:seal(b,{...state,...s}),...r},pub(a),pub(b));
assert.equal(await check({until:now}),false);
assert.equal(await check({},{verdict:seal(b,v)}),false);
assert.equal(await check({},{headSha:'e'.repeat(40)}),false);
assert.equal(await check({},{operation:'verify'}),true);
assert.equal((await Promise.all(Array.from({length:16},()=>check()))).filter(Boolean).length,1);
assert.equal(await check({epoch:2,enabled:false}),false);
assert.equal(await check(),false);
assert.equal(await check({epoch:3},{operation:'verify'}),false);
assert.equal(sql.exec('SELECT count(*) AS n FROM retired').toArray()[0].n,1);
db.close();
console.log('PASS two independent signatures, artifact checks, epoch rollback, retirement, 1/16 consumed');

// Explicit fail-closed regression vectors, using ephemeral test keys only.
db=new DatabaseSync(':memory:');schema(sql);
const trust=seal(b,state);
const valid={...request,trust};
// Real signatures over deliberately ambiguous JSON must still be rejected.
const rawSeal=(k,payload)=>({payload,signature:sign(null,Buffer.from(payload),k.privateKey).toString('base64url')});
const duplicateVerdict=rawSeal(a,'{"verdict":"FAIL",'+verdict.payload.slice(1));
assert.equal(await authorize(storage,{...valid,verdict:duplicateVerdict,trust:seal(b,{...state,releaseDigest:hash(duplicateVerdict.payload)})},pub(a),pub(b)),false);
db.close();db=new DatabaseSync(':memory:');schema(sql);
const duplicateTrust=rawSeal(b,'{"enabled":false,'+trust.payload.slice(1));
assert.equal(await authorize(storage,{...valid,trust:duplicateTrust},pub(a),pub(b)),false);

assert.equal(config.preview_urls,false);
assert.equal(Object.hasOwn(config,'routes'),false);
assert.equal(await authorize(storage,valid,pub(a),undefined),false);
assert.equal(await authorize(storage,valid,pub(a),pub(a)),false);
for(const mutation of [
  {verdict:undefined},
  {trust:undefined},
  {verdict:{...verdict,signature:undefined}},
  {trust:{...trust,signature:undefined}},
  {verdict:{...verdict,payload:verdict.payload+' '}},
  {trust:seal(a,state)},
  {artifact:'f'.repeat(64)},
  {target:'github'},
  {pr:171},
  {baseSha:'e'.repeat(40)},
  {operation:'deploy'}
])assert.equal(await authorize(storage,{...valid,...mutation},pub(a),pub(b)),false);
assert.equal(await authorize(storage,{...valid,operation:'verify'},pub(a),pub(b)),true);
assert.equal(await authorize(storage,valid,pub(a),pub(b)),true);
assert.equal(await authorize(storage,valid,pub(a),pub(b)),false);
db.close();
console.log('PASS explicit fail-closed vectors: missing/invalid signatures, unavailable attestor, changed artifact, scope, PR, base, operation, replay; private configuration');

// PR 171: exact candidate, scoped target and artifact signed by BOTH roles.
db=new DatabaseSync(':memory:');schema(sql);
const c171={...ctx,pr:171,headSha:'1eec13599c7cbd72aa43a0182a2b5961282b6dff',baseSha:'89a53996f85372548bfe98e6d086382cd7e4d60c',mergeSha:'4cf975f6bcf902f0aebc4b019fbe1b52f2a8abab'};
const v171={...v,...c171,scope:'mcp-excellence-predictive-intelligence',target:'github',artifact:ci[0].artifactSha256,nonce:'d'.repeat(32),evidence:['https://github.com/voceassociation/github/pull/171']};
const check171=(vc={},tc={},rc={})=>{
  const sv=seal(a,{...v171,...vc});
  const st=seal(b,{...state,...c171,scope:v171.scope,target:v171.target,artifact:v171.artifact,releaseDigest:hash(sv.payload),...tc});
  return authorize(storage,{...c171,target:v171.target,artifact:v171.artifact,operation:'consume',verdict:sv,trust:st,...rc},pub(a),pub(b));
};
// Every test gets a fresh DB so a watermark conflict cannot mask scope failures.
const fresh=()=>{db.close();db=new DatabaseSync(':memory:');schema(sql)};
for(const [vc,tc,rc] of [
  [{headSha:'0f89de22c1e2cabbd96b746ee9c23d89d542aeee',baseSha:'d7a5be47cb9424c27e443e773205d1ead2e52e3c'},{headSha:'0f89de22c1e2cabbd96b746ee9c23d89d542aeee',baseSha:'d7a5be47cb9424c27e443e773205d1ead2e52e3c'},{headSha:'0f89de22c1e2cabbd96b746ee9c23d89d542aeee',baseSha:'d7a5be47cb9424c27e443e773205d1ead2e52e3c'}],
  [{scope:'durable-rotation-release'},{scope:'durable-rotation-release'},{}],
  [{headSha:'e'.repeat(40)},{headSha:'e'.repeat(40)},{headSha:'e'.repeat(40)}],
  [{baseSha:'e'.repeat(40)},{baseSha:'e'.repeat(40)},{baseSha:'e'.repeat(40)}],
  [{target:'voce-agent-federation'},{target:'voce-agent-federation'},{target:'voce-agent-federation'}],
  [{target:undefined},{},{}],
  [{artifact:undefined},{},{}],
  [{artifact:ci[1].artifactSha256},{},{}],
  [{},{artifact:ci[1].artifactSha256},{artifact:ci[1].artifactSha256}],
  [{mergeSha:'e'.repeat(40)},{},{}],
  [{mergeSha:'e'.repeat(40)},{mergeSha:'e'.repeat(40)},{mergeSha:'e'.repeat(40)}],
  [{},{mergeSha:'e'.repeat(40)},{}],
  [{},{},{mergeSha:'e'.repeat(40)}],
  [{action:'ROLLBACK'},{action:'ROLLBACK'},{action:'ROLLBACK'}],
  [{environment:'preview'},{environment:'preview'},{environment:'preview'}],
  [{targetVersionId:'version'},{targetVersionId:'version'},{targetVersionId:'version'}],
  [{action:undefined},{},{}],
  [{},{},{pr:152}],
  [{},{},{operation:'rollback'}],
  [{},{},{trust:undefined}],
  [{},{},{verdict:undefined}]
]){fresh();assert.equal(await check171(vc,tc,rc),false)}
fresh();
assert.equal(await check171({}, {}, {operation:'verify'}),true);
assert.equal((await Promise.all(Array.from({length:16},()=>check171()))).filter(Boolean).length,1);
assert.equal(await check171(),false);
db.close();
console.log('PASS PR171 exact SHA, target and dual-signed artifact; negative scope, target, SHA, operation, missing proofs and replay');

// Run isolated transport regressions in the existing mandatory CI.
await import('./queue-test.mjs');
