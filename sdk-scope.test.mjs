import assert from 'node:assert/strict';
import {test} from 'node:test';
import {sdkScopeMatches,SDK_RELEASE_PINS} from './sdk-scope.mjs';
const now=Date.parse('2026-12-27T13:00:00Z');
// Synthetic merge and Python distribution digests are NOT deployment evidence.
const p={repository:'voceassociation/github',pr:178,scope:'sdk-npm-release',target:'npm:voce-quantum-sdk:0.1.1',headSha:'a68fd45505ed0f2c667c473119d2e4a86de1ac68',baseSha:'4cf975f6bcf902f0aebc4b019fbe1b52f2a8abab',mergeSha:'a'.repeat(40),artifact:'30c4ee5f2c58a5212d5c07ba5d268b046c77abf13f77703ee3773ba54f8909a2',runId:51991402644,artifactId:17928383807,environment:'production',action:'DEPLOY',targetVersionId:null,distributions:[{name:'voce-quantum-sdk-0.1.1.tgz',sha256:'41ab9fe8ffb57b548b9016e351909023dbbd6297b0ef9532eafd64f31490103a'}]};
const q={...p,pr:155,scope:'sdk-pypi-release',target:'pypi:voce-quantum:0.2.0',headSha:'a8b7408078f8dce32a52880bb17f01aee8ea442d',baseSha:'d06ba5a808ffe0f760d8cdfe090408751a8ad2c9',artifact:'bf36f824c669cd598ee4754f6975a77392ec968d1065fedff91af8b9be6073fb',runId:52013978452,artifactId:17937259909,distributions:[{name:'voce_quantum-0.2.0-py3-none-any.whl',sha256:'b'.repeat(64)},{name:'voce_quantum-0.2.0.tar.gz',sha256:'c'.repeat(64)}]};
const c=(v,t,m,pin,time=now)=>sdkScopeMatches(v,t,m,pin,time);
test('synthetic exact bindings are recognized',()=>{assert.equal(c(p,p,p,p),true);assert.equal(c(q,q,q,q),true)});
test('production pins remain disabled',()=>{assert.equal(c(p,p,p,SDK_RELEASE_PINS[178]),false);assert.equal(c(q,q,q,SDK_RELEASE_PINS[155]),false)});
test('missing merge pin',()=>assert.equal(c(p,p,p,{...p,mergeSha:null}),false));
test('modified archive',()=>assert.equal(c(p,p,{...p,artifact:'0'.repeat(64)},p),false));
test('wrong target',()=>assert.equal(c(p,{...p,target:'npm:other:0.1.1'},p,p),false));
test('expired artifact',()=>assert.equal(c(p,p,p,p,Date.parse('2027-01-03T00:00:00Z')),false));
test('unapproved npm digest',()=>assert.equal(c(p,p,{...p,distributions:[{...p.distributions[0],sha256:'d'.repeat(64)}]},p),false));
test('unapproved PyPI digest',()=>assert.equal(c(q,q,{...q,distributions:[{...q.distributions[0],sha256:'e'.repeat(64)},q.distributions[1]]},q),false));
test('mismatched run and rollback are denied',()=>{assert.equal(c(p,p,{...p,runId:1},p),false);assert.equal(c(p,p,{...p,action:'ROLLBACK'},p),false)});
