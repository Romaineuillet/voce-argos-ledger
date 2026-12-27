// REVIEW-ONLY scope-binding candidate. Not an ARGOS verdict or signer.
// Integrate only after independent policy review. The protected pin must come
// from independently reviewed immutable configuration, NEVER from request input.
const CANDIDATES = Object.freeze({
  155: Object.freeze({scope:"sdk-pypi-release",target:"pypi:voce-quantum:0.2.0",headSha:"a8b7408078f8dce32a52880bb17f01aee8ea442d",baseSha:"d06ba5a808ffe0f760d8cdfe090408751a8ad2c9",artifact:"bf36f824c669cd598ee4754f6975a77392ec968d1065fedff91af8b9be6073fb",runId:52013978452,artifactId:17937259909,expiresAt:"2027-03-26T21:52:01Z",distributionCount:2}),
  178: Object.freeze({scope:"sdk-npm-release",target:"npm:voce-quantum-sdk:0.1.1",headSha:"a68fd45505ed0f2c667c473119d2e4a86de1ac68",baseSha:"4cf975f6bcf902f0aebc4b019fbe1b52f2a8abab",artifact:"30c4ee5f2c58a5212d5c07ba5d268b046c77abf13f77703ee3773ba54f8909a2",runId:51991402644,artifactId:17928383807,expiresAt:"2027-01-02T18:41:19Z",distributionCount:1})
});
const hex=(x,n)=>typeof x==="string"&&x.length===n&&/^[a-f0-9]+$/.test(x);
const common=["repository","pr","scope","target","headSha","baseSha","mergeSha","artifact","runId","artifactId","environment","action","targetVersionId"];
function validDistribution(d,p){
  if(!Array.isArray(d)||d.length!==p.distributionCount)return false;
  if(!d.every(x=>x&&Object.keys(x).sort().join(",")==="name,sha256"&&typeof x.name==="string"&&/^[A-Za-z0-9_.-]+$/.test(x.name)&&hex(x.sha256,64)))return false;
  if(new Set(d.map(x=>x.name)).size!==d.length)return false;
  if(p.scope==="sdk-npm-release")return d[0].name==="voce-quantum-sdk-0.1.1.tgz"&&d[0].sha256==="41ab9fe8ffb57b548b9016e351909023dbbd6297b0ef9532eafd64f31490103a";
  return d.some(x=>/^voce_quantum-0\.2\.0-.*\.whl$/.test(x.name))&&d.some(x=>/^voce[-_]quantum-0\.2\.0\.tar\.gz$/.test(x.name));
}
// This predicate is only one prerequisite. A true result is NOT authorization.
// Caller must already have independently verified both envelopes and actual bytes,
// then retain all existing revocation, CI, freshness, nonce and protected consumer gates.
export function sdkScopeMatches(verdict,trust,measured,pin,now=Date.now()){
  try{
    if(!pin||!verdict||!trust||!measured||!Number.isSafeInteger(now))return false;
    let p=CANDIDATES[pin.pr];
    if(!p||!Number.isSafeInteger(pin.pr)||now>=Date.parse(p.expiresAt))return false;
    if(pin.repository!=="voceassociation/github"||pin.environment!=="production"||pin.action!=="DEPLOY"||pin.targetVersionId!==null||!hex(pin.mergeSha,40))return false;
    if(!["scope","target","headSha","baseSha","artifact","runId","artifactId"].every(k=>pin[k]===p[k]))return false;
    if(!validDistribution(pin.distributions,p))return false;
    return [verdict,trust,measured].every(o=>common.every(k=>Object.hasOwn(o,k)&&o[k]===pin[k])&&validDistribution(o.distributions,p)&&JSON.stringify(o.distributions)===JSON.stringify(pin.distributions));
  }catch{return false}
}

// Empty until the independent custodian reviews actual merge and distribution evidence.
// No runtime parameter or caller-controlled configuration can enable these scopes.
export const SDK_RELEASE_PINS=Object.freeze({155:null,178:null});
