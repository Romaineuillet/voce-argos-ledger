# SIGNING POLICY — VOCE ARGOS Release Verdict Signing

**Status: NOT PROVISIONED**

> **WARNING:** This policy document is a protocol specification only.
> No signing infrastructure is currently provisioned.
> No PASS verdict has been issued. No key pair exists in this repository.

---

## 1. Key Generation and Custody

- The **ARGOS human custodian** must generate an **Ed25519** key pair **offline** (air-gapped machine, never on a network-connected host).
- The **private key** must be retained **exclusively** by the ARGOS human custodian.
- The private key must never be committed, stored, or transmitted through any automated system, CI runner, or version control system.
- Key rotation requires physical custody transfer with documented chain of custody.

## 2. Public Key Publication

- Publish **only** the **SPKI PEM** (Subject Public Key Info) public key.
- Publish the **fingerprint** (SHA-256 hash of the SPKI DER encoding) alongside the public key for independent verification.
- The public key file must be committed to this repository and referenced by fingerprint in all verdict artifacts.
- No private key material, seed, or encrypted keystore may ever be published.

## 3. Verifier Contract

### 3.1 Envelope

The signed envelope is a JSON object with exactly two fields:

| Field | Type | Description |
|-------|------|-------------|
| `payload` | string | The exact UTF-8 JSON bytes to be verified. The signer signs these bytes directly. |
| `signature` | string | Ed25519 signature over the payload bytes, encoded as **unpadded base64url** (RFC 4648 §5, no padding). |

### 3.2 Payload Schema

The payload JSON must conform to the following schema:

| Field | Type | Constraint |
|-------|------|------------|
| `schema` | string | Must be exactly `"voce-argos-release-v1"`. |
| `repository` | string | Must be exactly `"voceassociation/github"`. |
| `pr` | integer | The **pull request number** (e.g. `152`). This is the PR number, **NOT** a user ID. |
| `headSha` | string | Exactly **40 lowercase hex** characters — the commit SHA being attested. |
| `baseSha` | string | Exactly **40 lowercase hex** characters — the base commit SHA. |
| `scope` | string | Must be exactly `"durable-rotation-release"`. |
| `verdict` | string | `"PASS"` **only** when authorizing release; any other value indicates non-authorization. |
| `anomalies` | array | Must be an **empty array** `[]`. |
| `ci` | array | Array of **distinct** objects `{runId, conclusion, artifactSha256}` where `conclusion` is `"success"` and `artifactSha256` is **64 lowercase hex** characters. Must match **independently computed expected CI evidence exactly**. |
| `evidence` | array | **Nonempty** array of GitHub HTTPS URLs. |
| `nonce` | string | **32–64 lowercase hex** characters (cryptographically random). |
| `issuedAt` | string | UTC ISO 8601 timestamp. |
| `expiresAt` | string | UTC ISO 8601 timestamp; **maximum validity 24 hours** from `issuedAt`. |

> **Important:** `public_key_fingerprint` and `revocation_status` are **NOT** fields in the payload. They are obtained from the **protected trust configuration** at verification time, not self-attested by the signer.

## 4. Verdict Artifact Storage

- Verdicts must be stored as **immutable commit URLs** at the path:
  ```
  verdicts/152/{headSha}.json
  ```
  where `152` is the **pull request number** (NOT a user ID) and `{headSha}` is the 40-character lowercase hex commit SHA.
- The verdict file must be committed to an **independently pinned immutable ledger commit**.
- Once committed, verdict files must never be force-pushed over or amended. Corrections require a new commit with an updated verdict and revocation of the prior verdict.

## 5. Independent CI Evidence

- Each verdict payload must include **independent CI evidence** — an array of distinct objects `{runId, conclusion, artifactSha256}` where `conclusion` is `"success"` and `artifactSha256` is a 64-character lowercase hex SHA-256 digest.
- These must match **independently computed expected CI evidence exactly**.
- The `evidence` field must contain **nonempty GitHub HTTPS URLs**.
- The signing custodian must not have access to or control over the CI evidence generation pipeline.

## 6. Nonce and Replay Prevention

- Every verdict payload must include a unique `nonce` (32–64 lowercase hex characters, cryptographically random).
- **Nonce consumption must be implemented by the protected runner.** This is **not currently implemented** and must not be claimed as already working.
- Nonces must be recorded by the protected runner to prevent replay attacks.
- A verdict with a previously consumed nonce is invalid.

## 7. Validity Period

- Every verdict has a **maximum validity period of 24 hours** from `issuedAt`.
- The `expiresAt` field must be set to no more than 24 hours after `issuedAt`.
- Verdicts past their expiry must be rejected by any consumer.

## 8. Revocation

- The signing custodian must publish a **revocation** record if a private key is compromised or rotated.
- Revocation must be committed as a new verdict with `verdict: "REVOKED"` referencing the revoked key fingerprint.
- All prior verdicts signed with a revoked key must be considered invalid immediately upon revocation.
- Revocation records must themselves be signed with a current valid key.
- Current revocation state is determined from the **protected trust configuration**, not from the self-attested payload.

## 9. Production Authorization

- **No production authorization** may be granted absent:
  - A **protected runner** (CI runner with hardware-backed attestation or equivalent isolation).
  - A **mandatory check** configured in the repository's branch protection rules.
- Production deployment pipelines must verify:
  1. The verdict signature is valid against the published public key from **protected trust configuration**.
  2. The verdict has not expired.
  3. The nonce has not been previously consumed by the **protected runner**.
  4. The key has not been revoked (per **protected trust configuration**).
  5. The CI evidence matches **independently computed expected evidence exactly**.

## 10. Current Status

> **NOT PROVISIONED**
>
> - No Ed25519 key pair has been generated for this repository.
> - No public key has been published.
> - No verdict has been signed.
> - No PASS verdict exists.
> - No protected runner is configured.
> - No mandatory check is enforced.
> - Nonce consumption is **not yet implemented** (must be implemented by the protected runner).
> - This document is a protocol specification for future implementation.

---

*This document is committed as part of the VOCE ARGOS governance framework. It contains no secrets, no private keys, and no production authorization.*


## 11. Proposed release-specific amendment (pending independent approval)

This amendment does not issue a PASS verdict. The existing published offline custodian public key remains pinned (SHA-256 SPKI DER fingerprint: 819deea2db70ddf58efa9e15b07b746299f2b1916c7c906dd4be6583800b783c). Its private-key custody and the independent online attestor identity have not been verified. The historical NOT PROVISIONED statements above do not describe the existence of this public key or the candidate SQLite implementation; operational provisioning remains NOT VERIFIED.

- PR 152 retains exactly the existing durable-rotation-release scope for voce-agent-federation.
- PR 171 may be evaluated only under mcp-excellence-predictive-intelligence for the web Worker github, head 1eec13599c7cbd72aa43a0182a2b5961282b6dff, base 89a53996f85372548bfe98e6d086382cd7e4d60c, merge 4cf975f6bcf902f0aebc4b019fbe1b52f2a8abab. Any new head, base or merge requires a reviewed policy update. No clinical, patient data, provider activation, federation or compute deployment, or rollback is implied by this scope.
- For PRs 152 and 171, pending independent approval of this amended contract, both signed envelopes and the protected publisher input must match headSha, baseSha, mergeSha (40 lowercase hex), target, artifact (64 lowercase hex SHA-256), environment (production), action (DEPLOY), and targetVersionId (null). Payloads must use the exact compact JSON serialization accepted by the verifier; ambiguous or duplicate fields are rejected. Existing PR 152 target restrictions remain intact; its publisher must also be checked against the amended contract before deployment. Store verdicts under verdicts/171/{headSha}.json in an independently pinned immutable ledger commit. A pending candidate is not evidence of integration or readiness.
- The separately approved independent online attestor signs argos-trust-v1, verifies the exact current PR refs and full diff, immutable ledger commit, CI artifacts and digest, revocations, epoch and freshness independently. Never sign a caller-provided digest blindly. Its distinct Ed25519 SPKI must be approved out of band before configuration. No private signing material belongs in the Worker or GitHub.
- Authorization is consume-once; verify is non-consuming and is not permission to deploy. No production release is allowed until a protected independent caller checks the actual artifact, consumes a valid authorization and controls the sole deployment credential. Rollback requires a separate policy and authorization; otherwise deny. ARGOS HOLD remains in force.

## 12. Transport-only receipt exception (owner authorized, pending independent review)
The private Worker may hold a separate transport-only Ed25519 key as a secret for the native Queue handler, pinned by its distinct public SPKI. It signs only the correlated argos-consume-receipt-v2 result returned by the private ReleaseStore RPC, never a verdict or trust document. The publisher independently checks both release signatures and the exact signed receipt before activation. Release signing keys remain outside Cloudflare and GitHub. Any ambiguity, expiry, reuse, signing failure or loss of receipt fails closed.
