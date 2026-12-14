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

## 3. Payload Signing Protocol

- The exact **JSON payload bytes** (canonicalized, UTF-8 encoded, no trailing whitespace) must be signed with **Ed25519**.
- The signature encoding must be **base64url** (RFC 4648 §5, no padding).
- The payload must include the following mandatory fields:

| Field | Description |
|-------|-------------|
| `verdict` | The verdict string (e.g. `PASS`, `FAIL`, `NOT PROVISIONED`) |
| `repository` | Full repository slug (`Romaineuillet/voce-argos-ledger`) |
| `headSha` | The exact commit SHA being attested |
| `timestamp` | ISO 8601 UTC timestamp of signing |
| `expiry` | ISO 8601 UTC timestamp; **maximum 24 hours** from `timestamp` |
| `nonce` | Unique random value (≥ 128 bits entropy) for replay prevention |
| `ci_evidence_digests` | Array of independent CI evidence digests (SHA-256) |
| `public_key_fingerprint` | Fingerprint of the signing public key |
| `revocation_status` | Current revocation state of the signing key |

## 4. Verdict Artifact Storage

- Verdicts must be stored as **immutable commit URLs** at the path:
  ```
  verdicts/152/{headSha}.json
  ```
 where `152` is the repository owner's user ID and `headSha` is the full commit SHA.
- Once committed, verdict files must never be force-pushed over or amended. Corrections require a new commit with an updated verdict and revocation of the prior verdict.

## 5. Independent CI Evidence

- Each verdict payload must include **independent CI evidence digests** — SHA-256 hashes of the CI job output artifacts, computed independently of the signing process.
- These digests must be verifiable against the CI provider's own artifact store.
- The signing custodian must not have access to or control over the CI evidence generation pipeline.

## 6. Nonce and Replay Prevention

- Every verdict payload must include a unique `nonce` (cryptographically random, ≥ 128 bits).
- Nonces must be recorded in the verdict file to prevent replay attacks.
- A verdict with a previously used nonce is invalid.

## 7. Validity Period

- Every verdict has a **maximum validity period of 24 hours** from the signing timestamp.
- The `expiry` field must be set to no more than 24 hours after `timestamp`.
- Verdicts past their expiry must be rejected by any consumer.

## 8. Revocation

- The signing custodian must publish a **revocation** record if a private key is compromised or rotated.
- Revocation must be committed as a new verdict with `verdict: "REVOKED"` referencing the revoked key fingerprint.
- All prior verdicts signed with a revoked key must be considered invalid immediately upon revocation.
- Revocation records must themselves be signed with a current valid key.

## 9. Production Authorization

- **No production authorization** may be granted absent:
  - A **protected runner** (CI runner with hardware-backed attestation or equivalent isolation).
  - A **mandatory check** configured in the repository's branch protection rules.
- Production deployment pipelines must verify:
  1. The verdict signature is valid against the published public key.
  2. The verdict has not expired.
  3. The nonce has not been previously used.
  4. The key has not been revoked.
  5. The CI evidence digests match independent verification.

## 10. Current Status

> **NOT PROVISIONED**
>
> - No Ed25519 key pair has been generated for this repository.
> - No public key has been published.
> - No verdict has been signed.
> - No PASS verdict exists.
> - No protected runner is configured.
> - No mandatory check is enforced.
> - This document is a protocol specification for future implementation.

---

*This document is committed as part of the VOCE ARGOS governance framework. It contains no secrets, no private keys, and no production authorization.*
