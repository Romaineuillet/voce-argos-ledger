# ARGOS governance and separation of duties

Status: PROPOSED; ARGOS HOLD. This policy supplements SIGNING-POLICY.md. It neither relaxes cryptographic controls nor authorizes a release.

## Authority and roles

Giovanni retains strategic authority, final policy decisions, custody delegation, and approval of exceptional administrative actions. ARGOS is a separate technical and cryptographic control function, not a claim of external human independence.

| Role | Allowed | Prohibited |
|---|---|---|
| Strategic authority | Ratify policy, appoint and revoke delegations, authorize commissioning and incident response | Treat administrative override as ARGOS PASS or impersonate a reviewer |
| Development agent | Propose review-branch changes, run isolated CI, fix findings | Self-approve, alter protected trust or rules, access release keys or production credentials |
| Review agent | Read immutable candidate and CI, reproduce tests, issue findings | Modify candidate during review, approve own contributions, control deployment or keys |
| Offline custodian | Guard existing private Ed25519 key offline; sign only exact independently checked evidence | Export private key or blindly sign a supplied digest |
| Online attestor | Independently verify ledger, SHA, scope, artifacts, CI, revocation and freshness; sign trust with distinct key | Hold offline key or deployment rights, alter policy or blindly attest |
| ARGOS verifier | Verify both signatures, expiry, revocation and atomic single consumption | Sign approvals, deploy, expose public HTTP or authorize on uncertainty |
| Protected publisher | Deploy approved bytes only after durable consumption; record outcome | Mint approvals, bypass ARGOS, reuse consumed permission or trust a queue receipt alone |
| Separately controlled administrator | Apply approved IAM/ruleset and recovery changes, record and verify impact | Give ordinary agents broad admin rights or silently weaken HOLD |

One person may retain ultimate ownership: this is a trust assumption, not external independence. Separate role identities, credentials, execution contexts and attributable evidence are mandatory. A review under the shared/delegated vocegiovanni login alone is not adequate evidence. Ordinary agents must not receive unrestricted owner credentials. Use individually scoped revocable GitHub Apps or equivalent identities where supported; otherwise HOLD until separation is enforceable. Record changes to rules, bypass lists, approval dismissal, trust, external deploy integrations and privileges.

## Contradictory review

Record candidate head/base SHA, artifact SHA-256, scope, operation (DEPLOY or ROLLBACK), CI run IDs, reviewer identity/role, model/provider/version if applicable, isolated review context, findings, reproduction and disposition. Reviewers must not have contributed to the candidate or share its development credentials. Granite, Qwen, Kimi, Z.ai and distinct internal review agents may provide functional challenge when authorized and free, but not external human assurance or cryptographic approval. Do not disclose protected code or credentials to unauthorized providers. Mark unavailable runs NOT RUN. Critical findings remain HOLD until reproduced, fixed and rechecked. Every material change requires reviewed SHA repinning and relevant CI rerun. CI is not a verdict.

## Cryptographic and publication controls

Preserve the existing offline public key; confirm custody and proof of possession without transferring private material. Provision a distinct attestor only after verifying identity and public Ed25519 SPKI fingerprint out of band. Rotation and revocation require approved protected configuration and revalidation; attestor rotation is not automatically implemented. Retire compromised keys, reject stale epochs and replay. No signing in the Worker or review agents. No replacement of the existing offline key without explicit authorization.

HOLD until dual signatures, immutable evidence, atomic consumption, runtime persistence, authenticated transport, publication-path inventory, protected publisher credentials and negative tests are demonstrated. Queue receipts are advisory until consumption. Uncertain delivery or deployment failure never permits replay. Rollback requires a fresh distinct authorization tied to exact previous artifact/version. Exceptional administrative recovery may restore controls without issuing a PASS or publishing unapproved code: preserve logs, halt normal publication, document reason and rights, restore controls, obtain fresh authorization and verify. No undocumented emergency bypass.

## Commissioning and audit

Record strategic approval, policy version, candidate/ledger SHA, role/delegation, revocation, permissions before/after, CI logs, Worker version/tag, signed verdict, consumption result and exceptions in protected append-only evidence. Never log keys or tokens. Verify free quotas and no additional spend. Confirm account and route isolation. Test manual, automated, external and rollback paths and existing services before resuming release. Ultimate account owners/platform administrators remain privileged trust roots; absolute non-bypassability against them is not claimed. Non-bypassability by ordinary operators requires enforceable IAM and experimental evidence.

Technical commissioning and internal functional review can continue without recruitment or an external human auditor. External independent audit is a separate assurance level: NOT VERIFIED. Real authorized custodians and strategic approvals remain required. No production release or PR #171 merge until validated.

## Transport-only amendment (owner authorized; independent review required)
The existing private ARGOS Worker may sign only correlated v2 consume receipts derived directly from its private ReleaseStore invocation. A separate Ed25519 transport receipt key, independently provisioned as a non-exportable runtime CryptoKey imported from an independent Worker secret, must differ from the offline custodian, online attestor and transport request identities. Neither release signing key may enter the Worker. No generic signing RPC, no public ingress, no signing of caller-supplied receipt payloads, no production authorization from a transport receipt alone. The exception is restricted to this transport function; all other signing prohibitions remain. Both Queues reside in the separate ARGOS account. Any Queue-only credential covers that account's Queues, never VOCE or Worker administration. No unrelated queue may be added while the credential is valid. The owner controls receipt key provisioning/rotation; independent review and live negative tests are required before activation.
