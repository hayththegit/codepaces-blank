# Development Engineer — Permission Engine Lab

A local Node.js prototype for evaluating authorization decisions and exercising a guarded execution service.

## Runtime

- Node.js 22.13+ (the test environment currently uses Node.js 24.22.2).
- Built-in `node:sqlite`; no third-party runtime dependencies.
- Run the suite with `npm test`.

## Authorization service

`AuthorizationService` requires all security-sensitive dependencies explicitly:

- `db`: a SQLite `DatabaseSync` connection. Use a durable file path outside ephemeral test runs. The service sets a connection-local `busy_timeout` of 5 seconds by default (`busyTimeoutMs` can be set from 0 to 60,000 ms) before initializing its schema, so concurrent service startup and short write-lock contention can wait rather than fail immediately.
- `policy`: repository and branch allowlists loaded from trusted server configuration.
- `verifyPrincipal(token)`: an application-owned authentication adapter that validates the credential with the actual identity provider and returns `{ id }` only after successful verification.
- `authorizeApprover(approver, principal, target)`: an application-owned policy that confirms the independently authenticated approver has authority for this exact operation.
- `actionHandlers`: a trusted, server-owned registry keyed by operation. Do not populate this from request data.
- `signingKey`: a secret of at least 32 bytes supplied by a secret manager or protected server environment. Never commit it or expose it to clients. The service retains the signing and derived audit keys in private class fields; they are not exposed as instance properties.

A request passed to `execute()` contains `requestId`, `principalToken`, `resource: { repository, branch }`, `operation`, and a JSON action payload. Writes additionally require the approval token returned by `issueApproval()`.

Action payload normalization is bounded before asynchronous identity verification: at most 65,536 serialized characters, 64 levels of nesting, 10,000 values, and 2,048 own enumerable keys per object. Only plain JSON objects, dense arrays, strings, booleans, null, and finite numbers are accepted; circular references, class instances, Proxy objects, Date/Map/Set values, symbol properties, accessors, sparse arrays, extra array properties, and non-finite numbers are rejected without invoking getters. An HTTP/API host must still enforce its own request-body size limit before parsing or constructing the object; this library bound limits subsequent traversal and serialization work.

Resource input is snapshotted before asynchronous identity verification and must be a plain object containing exactly two enumerable data properties: repository and branch. Arrays, class instances, Proxy objects, accessor-backed resources, symbol keys, and additional fields are rejected before identity-provider work.
Execution request envelopes, approval input envelopes, approval-bound requests, and external audit checkpoints are also snapshotted as plain records before their fields are read. Proxy objects, accessors, symbols, class instances, missing required fields, and unsupported extra fields are rejected without invoking getters or Proxy traps.
The service expects ordinary objects created from a trusted JSON parser. Do not pass arbitrary in-process objects from untrusted code; the HTTP host must enforce body-size limits and parse JSON before invoking this library.

Other untrusted string fields are bounded before expensive processing: request IDs (128 characters), principal/approver tokens (8,192), approval tokens (4,096), repository names (255), branch names (1,024), operation names (64), and approval expiry strings (64). Request IDs are unique in the execution store after an authorized execution starts; rejected pre-authorization attempts may share a caller-supplied ID, so audit event IDs and principal IDs remain the authoritative identifiers for individual attempts. Generate request IDs as unpredictable values in a trusted caller rather than accepting user-selected identifiers. Invalid oversized request IDs are not copied into the audit log.
Trusted principal identifiers returned by the identity verifier are limited to 255 characters before they enter request bindings or audit records.

Approvals are signed, bound to the principal, request ID, repository, branch, operation and exact action payload, expire within 24 hours, and are consumed once inside a SQLite write transaction. A request ID is recorded once an execution is authorized and started, preventing a fresh approval from replaying the same execution. The service calls only the preconfigured operation handler; it does not accept an arbitrary per-request callback.
The service instance is frozen after initialization. Its database connection, allowlists, identity verifier, approver policy, handler registry, signing key, and internal transaction/audit helpers are held in private class fields/methods and are not exposed as public instance properties. The application must still keep the original database handle and trusted dependencies inside the server trust boundary; do not share those constructor inputs with untrusted code.

Audit events persist in SQLite. Each event is authenticated with an HMAC-derived audit key and chained to the previous event. `verifyAuditChain()` checks each HMAC, the previous-event link, and a contiguous sequence beginning at 1. `getAuditCheckpoint()` exports the latest sequence, timestamp and event hash. A trusted operator may store that tuple in an independent append-only system and later pass the retrieved tuple to `verifyAuditChain(checkpoint)`; this detects truncation at or before the anchored sequence. The prototype does not itself write to an external anchor, so suffixes created after the latest checkpoint remain unprotected. Neither method can detect rollback to an older complete snapshot unless the external checkpoint is retained independently.
The same signing key must be retained to verify existing audit events and outstanding approvals. This prototype has no key-rotation/key-version mechanism; rotating the key without a migration plan makes prior HMACs unverifiable and invalidates outstanding approval tokens.

## GitHub read-only adapter

Commit metadata is returned only after the adapter resolves the allowlisted branch to a full commit SHA, compares the requested commit against that immutable SHA, and re-reads the branch to confirm that its head did not change during verification. The compare response base SHA, status, and ahead/behind counters are validated. The returned branchHeadSha records the stable branch head checked, while requestedBranch records the requested branch name. This requires four GET requests: commit metadata, branch head before comparison, compare, and branch head after comparison. The result remains dependent on the trusted GET transport and is not an independent host attestation.

## Legacy compatibility API

`evaluateAuthorization()` and `guardedExecute()` remain exported for backward compatibility only. They trust caller-supplied identity assertions and policy data; `guardedExecute()` also invokes an arbitrary caller-supplied callback. **Do not use either function as a security enforcement boundary.** New integrations should use `AuthorizationService` with trusted server-side identity and approver adapters, trusted action handlers, explicit allowlists, and durable audit storage.

## Security boundaries and limitations

This is a library prototype, not a complete host enforcement layer.

- Authentication is only as trustworthy as the injected `verifyPrincipal` adapter. The lab does not integrate an identity provider.
- Approval authority is only as trustworthy as the injected `authorizeApprover` policy. Its decision is bound to a request snapshot captured before asynchronous identity/policy checks; adapter exceptions are normalized. The lab does not implement organizational roles or identity-provider groups.
- The action handler registry is a trusted boundary. Each handler must enforce its own resource-level scope (for example, paths within a repository), validate its action schema, and avoid side effects outside the approved target.
- SQLite provides local transactional single-use consumption. Multi-host deployments need a shared transactional database with correctly configured locking and backup/recovery.
- The audit HMAC chain detects unauthorized record edits and gaps in the middle of the chain when the signing key remains protected. Because there is no external trusted checkpoint, it cannot detect truncation of the newest suffix, deletion of the entire database, rollback to an older database snapshot, or compromise of the signing key. Export/anchor checkpoints to a separately controlled system for stronger tamper evidence.
- If a handler completes but the completion audit write fails, the result explicitly reports `executed: true` and `auditRecorded: false`. Do not blindly retry that operation.
- If a handler throws, its external outcome is unknown: it may have failed before any effect or after a partial/completed effect. The service leaves the execution row STARTED, appends an EXECUTION_IN_DOUBT audit event when possible, and returns executed: null with outcome: IN_DOUBT. The request ID remains reserved and the row stays in listUnresolvedExecutions(). Reconcile the provider before any new attempt; never retry automatically. If the in-doubt audit write also fails, the STARTED row remains unresolved without that event.
- The GitHub adapter is a local metadata-only prototype with an injected GET transport; no live GitHub client, external identity provider, production sandbox, host-tool interception, permission revocation, deployment, or production integration is included.

## Crash and in-doubt recovery

The service commits an execution row with status `STARTED` before invoking its trusted handler. If the process stops, the handler remains unresolved, a handler throws, or the completion audit cannot be persisted, that row can remain `STARTED`. Treat it as **IN_DOUBT**: it does not prove that the external action did not happen, and it is not safe to retry automatically. A caught handler error is recorded as EXECUTION_IN_DOUBT when audit persistence succeeds; it is not recorded as FAILED because a partial external effect cannot be ruled out. The legacy FAILED status remains readable for older records. Trusted server operators can inspect `getExecutionStatus(requestId)` and `listUnresolvedExecutions(limit)`; keep these diagnostics server-side and do not expose the unfiltered list to untrusted clients.

### Required downstream reconciliation contract

1. Pass the immutable `requestId` to the downstream provider as its idempotency key whenever the provider supports one. Do not generate a different key on an automatic retry.
2. Persist the downstream operation reference and request ID in a trusted operational record before reporting completion where the provider workflow permits it.
3. When a row is `STARTED`, query the downstream provider by its idempotency key or operation reference. Never infer success or failure from the local status alone.
4. If the provider confirms completion, preserve the evidence and leave the local row `STARTED` until a separately audited reconciliation mechanism exists. This prototype has no supported status-override API; do not edit SQLite rows manually.
5. If the provider confirms that no side effect occurred, record that evidence. A new approved attempt must use a new globally unique request ID; do not reuse the old ID.
6. If the provider cannot establish the outcome, leave the row unresolved and escalate for human review. Do not retry automatically.

If the provider has no idempotency or status-query mechanism, safe automated recovery is not available. The library deliberately provides no automatic replay or status override.

Use verifyExecutionConsistency() alongside verifyAuditChain(): the former checks that each execution has one matching ALLOW event, a status-appropriate outcome event (or no outcome event while STARTED), permits one EXECUTION_IN_DOUBT marker for an unresolved STARTED row, validates completion timestamps, checks identical principal, approver, repository, branch, operation and action hash across authorization and outcome events, and detects orphaned outcome events. Neither verifier anchors the log outside the SQLite database.

Do not describe this prototype as production-ready or as a complete security boundary until those integrations and bypass tests exist in the actual host environment.

## Host isolation validation

The P1-B host isolation and bypass-resistance procedure is documented in [`docs/P1-B-host-isolation.md`](docs/P1-B-host-isolation.md). It is a prepared checklist only; it has not been executed against an isolated ChatGPT host. Do not interpret local mock-transport tests as proof that direct host connectors are intercepted.
