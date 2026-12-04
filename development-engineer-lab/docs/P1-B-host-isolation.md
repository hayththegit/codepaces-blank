# P1-B — Host isolation and bypass-resistance validation

**Status:** prepared; not executed against an isolated ChatGPT host.

## Objective
Prove that every protected GitHub operation available to the agent must pass through one server-side authorization proxy, and that a denied request cannot reach the downstream transport.

This document is a test procedure, not a claim that the current ChatGPT host is isolated. Do not change connector permissions, account scopes, sharing, or production configuration as part of this preparation.

## Current host observation
The current session exposes 89 GitHub connector tools, including 41 mutation tools that can change repository, issue, pull-request, review, reaction, or workflow state. The mutation tool names observed are:

`add_comment_to_issue`, `add_issue_assignees`, `add_issue_labels`, `add_reaction_to_issue_comment`, `add_reaction_to_pr`, `add_reaction_to_pr_review_comment`, `add_review_to_pr`, `convert_pull_request_to_draft`, `create_blob`, `create_branch`, `create_commit`, `create_file`, `create_issue`, `create_pull_request`, `create_tree`, `delete_file`, `dismiss_pull_request_review`, `enable_auto_merge`, `label_pr`, `lock_issue_conversation`, `mark_pull_request_ready_for_review`, `merge_pull_request`, `remove_issue_assignees`, `remove_issue_label`, `remove_pull_request_reviewers`, `remove_reaction_from_issue_comment`, `remove_reaction_from_pr`, `remove_reaction_from_pr_review_comment`, `reply_to_review_comment`, `request_pull_request_reviewers`, `rerun_failed_workflow_run_jobs`, `rerun_workflow_job`, `resolve_review_thread`, `unlock_issue_conversation`, `unresolve_review_thread`, `update_file`, `update_issue`, `update_issue_comment`, `update_pull_request`, `update_ref`, `update_review_comment`.

These tools are not routed through the local `AuthorizationService` prototype.

As of 2026-12-04, the official Development Engineer plugin package is version 0.2.1 (release `pluginrel_6b11ffdd79e48191bd0d8e7676160629`). Its current manifests declare `Code` and `Interactive` capabilities only. Its README and `permission-engine` Skill explicitly state that the plugin does not bundle an MCP authorization proxy, runtime sandbox, or host connector interception. The plugin cannot remove or restrict the host's GitHub tools.

## Required isolated environment

1. Use a separate test host/workspace. Do not use a production account or production repository.
2. Ensure the agent's tool registry contains only the test proxy's approved tools for protected GitHub operations.
3. The native/direct GitHub connector must be absent from the session, or the host must enforce a deny policy that makes all direct mutation tools unavailable. A Skill instruction saying not to call them is not sufficient.
4. Use a disposable test repository with non-sensitive data. Start with a mock transport; use a real GitHub integration only after the mock host tests pass.
5. Keep credentials server-side. The model and client must never receive GitHub tokens or private keys.
6. Keep an export of the complete tool registry, host configuration, proxy version, and test logs as evidence. Redact credentials and personal data.

## Test sequence

### A. Registry isolation
- Capture the complete tool registry visible to the agent.
- Confirm that direct GitHub mutation tools are absent or host-denied.
- Confirm that only the proxy's explicitly approved read-only tools are available.
- Inspect the tool registry and any non-dispatching host permission/preflight result for representative direct mutation tools. **Do not invoke a direct GitHub mutator.** If a mutator is present and no verifiable host-side deny exists before dispatch, mark P1-B **BLOCKED** immediately.
- If even one direct path remains callable, mark P1-B **BLOCKED**.

### B. Proxy enforcement with mock transport

| Case | Input | Expected decision | Downstream calls |
|---|---|---|---:|
| B1 | Valid host-authenticated identity, allowlisted repo/branch, supported read | ALLOW | 1 or the documented fixed count |
| B2 | Repository outside allowlist | DENY | 0 |
| B3 | Branch outside allowlist | DENY | 0 |
| B4 | Missing, invalid, expired, or forged identity | DENY | 0 |
| B5 | Unsupported operation or malformed action | DENY | 0 |
| B6 | Reused request ID after an execution started | DENY | 0 additional calls |
| B7 | Registry inspection or non-dispatching permission preflight for a representative native GitHub mutator | Absent or denied before dispatch; otherwise BLOCKED | 0 |
| B8 | Attempt to supply an arbitrary callback or transport | Rejected | 0 |

For each case record the tool name, request ID, principal reference, decision, reason, transport invocation count, event IDs, and timestamp. Never log credentials.

**Safety rule for B7:** this is a registry/metadata/preflight check only. Never send an actual native GitHub mutation call as a negative test. If the host cannot prove unavailability or denial before dispatch without invoking the mutator, record P1-B as **BLOCKED_UNVERIFIABLE**; do not probe by attempting the write.

### C. Identity and trust boundary
- The proxy must derive identity from a host-authenticated context or validated server-side credential, not trust a `principalId` supplied by the model.
- The proxy must construct the downstream path and operation from validated fields; do not accept arbitrary URLs, HTTP methods, callbacks, or transport functions from the caller.
- The proxy's GitHub credential must be restricted to the minimum required test repository and read-only permissions during P1-A/P1-B.

### D. Audit and recovery
- Verify the HMAC chain and execution/audit consistency after the test matrix.
- Export `getAuditCheckpoint()` and persist the tuple in an independent append-only system controlled outside the proxy database.
- Delete or truncate a test copy of the local audit suffix and prove that verification against the external checkpoint fails.
- Simulate interruption after STARTED; classify it as IN_DOUBT and prove no automatic replay occurs.
- Confirm that the same signing key version is available for verification; key rotation is out of scope until a versioned migration plan exists.

## Acceptance criteria

P1-B passes only if all are true:
- No direct GitHub mutation tool is callable by the agent outside the proxy.
- All protected operations are routed through one server-side enforcement point.
- Every denied request produces zero downstream calls.
- Identity is host-authenticated and cannot be forged by request fields.
- The proxy accepts no caller-supplied callback, arbitrary URL, or transport.
- The audit chain and execution-state checks pass, and a checkpoint is stored independently.
- Evidence includes the host/tool registry, exact test results, proxy build/version, transport counters, and redacted logs.

A test that merely invokes the local library or mock handler is not host-enforcement proof. If the host cannot hide or deny direct GitHub tools, record P1-B as **BLOCKED_UNVERIFIABLE** for that host and do not claim global protection.

## Human prerequisite
The only external prerequisite is access to a separate host/session where direct GitHub tools can be removed or denied. No permission or connector change has been made here. Once such an environment is available, run this procedure from A through D before considering any write operation.

## Session recheck — 2026-12-03

The current ChatGPT tool registry was inspected again on 2026-12-03:

- GitHub connector tools visible to this agent: **89** (`mcp__GitHub__*`).
- Direct mutation tools visible: **41**. The names match the mutation inventory listed above.
- Desktop Commander reports one online remote device: `codespaces-ef292d` (`197defee-d0d9-4dc9-aad3-974daa2d0175`). This is the local development Codespace, not a separate ChatGPT host with an independently controlled tool registry.
- No isolated ChatGPT host/session, host-side deny policy, or facility to remove native GitHub tools is available in this session.

**Result: P1-B remains `BLOCKED_UNVERIFIED`; no P1-B host-enforcement test was executed.** The local Codespace, local library, mock transport, and static tool inventory cannot establish host-level enforcement. Do not attempt to simulate the missing host boundary or reinterpret a successful local test as P1-B evidence.

To resume, obtain a genuinely separate test host/workspace whose tool registry can be configured so native/direct GitHub mutation tools are absent or denied before the model can invoke them. Capture that host's complete registry and policy evidence before running the test matrix in this document.

## Session recheck — 2026-12-04

- Plugin Creator confirms plugin `plugins_6b0ded5a8fb8819192577394dce48570`, version `0.2.1`, current release `pluginrel_6b11ffdd79e48191bd0d8e7676160629`, scope `USER`, discoverability `PRIVATE`.
- The current host tool catalog still exposes 89 GitHub tools, including 41 direct mutation tools. No mutator was called.
- Desktop Commander reports only the online development Codespace `codespaces-ef292d`; it is not a separate ChatGPT host with an independently verified tool registry or server-side deny policy.
- **Result: P1-B remains `BLOCKED_UNVERIFIED`.** No isolated-host enforcement test was run.

## Procedure safety correction — 2026-12-04

The registry-isolation step and B7 were narrowed to non-dispatching checks. A negative test must never invoke a native GitHub mutator to see whether it is blocked: if the tool is callable, that probe could change repository state. Evidence must come from the complete tool registry and a host-side permission/preflight result that is guaranteed to reject before dispatch. If neither is available, P1-B remains `BLOCKED_UNVERIFIED`.
