# Development Engineer lab — source of truth and traceability

**Record date:** 2026-12-04
**Lab package:** `development-engineer-lab@1.0.0` (local prototype; not the official ChatGPT plugin package)

## Authority boundaries

| Concern | Authoritative source | What it does not prove |
|---|---|---|
| Official Development Engineer plugin package and Skills | Plugin Creator current release `pluginrel_6b11ffdd79e48191bd0d8e7676160629`, version `0.2.1`, scope `USER`, discoverability `PRIVATE` | Installation, Skill loading/invocation, or runtime enforcement |
| Permission Engine prototype implementation | This directory: `/workspaces/codepaces-blank/development-engineer-lab` | Production integration, native connector interception, host isolation, or security enforcement outside this process |
| Pre-change integrity baseline | `/tmp/development-engineer-lab-baseline-20261203` plus `/tmp/development-engineer-lab-baseline-20261203.sha256` | Version history or authorship; it is an integrity snapshot, not source control |
| Project decisions, checkpoints and evidence | Notion journal: `https://app.notion.com/p/428b22f809e88144a4ddc51a195ebeb0` | A substitute for source files, executable tests, or plugin-release metadata |

## Current official plugin verification — 2026-12-04

Plugin Creator read-only verification confirms:

- Plugin ID: `plugins_6b0ded5a8fb8819192577394dce48570`.
- Current release: `pluginrel_6b11ffdd79e48191bd0d8e7676160629`, version `0.2.1`.
- Scope: `USER`; discoverability: `PRIVATE`.
- Both current manifests declare only `Code` and `Interactive` interface capabilities.
- The current README and `permission-engine` Skill explicitly state that the plugin is instruction-based and does not provide native host connector interception, a bundled authorization proxy, or a runtime sandbox.

These package facts do not prove Skill invocation or host-level enforcement.

## Verified workspace identity

- Parent repository: `/workspaces/codepaces-blank`
- Parent Git root: `/workspaces/codepaces-blank`
- Parent branch and HEAD at record time: `main` / `0ef38067bd23d66ddca81a648d0073afe0c6c3a9`
- Parent remote: `origin` → `https://github.com/hayththegit/codepaces-blank`
- Parent tracked files: `README.md` only
- Lab state in parent: untracked directory `development-engineer-lab/`; the lab is not part of the parent repository's tracked history.
- Lab has no independent Git repository or remote. No repository was initialized and no commit was created.
- Runtime at verification: Node.js `v24.22.2`, npm `11.19.1`; CommonJS; Node `>=22.13.0`; no third-party runtime dependencies.

## Baseline and integrity

The pre-change baseline contains 12 files. A recursive comparison against the current 12-file implementation before this traceability document was added returned no differences. All 12 entries in the baseline SHA-256 manifest verified successfully.

`docs/SHA256SUMS` is the current working-tree integrity manifest. Run from the lab root:

```sh
sha256sum -c docs/SHA256SUMS
```

The manifest covers the current project files except itself. Regenerate it after an accepted change using:

```sh
find . -type f ! -path './docs/SHA256SUMS' ! -path './node_modules/*' -print0 | sort -z | xargs -0 sha256sum > docs/SHA256SUMS
```

The original `/tmp` baseline and its manifest must remain unchanged as the pre-change reference. The current manifest is a point-in-time integrity record, not a substitute for Git history.

## Verification recorded 2026-12-03

- `npm test`: 110 tests, 110 passed, 0 failed, 0 skipped, exit code 0.
- `node --check index.js src/*.js test/*.js`: passed.
- `npm ls --omit=dev --depth=0`: empty runtime dependency tree, passed.
- `npm pack --dry-run --json`: passed; 12 package entries before this documentation addition, no bundled dependencies.
- Parent Git working tree: `main` unchanged; only `?? development-engineer-lab/` appears.

## Handler outcome correction — 2026-12-04

A focused reproduction confirmed that a trusted handler could increment an external-side-effect counter and then throw, while the previous implementation recorded the execution as FAILED and omitted it from the unresolved list. That status overstated what the service knew about the external outcome.

The local prototype now treats every handler rejection conservatively:

- Keep the execution row at STARTED so it remains in the unresolved list and its request ID remains reserved.
- Append an EXECUTION_IN_DOUBT audit event when audit persistence succeeds.
- Return executed: null, outcome: IN_DOUBT, and decision: BLOCKED_UNVERIFIED.
- If the in-doubt audit write fails, keep the STARTED row unresolved and report auditRecorded: false.
- Extend execution/audit consistency checks to validate the optional in-doubt marker and its request/principal/resource/operation/action binding. Preserve compatibility with older FAILED rows.

No SQLite schema migration was required because uncertain executions remain STARTED. No host-level enforcement claim follows from this local change.

Verification on 2026-12-04:

- Focused regression set: 5/5 PASS.
- Full suite: 113/113 PASS, 0 failed, 0 skipped.
- node --check index.js src/*.js test/*.js: PASS.
- npm ls --omit=dev --depth=0: empty runtime dependency tree.
- docs/SHA256SUMS: all 13 listed project files verified after regeneration.
- Pre-change snapshot: /tmp/development-engineer-lab-cp6.17-prechange; its manifest verified.
- Changed implementation files: src/authorization-service.js, test/authorization-service.test.js, README.md. No package manifest, plugin source, or official release changed.

## Service encapsulation hardening — 2026-12-04

The audit found that the frozen AuthorizationService instance still exposed its SQLite handle, policy, identity/approver callbacks, handler registry, and transaction/audit helpers as public properties or methods. Freezing those references prevented reassignment but did not prevent a caller holding the service instance from reading/calling them.

The prototype now stores the database handle, allowlists, identity verifier, approver policy, and handler registry in private class fields. Principal resolution, target validation, audit append, transaction handling, and approval consumption are private methods. The public service instance has no own properties; only the intended public operations remain available on its prototype.

Tests that inspect database state now use the trusted database handle returned separately by the test harness. Transaction rollback/commit failure tests now exercise the public approval-issuance workflow through an injected database wrapper and SQLite triggers rather than calling a private transaction helper directly.

Verification on 2026-12-04:

- Focused encapsulation/transaction regression set: 6/6 PASS.
- Full suite after the refactor: 113/113 PASS, 0 failed, 0 skipped.
- node --check index.js src/*.js test/*.js: PASS.
- npm ls --omit=dev --depth=0: empty runtime dependency tree.
- Pre-change snapshot: /tmp/development-engineer-lab-cp6.18-prechange; its manifest verified.
- No direct references to service.db, service.policy, service.verifyPrincipal, service.authorizeApprover, service.actionHandlers, or the former public internal helpers remain in the tests.
- The constructor caller still owns the original database/dependency references; they must remain server-side and must not be shared with untrusted code.
- No schema, plugin package, official Skill, manifest, or release changed.

This is local encapsulation hardening, not proof of host connector enforcement.

## Orphaned ALLOW consistency correction — 2026-12-04

A focused isolated SQLite reproduction confirmed that verifyExecutionConsistency() returned valid: true when an audit event had decision ALLOW and a non-null request ID but no corresponding row in executions. The existing orphan scan covered terminal outcome events only, so it did not detect this asymmetric case.

The local prototype now also scans ALLOW events with non-null request IDs and rejects any event whose request ID has no execution row. A regression test creates a valid execution, then simulates isolated database inconsistency by removing its terminal event and execution row while leaving the authorization event. The verifier must return valid: false and identify the orphaned request.

Verification on 2026-12-04:

- Baseline before change: 113/113 tests PASS, 0 failed, 0 skipped.
- Isolated reproduction before change: 0 execution rows + 1 ALLOW event; verifyExecutionConsistency() incorrectly returned valid: true.
- Focused regression after change: 1/1 PASS.
- Full suite after change: 114/114 PASS, 0 failed, 0 skipped.
- Node syntax checks for the changed source and test files: PASS.
- Pre-change snapshot: /tmp/development-engineer-lab-cp6.21-prechange-20261204004201.
- Only src/authorization-service.js and test/authorization-service.test.js changed in this correction. No schema, dependency, package, plugin, Skill, manifest, or official release changed.
- The reproduction was in an in-memory SQLite database; the regression test also uses an isolated in-memory database. No live provider, GitHub mutation, or external side effect was invoked.

This closes the identified ALLOW-orphan gap in the local verifier only. It does not establish host-side enforcement or resolve P1-B.

## Security status

P1-B remains `BLOCKED_UNVERIFIED`. The current host exposes direct GitHub connector mutation tools outside this local prototype. No local test, mock transport, file manifest, or package dry-run proves host-level enforcement. The separate isolated host prerequisite in `docs/P1-B-host-isolation.md` remains unmet.

## Change-control rule

Do not mix this lab with the official plugin package. Do not push, merge, publish, deploy, change permissions, or create a remote from this record. Local Git history would improve change traceability, but creation of commits is separately approval-gated by the project's permission policy; until explicitly authorized, preserve traceability with the baseline and SHA-256 manifests and record each accepted change in the Notion journal.

## Revalidation — 2026-12-04

- Parent repository remains `main` at `0ef38067bd23d66ddca81a648d0073afe0c6c3a9`; the lab remains an untracked subdirectory with no independent Git repository or remote.
- Runtime remains Node.js `v24.22.2`, npm `11.19.1`, Git `2.56.0`.
- The current `docs/SHA256SUMS` manifest validated all 13 listed project files before this documentation correction; it must be regenerated after the correction.
- Current ChatGPT tool registry recheck: 89 GitHub tools, including the same 41 known direct mutation tools. No mutation tool was invoked.
- P1-B remains `BLOCKED_UNVERIFIED`; the online Codespace is not a separate ChatGPT host and does not establish a host-side deny boundary.
