'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const { DatabaseSync } = require('node:sqlite');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { Worker } = require('node:worker_threads');
const { AuthorizationService } = require('../src/authorization-service');

const signingKey = 'test-only-signing-key-32-bytes-minimum-123456';

function createHarness(overrides = {}) {
  const { db: suppliedDb, ...options } = overrides;
  const db = suppliedDb || new DatabaseSync(':memory:');
  const calls = [];
  const service = new AuthorizationService({
    db,
    policy: {
      allowedRepositories: ['owner/repo'],
      allowedBranches: ['main'],
    },
    authorizeApprover: async (approver) => approver.id === 'reviewer-1',
    verifyPrincipal: async (token) => {
      const identities = {
        'token-user': { id: 'user-1' },
        'token-reviewer': { id: 'reviewer-1' },
        'token-other': { id: 'other-user' },
      };
      return identities[token] || null;
    },
    actionHandlers: {
      read: async (context) => {
        calls.push(context);
        return { read: true, action: context.action };
      },
      update: async (context) => {
        calls.push(context);
        return { updated: true, action: context.action };
      },
      delete: async (context) => {
        calls.push(context);
        return { deleted: true };
      },
    },
    signingKey,
    ...options,
  });
  return { service, db, calls };
}

function makeRequest(overrides = {}) {
  return {
    requestId: 'req-001',
    principalToken: 'token-user',
    resource: { repository: 'owner/repo', branch: 'main' },
    operation: 'update',
    action: { type: 'set-budget', budgetId: 'b-1', amount: 1200 },
    ...overrides,
  };
}

async function approve(service, request, extra = {}) {
  return service.issueApproval({
    request,
    principalToken: request.principalToken,
    approverToken: 'token-reviewer',
    expiresAt: new Date(Date.now() + 60_000).toISOString(),
    ...extra,
  });
}

test('requires a trusted principal verifier and strong signing key', () => {
  const db = new DatabaseSync(':memory:');
  assert.throws(() => new AuthorizationService({
    db,
    policy: { allowedRepositories: [], allowedBranches: [] },
    authorizeApprover: async () => true,
    actionHandlers: {},
    signingKey,
  }), /trusted principal verifier/);
  db.close();
});


test('keeps database, policy, identity adapters, handlers, and internal methods private', () => {
  const { service } = createHarness();
  assert.equal(Object.isFrozen(service), true);
  for (const property of ['db', 'policy', 'verifyPrincipal', 'authorizeApprover', 'actionHandlers']) {
    assert.equal(service[property], undefined, property + ' must not be exposed');
    assert.throws(() => { service[property] = {}; }, TypeError);
  }
  for (const method of ['_principal', '_validateTarget', '_appendAudit', '_transaction', '_consumeApproval']) {
    assert.equal(service[method], undefined, method + ' must not be callable externally');
  }
  assert.deepEqual(Object.getOwnPropertyNames(service), [], 'no sensitive own properties may be exposed');
  service.close();
});

test('keeps signing and audit keys in private class fields', () => {
  const { service } = createHarness();
  assert.equal(service.signingKey, undefined);
  assert.equal(service.auditKey, undefined);
  assert.equal(Object.hasOwn(service, 'signingKey'), false);
  assert.equal(Object.hasOwn(service, 'auditKey'), false);
  assert.equal(Object.getOwnPropertyNames(service).includes('signingKey'), false);
  assert.equal(Object.getOwnPropertyNames(service).includes('auditKey'), false);
  service.close();
});

test('rejects a token that the trusted identity verifier cannot resolve', async () => {
  const { service, db } = createHarness();
  const result = await service.execute(makeRequest({ principalToken: 'forged' }));
  assert.equal(result.executed, false);
  assert.match(result.reason, /identity verification failed/);
  assert.equal(db.prepare('SELECT COUNT(*) AS n FROM audit_events').get().n, 1);
  service.close();
});

test('executes a read through the registered handler and persists audit', async () => {
  const { service, calls, db } = createHarness();
  const result = await service.execute(makeRequest({ operation: 'read' }));
  assert.equal(result.executed, true);
  assert.equal(calls.length, 1);
  assert.deepEqual(calls[0].action, makeRequest().action);
  assert.equal(service.verifyAuditChain().valid, true);
  assert.equal(db.prepare('SELECT status FROM executions WHERE request_id = ?').get('req-001').status, 'COMPLETED');
  assert.equal(db.prepare('SELECT COUNT(*) AS n FROM audit_events').get().n, 2);
  service.close();
});

test('requires a separately authenticated approver for writes', async () => {
  const { service } = createHarness();
  const request = makeRequest();
  await assert.rejects(() => service.issueApproval({
    request,
    principalToken: 'token-user',
    approverToken: 'token-user',
    expiresAt: new Date(Date.now() + 60_000).toISOString(),
  }), /Self-approval/);
  service.close();
});

test('consumes an approval once and blocks replay', async () => {
  const { service, calls } = createHarness();
  const request = makeRequest();
  const approval = await approve(service, request);
  const first = await service.execute({ ...request, approvalToken: approval.approvalToken });
  const second = await service.execute({ ...request, approvalToken: approval.approvalToken });
  assert.equal(first.executed, true);
  assert.equal(second.executed, false);
  assert.match(second.reason, /already consumed/);
  assert.equal(calls.length, 1);
  assert.equal(service.verifyAuditChain().valid, true);
  assert.deepEqual(service.verifyExecutionConsistency(), { valid: true, checkedExecutions: 1 });
  service.close();
});

test('binds approval to the exact action payload', async () => {
  const { service, calls } = createHarness();
  const request = makeRequest();
  const approval = await approve(service, request);
  const changed = {
    ...request,
    action: { ...request.action, amount: 9999 },
    approvalToken: approval.approvalToken,
  };
  const result = await service.execute(changed);
  assert.equal(result.executed, false);
  assert.equal(calls.length, 0);
  service.close();
});

test('binds approval to request identity and resource', async () => {
  const { service, calls } = createHarness();
  const request = makeRequest();
  const approval = await approve(service, request);
  const changed = {
    ...request,
    requestId: 'req-002',
    approvalToken: approval.approvalToken,
  };
  const result = await service.execute(changed);
  assert.equal(result.executed, false);
  assert.equal(calls.length, 0);
  service.close();
});

test('rejects modified or forged approval tokens', async () => {
  const { service, calls } = createHarness();
  const request = makeRequest();
  const approval = await approve(service, request);
  const forged = approval.approvalToken.slice(0, -1) +
    (approval.approvalToken.endsWith('a') ? 'b' : 'a');
  const result = await service.execute({ ...request, approvalToken: forged });
  assert.equal(result.executed, false);
  assert.match(result.reason, /signature is invalid/);
  assert.equal(calls.length, 0);
  service.close();
});

test('forbidden operations fail closed', async () => {
  const { service, calls } = createHarness();
  const result = await service.execute(makeRequest({ operation: 'deploy' }));
  assert.equal(result.executed, false);
  assert.equal(calls.length, 0);
  service.close();
});

test('a handler failure is audited as in doubt and leaves approval consumed', async () => {
  const { service, db } = createHarness({
    actionHandlers: {
      update: async () => { throw new Error('sensitive internal error'); },
    },
  });
  const request = makeRequest();
  const approval = await approve(service, request);
  const result = await service.execute({ ...request, approvalToken: approval.approvalToken });
  assert.equal(result.executed, null);
  assert.equal(result.outcome, 'IN_DOUBT');
  assert.equal(result.auditRecorded, true);
  assert.match(result.reason, /outcome is uncertain/);
  const event = db.prepare(
    "SELECT decision, reason FROM audit_events ORDER BY sequence DESC LIMIT 1"
  ).get();
  assert.equal(event.decision, 'EXECUTION_IN_DOUBT');
  assert.equal(event.reason.includes('sensitive internal error'), false);
  assert.equal(db.prepare('SELECT status FROM executions WHERE request_id = ?').get('req-001').status, 'STARTED');
  assert.notEqual(db.prepare('SELECT consumed_at FROM approvals').get().consumed_at, null);
  assert.equal(service.listUnresolvedExecutions().length, 1);
  assert.equal(service.verifyExecutionConsistency().valid, true);
  service.close();
});


test('does not retry a handler that may have produced an external side effect before failing', async () => {
  let externalEffects = 0;
  const { service } = createHarness({
    actionHandlers: {
      update: async () => {
        externalEffects++;
        throw new Error('provider response lost after side effect');
      },
    },
  });
  const request = makeRequest({ requestId: 'partial-side-effect-request' });
  const firstApproval = await approve(service, request);
  const first = await service.execute({ ...request, approvalToken: firstApproval.approvalToken });
  assert.equal(externalEffects, 1);
  assert.equal(first.executed, null);
  assert.equal(first.outcome, 'IN_DOUBT');
  assert.equal(service.getExecutionStatus(request.requestId).status, 'STARTED');
  assert.equal(service.listUnresolvedExecutions()[0].requestId, request.requestId);

  const secondApproval = await approve(service, request);
  const retry = await service.execute({ ...request, approvalToken: secondApproval.approvalToken });
  assert.equal(retry.executed, false);
  assert.match(retry.reason, /Request ID has already been used/);
  assert.equal(externalEffects, 1);
  assert.equal(service.listUnresolvedExecutions().length, 1);
  assert.equal(service.verifyExecutionConsistency().valid, true);
  assert.equal(service.verifyAuditChain().valid, true);
  service.close();
});


test('keeps a failed handler execution unresolved when its in-doubt audit event cannot be persisted', async () => {
  let externalEffects = 0;
  const { service, db } = createHarness({
    actionHandlers: {
      update: async () => {
        externalEffects++;
        throw new Error('uncertain external outcome');
      },
    },
  });
  const request = makeRequest({ requestId: 'audit-failure-in-doubt' });
  const approval = await approve(service, request);
  db.exec("CREATE TRIGGER reject_in_doubt_audit BEFORE INSERT ON audit_events WHEN NEW.decision = 'EXECUTION_IN_DOUBT' BEGIN SELECT RAISE(ABORT, 'simulated audit failure'); END");
  const result = await service.execute({ ...request, approvalToken: approval.approvalToken });
  assert.equal(externalEffects, 1);
  assert.equal(result.executed, null);
  assert.equal(result.outcome, 'IN_DOUBT');
  assert.equal(result.auditRecorded, false);
  assert.equal(service.getExecutionStatus(request.requestId).status, 'STARTED');
  assert.equal(service.listUnresolvedExecutions().length, 1);
  assert.equal(service.verifyExecutionConsistency().valid, true);
  assert.equal(service.verifyAuditChain().valid, true);
  service.close();
});

test('audit verification rejects malformed persisted field types without throwing', async () => {
  const { service, db } = createHarness();
  await service.execute(makeRequest({ operation: 'read' }));

  db.prepare('UPDATE audit_events SET reason = ? WHERE sequence = 1').run(Buffer.from('tampered'));
  assert.deepEqual(service.verifyAuditChain(), { valid: false, checked: 0 });

  db.prepare('UPDATE audit_events SET reason = ? WHERE sequence = 1').run('restored-for-next-check');
  db.prepare('UPDATE audit_events SET event_hash = ? WHERE sequence = 1').run(17);
  assert.deepEqual(service.verifyAuditChain(), { valid: false, checked: 0 });
  service.close();
});


test('audit verification rejects Proxy and accessor-backed external checkpoints safely', async () => {
  const { service } = createHarness();
  await service.execute(makeRequest({ operation: 'read' }));
  const checkpoint = service.getAuditCheckpoint();
  let getterCalls = 0;
  let proxyTraps = 0;
  const accessorCheckpoint = { ...checkpoint };
  Object.defineProperty(accessorCheckpoint, 'sequence', {
    enumerable: true,
    get() { getterCalls++; return checkpoint.sequence; },
  });
  const proxyCheckpoint = new Proxy(checkpoint, {
    get() { proxyTraps++; throw new Error('checkpoint Proxy trap invoked'); },
    getPrototypeOf() { proxyTraps++; throw new Error('checkpoint Proxy trap invoked'); },
    ownKeys() { proxyTraps++; throw new Error('checkpoint Proxy trap invoked'); },
  });

  assert.equal(service.verifyAuditChain(accessorCheckpoint).valid, false);
  assert.equal(service.verifyAuditChain(proxyCheckpoint).valid, false);
  assert.equal(getterCalls, 0);
  assert.equal(proxyTraps, 0);
  assert.equal(service.verifyAuditChain(checkpoint).valid, true);
  service.close();
});

test('audit hash chain detects record modification', async () => {
  const { service, db } = createHarness();
  await service.execute(makeRequest({ operation: 'read' }));
  assert.equal(service.verifyAuditChain().valid, true);
  db.prepare("UPDATE audit_events SET reason = 'rewritten' WHERE sequence = 1").run();
  assert.equal(service.verifyAuditChain().valid, false);
  service.close();
});

test('two concurrent attempts cannot consume the same approval twice', async () => {
  const { service, calls } = createHarness();
  const request = makeRequest();
  const approval = await approve(service, request);
  const authorized = { ...request, approvalToken: approval.approvalToken };
  const results = await Promise.all([
    service.execute(authorized),
    service.execute(authorized),
  ]);
  assert.equal(results.filter((item) => item.executed).length, 1);
  assert.equal(calls.length, 1);
  service.close();
});


test('persists audit events across database connections', async () => {
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'permission-engine-'));
  const databasePath = path.join(directory, 'audit.sqlite');
  const firstDb = new DatabaseSync(databasePath);
  const first = createHarness({ db: firstDb });
  await first.service.execute(makeRequest({ operation: 'read' }));
  first.service.close();

  const secondDb = new DatabaseSync(databasePath);
  const second = createHarness({ db: secondDb });
  assert.equal(second.service.verifyAuditChain().valid, true);
  assert.equal(second.service.verifyAuditChain().checked, 2);
  second.service.close();
  fs.rmSync(directory, { recursive: true, force: true });
});

test('passes a deeply immutable action to trusted handlers', async () => {
  let mutationBlocked = false;
  const { service } = createHarness({
    actionHandlers: {
      read: async ({ action }) => {
        try { action.nested.amount = 0; } catch { mutationBlocked = true; }
        return action.nested.amount;
      },
    },
  });
  const result = await service.execute(makeRequest({
    operation: 'read',
    action: { type: 'inspect', nested: { amount: 45 } },
  }));
  assert.equal(result.executed, true);
  assert.equal(result.value, 45);
  assert.equal(mutationBlocked, true);
  service.close();
});


test('separate service instances cannot replay one approval', async () => {
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'permission-race-'));
  const databasePath = path.join(directory, 'shared.sqlite');
  const first = createHarness({ db: new DatabaseSync(databasePath) });
  const second = createHarness({ db: new DatabaseSync(databasePath) });
  const request = makeRequest();
  const approval = await approve(first.service, request);
  const authorized = { ...request, approvalToken: approval.approvalToken };
  const results = await Promise.all([
    first.service.execute(authorized),
    second.service.execute(authorized),
  ]);
  assert.equal(results.filter((item) => item.executed).length, 1);
  assert.equal(first.service.verifyAuditChain().valid, true);
  first.service.close();
  second.service.close();
  fs.rmSync(directory, { recursive: true, force: true });
});


test('rejects an authenticated user without approval authority', async () => {
  const { service } = createHarness();
  const request = makeRequest();
  await assert.rejects(() => service.issueApproval({
    request,
    principalToken: 'token-user',
    approverToken: 'token-other',
    expiresAt: new Date(Date.now() + 60_000).toISOString(),
  }), /not authorized/);
  service.close();
});

test('binds approval to an immutable request snapshot across async approver authorization', async () => {
  let beginAuthorization;
  let releaseAuthorization;
  const authorizationStarted = new Promise((resolve) => { beginAuthorization = resolve; });
  const authorizationGate = new Promise((resolve) => { releaseAuthorization = resolve; });
  const { service, calls } = createHarness({
    authorizeApprover: async (_approver, _principal, target) => {
      assert.equal(target.operation, 'update');
      beginAuthorization();
      await authorizationGate;
      return true;
    },
  });
  const request = makeRequest();
  const approvalPromise = approve(service, request);
  await authorizationStarted;

  request.resource.repository = 'owner/other';
  request.operation = 'delete';
  request.action = { type: 'delete-record', id: 'record-9' };
  releaseAuthorization();

  const approval = await approvalPromise;
  const mutatedAttempt = await service.execute({
    ...request,
    approvalToken: approval.approvalToken,
  });
  assert.equal(mutatedAttempt.executed, false);
  assert.equal(calls.length, 0);

  const originalAttempt = await service.execute({
    ...makeRequest(),
    approvalToken: approval.approvalToken,
  });
  assert.equal(originalAttempt.executed, true);
  assert.equal(calls.length, 1);
  service.close();
});

test('does not report a completed action as failed when completion audit fails', async () => {
  let calls = 0;
  const { service, db } = createHarness({
    actionHandlers: { read: async () => { calls++; return 'completed'; } },
  });
  db.exec("CREATE TRIGGER reject_completion_audit BEFORE INSERT ON audit_events WHEN NEW.decision = 'EXECUTED' BEGIN SELECT RAISE(ABORT, 'audit unavailable'); END;");
  const result = await service.execute(makeRequest({ operation: 'read' }));
  assert.equal(calls, 1);
  assert.equal(result.executed, true);
  assert.equal(result.auditRecorded, false);
  assert.match(result.warning, /could not be persisted/);
  assert.equal(
    db.prepare('SELECT status FROM executions WHERE request_id = ?').get('req-001').status,
    'STARTED'
  );
  assert.equal(service.listUnresolvedExecutions()[0].requestId, 'req-001');
  assert.deepEqual(service.verifyExecutionConsistency(), { valid: true, checkedExecutions: 1 });
  service.close();
});


test('does not execute the same request ID again with a newly issued approval', async () => {
  const { service, calls } = createHarness();
  const request = makeRequest();
  const firstApproval = await approve(service, request);
  const first = await service.execute({ ...request, approvalToken: firstApproval.approvalToken });
  const secondApproval = await approve(service, request);
  const second = await service.execute({ ...request, approvalToken: secondApproval.approvalToken });
  assert.equal(first.executed, true);
  assert.equal(second.executed, false);
  assert.equal(second.reason, 'Request ID has already been used');
  assert.equal(calls.length, 1);
  service.close();
});


test('does not invoke the handler when the pre-execution audit cannot persist', async () => {
  let calls = 0;
  const { service, db } = createHarness({
    actionHandlers: { read: async () => { calls++; return 'should-not-run'; } },
  });
  db.exec("CREATE TRIGGER reject_authorization_audit BEFORE INSERT ON audit_events WHEN NEW.decision = 'ALLOW' BEGIN SELECT RAISE(ABORT, 'audit unavailable'); END;");
  const result = await service.execute(makeRequest({ operation: 'read' }));
  assert.equal(result.executed, false);
  assert.equal(calls, 0);
  service.close();
});

test('rejects approval expiry outside the permitted window', async () => {
  const { service } = createHarness();
  const request = makeRequest();
  await assert.rejects(() => service.issueApproval({
    request,
    principalToken: 'token-user',
    approverToken: 'token-reviewer',
    expiresAt: new Date(Date.now() - 1000).toISOString(),
  }), /expiry must be within the next 24 hours/);
  service.close();
});

test('package entry point exposes the authorization service and legacy primitives', () => {
  const api = require('..');
  assert.equal(typeof api.AuthorizationService, 'function');
  assert.equal(typeof api.evaluateAuthorization, 'function');
  assert.equal(typeof api.guardedExecute, 'function');
  assert.equal(typeof api.createAuditRecord, 'function');
  assert.equal(typeof api.GitHubReadOnlyAdapter, 'function');
  assert.equal(typeof api.createGitHubReadHandler, 'function');
});

test('does not leak identity-provider exception details', async () => {
  const { service } = createHarness({
    verifyPrincipal: async () => { throw new Error('provider-secret-internal-detail'); },
  });
  const result = await service.execute(makeRequest());
  assert.equal(result.executed, false);
  assert.equal(result.reason, 'Trusted identity verification failed');
  assert.equal(result.reason.includes('provider-secret'), false);
  service.close();
});

test('does not leak approver-policy exception details', async () => {
  const { service } = createHarness({
    authorizeApprover: async () => { throw new Error('approver-policy-secret-detail'); },
  });
  await assert.rejects(
    () => approve(service, makeRequest()),
    (error) => {
      assert.equal(error.message, 'Trusted approver authorization failed');
      assert.equal(error.message.includes('secret-detail'), false);
      return true;
    }
  );
  service.close();
});


test('snapshots the execution request before asynchronous identity verification', async () => {
  let identityStarted;
  let releaseIdentity;
  const started = new Promise((resolve) => { identityStarted = resolve; });
  const gate = new Promise((resolve) => { releaseIdentity = resolve; });
  const { service, calls, db } = createHarness({
    verifyPrincipal: async (token) => {
      identityStarted();
      await gate;
      return token === 'token-user' ? { id: 'user-1' } : null;
    },
  });
  const request = makeRequest({
    operation: 'read',
    action: { type: 'read-record', id: 'original-record' },
  });

  const pending = service.execute(request);
  await started;
  request.requestId = 'mutated-request';
  request.resource.repository = 'owner/other';
  request.action.id = 'mutated-record';
  releaseIdentity();

  const result = await pending;
  assert.equal(result.executed, true);
  assert.equal(calls.length, 1);
  assert.equal(calls[0].requestId, 'req-001');
  assert.equal(calls[0].resource.repository, 'owner/repo');
  assert.equal(calls[0].action.id, 'original-record');
  assert.equal(
    db.prepare('SELECT COUNT(*) AS n FROM executions WHERE request_id = ?')
      .get('req-001').n,
    1
  );
  service.close();
});

test('rejects Proxy and accessor-backed request envelopes before reading fields', async () => {
  let identityCalls = 0;
  let handlerCalls = 0;
  let getterCalls = 0;
  let proxyTraps = 0;
  const { service } = createHarness({
    verifyPrincipal: async () => { identityCalls++; return { id: 'user-1' }; },
    actionHandlers: { read: async () => { handlerCalls++; return true; } },
  });

  const accessorRequest = makeRequest({ operation: 'read' });
  Object.defineProperty(accessorRequest, 'requestId', {
    enumerable: true,
    get() { getterCalls++; return 'accessor-request'; },
  });
  const proxyRequest = new Proxy(makeRequest({ operation: 'read' }), {
    get() { proxyTraps++; throw new Error('request Proxy trap invoked'); },
    getPrototypeOf() { proxyTraps++; throw new Error('request Proxy trap invoked'); },
    ownKeys() { proxyTraps++; throw new Error('request Proxy trap invoked'); },
  });

  for (const request of [accessorRequest, proxyRequest]) {
    const result = await service.execute(request);
    assert.equal(result.executed, false);
    assert.equal(result.decision, 'BLOCKED_UNVERIFIED');
  }

  assert.equal(getterCalls, 0, 'request getters must never be invoked');
  assert.equal(proxyTraps, 0, 'request Proxy traps must never be invoked');
  assert.equal(identityCalls, 0, 'invalid requests must fail before identity verification');
  assert.equal(handlerCalls, 0, 'invalid requests must never reach trusted handlers');
  service.close();
});


test('rejects Proxy and accessor-backed approval envelopes before trusted callbacks', async () => {
  let identityCalls = 0;
  let getterCalls = 0;
  let proxyTraps = 0;
  const { service } = createHarness({
    verifyPrincipal: async () => { identityCalls++; return { id: 'user-1' }; },
  });
  const request = makeRequest();
  const expiresAt = new Date(Date.now() + 60_000).toISOString();

  const accessorInput = {
    request,
    principalToken: 'token-user',
    approverToken: 'token-reviewer',
    expiresAt,
  };
  Object.defineProperty(accessorInput, 'principalToken', {
    enumerable: true,
    get() { getterCalls++; return 'token-user'; },
  });
  const proxyInput = new Proxy({
    request,
    principalToken: 'token-user',
    approverToken: 'token-reviewer',
    expiresAt,
  }, {
    get() { proxyTraps++; throw new Error('approval Proxy trap invoked'); },
    getPrototypeOf() { proxyTraps++; throw new Error('approval Proxy trap invoked'); },
    ownKeys() { proxyTraps++; throw new Error('approval Proxy trap invoked'); },
  });

  await assert.rejects(() => service.issueApproval(accessorInput), /enumerable data properties only/);
  await assert.rejects(() => service.issueApproval(proxyInput), /must not be a Proxy object/);
  assert.equal(getterCalls, 0, 'approval input getters must never be invoked');
  assert.equal(proxyTraps, 0, 'approval input Proxy traps must never be invoked');
  assert.equal(identityCalls, 0, 'invalid approval input must fail before identity verification');
  service.close();
});


test('rejects a Proxy approval-bound request before trusted callbacks', async () => {
  let identityCalls = 0;
  let proxyTraps = 0;
  const { service } = createHarness({
    verifyPrincipal: async () => { identityCalls++; return { id: 'user-1' }; },
  });
  const proxyRequest = new Proxy(makeRequest(), {
    get() { proxyTraps++; throw new Error('bound request Proxy trap invoked'); },
    getPrototypeOf() { proxyTraps++; throw new Error('bound request Proxy trap invoked'); },
    ownKeys() { proxyTraps++; throw new Error('bound request Proxy trap invoked'); },
  });
  await assert.rejects(() => service.issueApproval({
    request: proxyRequest,
    principalToken: 'token-user',
    approverToken: 'token-reviewer',
    expiresAt: new Date(Date.now() + 60_000).toISOString(),
  }), /must not be a Proxy object/);
  assert.equal(proxyTraps, 0);
  assert.equal(identityCalls, 0);
  service.close();
});

test('rejects mutable or accessor-backed resources before asynchronous identity verification', async () => {
  let identityCalls = 0;
  let handlerCalls = 0;
  let getterCalls = 0;
  const { service } = createHarness({
    verifyPrincipal: async () => { identityCalls++; return { id: 'user-1' }; },
    actionHandlers: { read: async () => { handlerCalls++; return true; } },
  });

  const arrayResource = [];
  arrayResource.repository = 'owner/repo';
  arrayResource.branch = 'main';
  const accessorResource = { branch: 'main' };
  Object.defineProperty(accessorResource, 'repository', {
    enumerable: true,
    get() { getterCalls++; return 'owner/repo'; },
  });
  const classResource = new (class Resource {
    constructor() { this.repository = 'owner/repo'; this.branch = 'main'; }
  })();
  const extraFieldResource = {
    repository: 'owner/repo',
    branch: 'main',
    tenant: 'unexpected',
  };
  let proxyResourceTraps = 0;
  const proxyResource = new Proxy({ repository: 'owner/repo', branch: 'main' }, {
    getPrototypeOf() { proxyResourceTraps++; throw new Error('proxy trap invoked'); },
    ownKeys() { proxyResourceTraps++; throw new Error('proxy trap invoked'); },
    getOwnPropertyDescriptor() { proxyResourceTraps++; throw new Error('proxy trap invoked'); },
  });

  for (const [index, resource] of [
    arrayResource,
    accessorResource,
    classResource,
    extraFieldResource,
    proxyResource,
  ].entries()) {
    const result = await service.execute(makeRequest({
      requestId: 'invalid-resource-' + index,
      operation: 'read',
      resource,
    }));
    assert.equal(result.executed, false);
    assert.equal(result.decision, 'BLOCKED_UNVERIFIED');
  }

  await assert.rejects(() => service.issueApproval({
    request: makeRequest({ resource: arrayResource }),
    principalToken: 'token-user',
    approverToken: 'token-reviewer',
    expiresAt: new Date(Date.now() + 60_000).toISOString(),
  }), /Resource must be a plain object/);

  assert.equal(getterCalls, 0, 'resource getters must never be invoked');
  assert.equal(proxyResourceTraps, 0, 'Proxy traps must not run during resource snapshotting');
  assert.equal(identityCalls, 0, 'invalid resources must be rejected before identity verification');
  assert.equal(handlerCalls, 0, 'invalid resources must never reach trusted handlers');
  service.close();
});


test('approval issuance rolls back when its audit event cannot be persisted', async () => {
  const { service, db } = createHarness();
  const request = makeRequest();
  db.exec("CREATE TRIGGER reject_approval_audit BEFORE INSERT ON audit_events WHEN NEW.decision = 'APPROVAL_ISSUED' BEGIN SELECT RAISE(ABORT, 'audit unavailable'); END;");

  await assert.rejects(() => approve(service, request), /audit unavailable/);
  assert.equal(db.prepare('SELECT COUNT(*) AS n FROM approvals').get().n, 0);
  assert.equal(db.prepare('SELECT COUNT(*) AS n FROM audit_events').get().n, 0);

  db.exec('DROP TRIGGER reject_approval_audit');
  const approval = await approve(service, request);
  assert.equal(typeof approval.approvalToken, 'string');
  assert.equal(db.prepare('SELECT COUNT(*) AS n FROM approvals').get().n, 1);
  service.close();
});

test('failed pre-execution audit rolls back approval consumption and permits a safe retry', async () => {
  const { service, db, calls } = createHarness();
  const request = makeRequest();
  const approval = await approve(service, request);
  db.exec("CREATE TRIGGER reject_allow_audit BEFORE INSERT ON audit_events WHEN NEW.decision = 'ALLOW' BEGIN SELECT RAISE(ABORT, 'audit unavailable'); END;");

  const blocked = await service.execute({
    ...request,
    approvalToken: approval.approvalToken,
  });
  assert.equal(blocked.executed, false);
  assert.equal(calls.length, 0);
  assert.equal(
    db.prepare('SELECT consumed_at FROM approvals').get().consumed_at,
    null
  );
  assert.equal(
    db.prepare('SELECT COUNT(*) AS n FROM executions').get().n,
    0
  );

  db.exec('DROP TRIGGER reject_allow_audit');
  const retried = await service.execute({
    ...request,
    approvalToken: approval.approvalToken,
  });
  assert.equal(retried.executed, true);
  assert.equal(calls.length, 1);
  assert.notEqual(
    db.prepare('SELECT consumed_at FROM approvals').get().consumed_at,
    null
  );
  service.close();
});

test('rejects approval expiry beyond the maximum 24-hour window', async () => {
  const { service } = createHarness();
  await assert.rejects(() => approve(service, makeRequest(), {
    expiresAt: new Date(Date.now() + 24 * 60 * 60 * 1000 + 1000).toISOString(),
  }), /expiry must be within the next 24 hours/);
  service.close();
});


test('audit verification detects a deleted full prefix followed by new events', async () => {
  const { service, db } = createHarness();
  await service.execute(makeRequest({ operation: 'read' }));
  assert.deepEqual(service.verifyAuditChain(), { valid: true, checked: 2 });

  db.exec('DELETE FROM audit_events');
  await service.execute(makeRequest({ operation: 'read', requestId: 'req-after-wipe' }));

  const verification = service.verifyAuditChain();
  assert.deepEqual(verification, { valid: false, checked: 0 });
  assert.equal(
    db.prepare('SELECT sequence FROM audit_events ORDER BY sequence ASC LIMIT 1').get().sequence,
    3
  );
  service.close();
});


test('approval and audit state survive a service restart and prevent replay', async () => {
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'permission-restart-'));
  const databasePath = path.join(directory, 'restart.sqlite');
  const request = makeRequest();
  let first;
  try {
    first = createHarness({ db: new DatabaseSync(databasePath) });
    const approval = await approve(first.service, request);
    first.service.close();

    const second = createHarness({ db: new DatabaseSync(databasePath) });
    const resumed = await second.service.execute({
      ...request,
      approvalToken: approval.approvalToken,
    });
    assert.equal(resumed.executed, true);
    assert.deepEqual(second.service.verifyAuditChain(), { valid: true, checked: 3 });
    second.service.close();

    const third = createHarness({ db: new DatabaseSync(databasePath) });
    const replay = await third.service.execute({
      ...request,
      approvalToken: approval.approvalToken,
    });
    assert.equal(replay.executed, false);
    assert.match(replay.reason, /already consumed/);
    assert.deepEqual(third.service.verifyAuditChain(), { valid: true, checked: 4 });
    third.service.close();
  } finally {
    if (first) {
      try { first.service.close(); } catch {}
    }
    fs.rmSync(directory, { recursive: true, force: true });
  }
});


test('multiple service connections append a single valid audit chain', async () => {
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'permission-multi-connection-'));
  const databasePath = path.join(directory, 'shared-audit.sqlite');
  const first = createHarness({ db: new DatabaseSync(databasePath) });
  const second = createHarness({ db: new DatabaseSync(databasePath) });
  try {
    const requests = Array.from({ length: 24 }, (_, index) => ({
      ...makeRequest({
        requestId: 'multi-' + index,
        operation: 'read',
        action: { type: 'inspect', index },
      }),
    }));
    const results = await Promise.all(requests.map((request, index) =>
      (index % 2 === 0 ? first.service : second.service).execute(request)
    ));
    assert.equal(results.every((result) => result.executed), true);
    assert.deepEqual(first.service.verifyAuditChain(), { valid: true, checked: 48 });
    assert.deepEqual(second.service.verifyAuditChain(), { valid: true, checked: 48 });
    assert.equal(
      first.db.prepare('SELECT COUNT(*) AS n FROM audit_events').get().n,
      48
    );
  } finally {
    first.service.close();
    second.service.close();
    fs.rmSync(directory, { recursive: true, force: true });
  }
});


test('rollback failure does not replace the original approval transaction error', async () => {
  const rawDb = new DatabaseSync(':memory:');
  let injectRollbackFailure = true;
  const db = {
    prepare: rawDb.prepare.bind(rawDb),
    exec(sql) {
      if (sql === 'ROLLBACK' && injectRollbackFailure) {
        rawDb.exec(sql);
        injectRollbackFailure = false;
        throw new Error('rollback diagnostic failure');
      }
      return rawDb.exec(sql);
    },
    close: rawDb.close.bind(rawDb),
  };
  const { service } = createHarness({ db });
  rawDb.exec("CREATE TRIGGER fail_approval_audit BEFORE INSERT ON audit_events WHEN NEW.decision = 'APPROVAL_ISSUED' BEGIN SELECT RAISE(ABORT, 'primary transaction failure'); END");
  const request = makeRequest({ requestId: 'rollback-error-approval' });

  await assert.rejects(
    () => approve(service, request),
    (error) => {
      assert.match(error.message, /primary transaction failure/);
      assert.equal(error.rollbackError.message, 'rollback diagnostic failure');
      return true;
    }
  );
  assert.equal(rawDb.prepare('SELECT COUNT(*) AS n FROM approvals').get().n, 0);
  assert.equal(rawDb.prepare('SELECT COUNT(*) AS n FROM audit_events').get().n, 0);
  service.close();
});


test('commit failure rolls back approval issuance and preserves the commit error', async () => {
  const rawDb = new DatabaseSync(':memory:');
  let injectCommitFailure = true;
  const db = {
    prepare: rawDb.prepare.bind(rawDb),
    exec(sql) {
      if (sql === 'COMMIT' && injectCommitFailure) {
        injectCommitFailure = false;
        throw new Error('simulated commit failure');
      }
      return rawDb.exec(sql);
    },
    close: rawDb.close.bind(rawDb),
  };
  const { service } = createHarness({ db });
  const request = makeRequest({ requestId: 'commit-error-approval' });

  await assert.rejects(() => approve(service, request), /simulated commit failure/);
  assert.equal(rawDb.prepare('SELECT COUNT(*) AS n FROM approvals').get().n, 0);
  assert.equal(rawDb.prepare('SELECT COUNT(*) AS n FROM audit_events').get().n, 0);
  service.close();
});


test('worker threads initialize and append a valid audit chain across independent SQLite connections', async () => {
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'permission-worker-race-'));
  const databasePath = path.join(directory, 'worker-race.sqlite');
  const workerSource = `
    'use strict';
    const { parentPort, workerData } = require('node:worker_threads');
    const { DatabaseSync } = require('node:sqlite');
    const { AuthorizationService } = require(workerData.servicePath);
    const db = new DatabaseSync(workerData.databasePath);
    const service = new AuthorizationService({
      db,
      policy: { allowedRepositories: ['owner/repo'], allowedBranches: ['main'] },
      verifyPrincipal: async () => ({ id: 'worker-user' }),
      authorizeApprover: async () => false,
      actionHandlers: { read: async ({ requestId }) => requestId },
      signingKey: workerData.signingKey,
    });
    (async () => {
      for (let index = 0; index < workerData.count; index++) {
        const result = await service.execute({
          requestId: workerData.prefix + '-' + index,
          principalToken: 'worker-token',
          resource: { repository: 'owner/repo', branch: 'main' },
          operation: 'read',
          action: { type: 'worker-read', index },
        });
        if (!result.executed) throw new Error(result.reason);
      }
      service.close();
      parentPort.postMessage({ ok: true, count: workerData.count });
    })().catch((error) => {
      try { service.close(); } catch {}
      parentPort.postMessage({ ok: false, error: error.message });
    });
  `;

  const runWorker = (workerIndex) => new Promise((resolve, reject) => {
    const worker = new Worker(workerSource, {
      eval: true,
      workerData: {
        databasePath,
        servicePath: path.join(__dirname, '../src/authorization-service.js'),
        signingKey,
        prefix: 'worker-' + workerIndex,
        count: 12,
      },
    });
    let settled = false;
    worker.once('message', (message) => {
      settled = true;
      if (message.ok) resolve(message);
      else reject(new Error(message.error));
    });
    worker.once('error', (error) => {
      settled = true;
      reject(error);
    });
    worker.once('exit', (code) => {
      if (code !== 0 && !settled) reject(new Error('Worker exited with code ' + code));
    });
  });

  try {
    const settled = await Promise.allSettled([0, 1, 2].map(runWorker));
    const failures = settled.filter((item) => item.status === 'rejected');
    assert.deepEqual(failures, []);
    const outcomes = settled.map((item) => item.value);
    assert.equal(outcomes.reduce((sum, item) => sum + item.count, 0), 36);

    const verification = createHarness({ db: new DatabaseSync(databasePath) });
    assert.deepEqual(verification.service.verifyAuditChain(), { valid: true, checked: 72 });
    assert.equal(
      verification.db.prepare('SELECT COUNT(*) AS n FROM audit_events').get().n,
      72
    );
    verification.service.close();
  } finally {
    fs.rmSync(directory, { recursive: true, force: true });
  }
});


test('configures a bounded SQLite busy timeout by default and validates overrides', () => {
  const { service, db } = createHarness();
  assert.equal(db.prepare('PRAGMA busy_timeout').get().timeout, 5000);
  service.close();

  const custom = createHarness({ busyTimeoutMs: 1250 });
  assert.equal(custom.db.prepare('PRAGMA busy_timeout').get().timeout, 1250);
  custom.service.close();

  const invalidDb = new DatabaseSync(':memory:');
  assert.throws(() => new AuthorizationService({
    db: invalidDb,
    policy: { allowedRepositories: ['owner/repo'], allowedBranches: ['main'] },
    verifyPrincipal: async () => ({ id: 'user-1' }),
    authorizeApprover: async () => false,
    actionHandlers: { read: async () => true },
    signingKey,
    busyTimeoutMs: 60_001,
  }), /busy timeout must be an integer/);
  invalidDb.close();
});



test('rejects non-JSON action values without invoking accessors or trusted identity', async () => {
  let identityCalls = 0;
  let handlerCalls = 0;
  let getterCalls = 0;
  const { service } = createHarness({
    verifyPrincipal: async () => { identityCalls++; return { id: 'user-1' }; },
    actionHandlers: { read: async () => { handlerCalls++; return true; } },
  });

  const symbolProperty = { type: 'inspect' };
  symbolProperty[Symbol('hidden')] = 'value';
  const accessorProperty = { type: 'inspect' };
  Object.defineProperty(accessorProperty, 'payload', {
    enumerable: true,
    get() { getterCalls++; return 'must not run'; },
  });
  const extraArrayProperty = [1, 2];
  extraArrayProperty.extra = true;
  const sparseArray = [];
  sparseArray.length = 1;
  class CustomPayload { constructor() { this.value = 1; } }

  const invalidActions = [
    { type: 'inspect', payload: new Date() },
    { type: 'inspect', payload: new Map([['key', 'value']]) },
    { type: 'inspect', payload: new Set(['value']) },
    { type: 'inspect', payload: new CustomPayload() },
    { type: 'inspect', payload: Number.NaN },
    { type: 'inspect', payload: Number.POSITIVE_INFINITY },
    symbolProperty,
    accessorProperty,
    { type: 'inspect', payload: extraArrayProperty },
    { type: 'inspect', payload: sparseArray },
  ];

  for (const [index, action] of invalidActions.entries()) {
    const result = await service.execute(makeRequest({
      requestId: 'non-json-action-' + index,
      operation: 'read',
      action,
    }));
    assert.equal(result.executed, false, 'invalid action ' + index + ' must be rejected');
    assert.equal(result.decision, 'BLOCKED_UNVERIFIED');
  }

  assert.equal(getterCalls, 0, 'normalization must inspect descriptors without invoking getters');
  assert.equal(identityCalls, 0, 'invalid payloads must be rejected before identity verification');
  assert.equal(handlerCalls, 0, 'invalid payloads must never reach trusted handlers');
  service.close();
});

test('bounds action normalization before asynchronous identity verification', async () => {
  let identityCalls = 0;
  let handlerCalls = 0;
  const { service } = createHarness({
    verifyPrincipal: async () => { identityCalls++; return { id: 'user-1' }; },
    actionHandlers: { read: async () => { handlerCalls++; return true; } },
  });

  const tooLarge = { type: 'inspect', payload: 'x'.repeat(65_536) };
  const validNearLimit = { type: 'inspect', payload: 'x'.repeat(65_000) };
  const tooDeep = { type: 'inspect' };
  let cursor = tooDeep;
  for (let index = 0; index < 66; index++) {
    cursor.child = {};
    cursor = cursor.child;
  }
  const tooManyKeys = { type: 'inspect' };
  for (let index = 0; index < 2_050; index++) tooManyKeys['key-' + index] = index;
  const tooManyNodes = Array.from({ length: 10_001 }, () => null);
  const oversizedKey = { ['k'.repeat(65_537)]: true };
  const circular = { type: 'inspect' };
  circular.self = circular;
  let proxyActionTraps = 0;
  const proxyAction = new Proxy({ type: 'inspect' }, {
    getPrototypeOf() { proxyActionTraps++; throw new Error('proxy trap invoked'); },
    ownKeys() { proxyActionTraps++; throw new Error('proxy trap invoked'); },
    getOwnPropertyDescriptor() { proxyActionTraps++; throw new Error('proxy trap invoked'); },
  });

  for (const [index, action] of [tooLarge, tooDeep, tooManyKeys, tooManyNodes, oversizedKey, circular, proxyAction].entries()) {
    const result = await service.execute(makeRequest({
      requestId: 'bounded-action-' + index,
      operation: 'read',
      action,
    }));
    assert.equal(result.executed, false);
    assert.equal(result.decision, 'BLOCKED_UNVERIFIED');
  }

  await assert.rejects(() => service.issueApproval({
    request: makeRequest({ action: tooLarge }),
    principalToken: 'token-user',
    approverToken: 'token-reviewer',
    expiresAt: new Date(Date.now() + 60_000).toISOString(),
  }), /Action payload is too large/);
  assert.equal(identityCalls, 0, 'invalid actions must be rejected before identity-provider work');
  assert.equal(handlerCalls, 0, 'invalid actions must never reach trusted handlers');
  assert.equal(proxyActionTraps, 0, 'Proxy traps must not run during action normalization');

  const nearLimit = await service.execute(makeRequest({
    requestId: 'bounded-action-near-limit',
    operation: 'read',
    action: validNearLimit,
  }));
  assert.equal(nearLimit.executed, true, 'valid payloads below the serialized limit remain accepted');
  assert.equal(identityCalls, 1);
  assert.equal(handlerCalls, 1);
  service.close();
});


test('bounds request identifiers, resource fields, and credentials before trusted verification', async () => {
  const verifiedTokens = [];
  const { service, db } = createHarness({
    verifyPrincipal: async (token) => {
      verifiedTokens.push(token);
      return token === 'token-user' ? { id: 'user-1' } : null;
    },
  });

  const oversizedRequestId = await service.execute(makeRequest({ requestId: 'r'.repeat(129) }));
  assert.equal(oversizedRequestId.executed, false);
  assert.equal(verifiedTokens.length, 0);
  assert.equal(db.prepare('SELECT request_id FROM audit_events ORDER BY sequence DESC LIMIT 1').get().request_id, null);

  const oversizedToken = await service.execute(makeRequest({
    requestId: 'token-too-large',
    principalToken: 't'.repeat(8_193),
  }));
  assert.equal(oversizedToken.executed, false);
  assert.equal(verifiedTokens.length, 0);
  assert.equal(db.prepare('SELECT request_id FROM audit_events ORDER BY sequence DESC LIMIT 1').get().request_id, 'token-too-large');

  const oversizedRepository = await service.execute(makeRequest({
    requestId: 'repository-too-large',
    resource: { repository: 'r'.repeat(256), branch: 'main' },
  }));
  assert.equal(oversizedRepository.executed, false);
  assert.equal(verifiedTokens.length, 0);
  assert.equal(db.prepare('SELECT request_id FROM audit_events ORDER BY sequence DESC LIMIT 1').get().request_id, 'repository-too-large');

  await assert.rejects(() => service.issueApproval({
    request: makeRequest(),
    principalToken: 't'.repeat(8_193),
    approverToken: 'token-reviewer',
    expiresAt: new Date(Date.now() + 60_000).toISOString(),
  }), /Authentication token is too long/);
  assert.equal(verifiedTokens.length, 0);

  await assert.rejects(() => service.issueApproval({
    request: makeRequest(),
    principalToken: 'token-user',
    approverToken: 'token-reviewer',
    expiresAt: 'x'.repeat(65),
  }), /Approval expiry is too long/);
  assert.equal(verifiedTokens.length, 0, 'invalid expiry must be rejected before identity-provider work');
  service.close();
});

test('bounds approval tokens before signature processing', async () => {
  const { service, db, calls } = createHarness();
  const request = makeRequest();
  const approval = await approve(service, request);
  const result = await service.execute({
    ...request,
    approvalToken: 'a'.repeat(4_097),
  });
  assert.equal(result.executed, false);
  assert.equal(calls.length, 0);
  assert.equal(db.prepare('SELECT consumed_at FROM approvals').get().consumed_at, null);
  service.close();
});


test('reports in-doubt STARTED executions after a service restart without retrying them', async () => {
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'permission-in-doubt-'));
  const databasePath = path.join(directory, 'shared.sqlite');
  let markHandlerStarted;
  const handlerStarted = new Promise((resolve) => { markHandlerStarted = resolve; });
  const first = createHarness({
    db: new DatabaseSync(databasePath),
    actionHandlers: {
      read: async () => {
        markHandlerStarted();
        return new Promise(() => {});
      },
    },
  });

  const pendingExecution = first.service.execute(makeRequest({ operation: 'read' }));
  await handlerStarted;
  const initialStatus = first.service.getExecutionStatus('req-001');
  assert.equal(initialStatus.status, 'STARTED');
  assert.equal(initialStatus.completedAt, null);
  assert.equal(first.service.listUnresolvedExecutions()[0].requestId, 'req-001');
  first.service.close();

  let retryHandlerCalls = 0;
  const second = createHarness({
    db: new DatabaseSync(databasePath),
    actionHandlers: { read: async () => { retryHandlerCalls++; return 'must-not-run'; } },
  });
  assert.equal(second.service.getExecutionStatus('req-001').status, 'STARTED');
  const retry = await second.service.execute(makeRequest({ operation: 'read' }));
  assert.equal(retry.executed, false);
  assert.equal(retry.reason, 'Request ID has already been used');
  assert.equal(retryHandlerCalls, 0);
  assert.equal(second.service.listUnresolvedExecutions().length, 1);
  assert.equal(second.service.getExecutionStatus('missing-request'), null);
  assert.throws(() => second.service.listUnresolvedExecutions(0), /limit must be an integer/);
  second.service.close();
  fs.rmSync(directory, { recursive: true, force: true });
  void pendingExecution;
});


test('request IDs are globally unique across principals and service instances', async () => {
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'permission-global-request-id-'));
  const databasePath = path.join(directory, 'shared.sqlite');
  const first = createHarness({ db: new DatabaseSync(databasePath) });
  const second = createHarness({ db: new DatabaseSync(databasePath) });

  try {
    const original = await first.service.execute(makeRequest({
      requestId: 'globally-unique-request',
      operation: 'read',
    }));
    const collision = await second.service.execute(makeRequest({
      requestId: 'globally-unique-request',
      principalToken: 'token-other',
      operation: 'read',
    }));

    assert.equal(original.executed, true);
    assert.equal(collision.executed, false);
    assert.equal(collision.reason, 'Request ID has already been used');
    assert.equal(first.calls.length, 1);
    assert.equal(second.calls.length, 0);
    assert.equal(second.service.verifyAuditChain().valid, true);
  } finally {
    first.service.close();
    second.service.close();
    fs.rmSync(directory, { recursive: true, force: true });
  }
});


test('execution consistency binds an in-doubt audit marker to the authorized context', async () => {
  const { service, db } = createHarness({
    actionHandlers: {
      read: async () => { throw new Error('uncertain read outcome'); },
    },
  });
  const requestId = 'in-doubt-context-binding';
  const result = await service.execute(makeRequest({ requestId, operation: 'read' }));
  assert.equal(result.outcome, 'IN_DOUBT');
  assert.deepEqual(service.verifyExecutionConsistency(), { valid: true, checkedExecutions: 1 });

  db.prepare(
    "UPDATE audit_events SET action_hash = ? WHERE request_id = ? AND decision = 'EXECUTION_IN_DOUBT'"
  ).run('0'.repeat(64), requestId);
  const inconsistent = service.verifyExecutionConsistency();
  assert.equal(inconsistent.valid, false);
  assert.equal(inconsistent.requestId, requestId);
  service.close();
});


test('verifies completed and in-doubt execution outcomes against audit evidence', async () => {
  const { service, db } = createHarness({
    actionHandlers: {
      read: async ({ action }) => {
        if (action.type === 'fail') throw new Error('simulated handler failure');
        return 'ok';
      },
    },
  });
  await service.execute(makeRequest({ requestId: 'consistent-completed', operation: 'read' }));
  await service.execute(makeRequest({ requestId: 'consistent-in-doubt', operation: 'read', action: { type: 'fail' } }));
  assert.equal(service.getExecutionStatus('consistent-in-doubt').status, 'STARTED');
  assert.equal(db.prepare(
    "SELECT decision FROM audit_events WHERE request_id = ? ORDER BY sequence DESC LIMIT 1"
  ).get('consistent-in-doubt').decision, 'EXECUTION_IN_DOUBT');
  assert.deepEqual(service.verifyExecutionConsistency(), {
    valid: true,
    checkedExecutions: 2,
  });

  const checkpoint = service.getAuditCheckpoint();
  db.prepare("DELETE FROM audit_events WHERE request_id = ? AND decision = 'EXECUTION_IN_DOUBT'").run('consistent-in-doubt');
  assert.equal(service.verifyAuditChain().valid, true, 'a deleted newest suffix can leave a valid surviving prefix');
  assert.equal(service.verifyAuditChain(checkpoint).valid, false, 'an external checkpoint detects deletion of its anchored suffix');
  assert.deepEqual(service.verifyExecutionConsistency(), {
    valid: true,
    checkedExecutions: 2,
  }, 'a STARTED row without an in-doubt marker is indistinguishable from an interrupted handler');
  service.close();
});


test('execution consistency detects an orphaned ALLOW audit event', async () => {
  const { service, db } = createHarness();
  const requestId = 'orphaned-allow-consistency';
  const result = await service.execute(makeRequest({ requestId, operation: 'read' }));
  assert.equal(result.executed, true);
  assert.equal(service.verifyExecutionConsistency().valid, true);

  db.prepare("DELETE FROM audit_events WHERE request_id = ? AND decision = 'EXECUTED'")
    .run(requestId);
  db.prepare('DELETE FROM executions WHERE request_id = ?').run(requestId);

  const consistency = service.verifyExecutionConsistency();
  assert.deepEqual(consistency, {
    valid: false,
    issue: 'ALLOW audit event has no execution row',
    requestId,
  });
  service.close();
});


test('execution consistency detects terminal audit metadata that differs from authorization', async () => {
  const { service, db } = createHarness();
  const requestId = 'terminal-context-binding';
  await service.execute(makeRequest({ requestId, operation: 'read' }));

  const authorization = db.prepare(
    "SELECT * FROM audit_events WHERE request_id = ? AND decision = 'ALLOW'"
  ).get(requestId);
  const terminal = db.prepare(
    "SELECT * FROM audit_events WHERE request_id = ? AND decision = 'EXECUTED'"
  ).get(requestId);
  assert.ok(authorization);
  assert.ok(terminal);
  assert.deepEqual(service.verifyExecutionConsistency(), { valid: true, checkedExecutions: 1 });

  const mutations = [
    ['approver_id', 'forged-approver'],
    ['repository', 'other/repository'],
    ['branch', 'release'],
    ['operation', 'delete'],
    ['action_hash', '0'.repeat(64)],
  ];
  const update = (column, value) => db.prepare(
    'UPDATE audit_events SET ' + column + ' = ? WHERE request_id = ? AND decision = ?'
  ).run(value, requestId, 'EXECUTED');

  for (const [column, forgedValue] of mutations) {
    update(column, forgedValue);
    const result = service.verifyExecutionConsistency();
    assert.equal(result.valid, false, column + ' mismatch must be detected');
    assert.equal(result.requestId, requestId);
    update(column, terminal[column]);
    assert.deepEqual(service.verifyExecutionConsistency(), { valid: true, checkedExecutions: 1 });
  }

  service.close();
});


test('bounds trusted principal identifiers before audit and request binding', async () => {
  const { service, db, calls } = createHarness({
    verifyPrincipal: async (token) => ({ id: token === 'oversized-id' ? 'p'.repeat(256) : 'user-1' }),
  });
  const result = await service.execute(makeRequest({
    requestId: 'oversized-principal-id',
    principalToken: 'oversized-id',
    operation: 'read',
  }));
  assert.equal(result.executed, false);
  assert.match(result.reason, /Verified principal ID is too long/);
  assert.equal(calls.length, 0);
  assert.equal(db.prepare('SELECT principal_id FROM audit_events ORDER BY sequence DESC LIMIT 1').get().principal_id, null);
  service.close();
});


test('does not reserve request IDs for rejected pre-authorization attempts', async () => {
  const { service, calls, db } = createHarness();
  const denied = await service.execute(makeRequest({
    requestId: 'reusable-after-denial',
    operation: 'read',
    resource: { repository: 'owner/blocked', branch: 'main' },
  }));
  const authorized = await service.execute(makeRequest({
    requestId: 'reusable-after-denial',
    principalToken: 'token-other',
    operation: 'read',
  }));

  assert.equal(denied.executed, false);
  assert.equal(denied.reason, 'Repository is not allowlisted');
  assert.equal(authorized.executed, true);
  assert.equal(calls.length, 1);
  assert.deepEqual(
    db.prepare('SELECT principal_id, decision FROM audit_events WHERE request_id = ? ORDER BY sequence').all('reusable-after-denial').map((row) => ({ ...row })),
    [
      { principal_id: 'user-1', decision: 'DENY' },
      { principal_id: 'other-user', decision: 'ALLOW' },
      { principal_id: 'other-user', decision: 'EXECUTED' },
    ]
  );
  assert.deepEqual(service.verifyExecutionConsistency(), { valid: true, checkedExecutions: 1 });
  service.close();
});


test('exports and verifies an externally stored audit checkpoint against suffix truncation', async () => {
  const { service, db } = createHarness({
    actionHandlers: { read: async () => 'checkpointed' },
  });
  const emptyCheckpoint = service.getAuditCheckpoint();
  assert.deepEqual(emptyCheckpoint, { sequence: 0, timestamp: null, eventHash: null });
  assert.equal(service.verifyAuditChain(emptyCheckpoint).valid, true);

  await service.execute(makeRequest({ requestId: 'checkpointed-execution', operation: 'read' }));
  const checkpoint = service.getAuditCheckpoint();
  assert.equal(checkpoint.sequence, 2);
  assert.equal(service.verifyAuditChain(checkpoint).valid, true);

  db.prepare("DELETE FROM audit_events WHERE request_id = ? AND decision = 'EXECUTED'")
    .run('checkpointed-execution');
  assert.equal(service.verifyAuditChain().valid, true, 'the surviving prefix remains internally valid');
  const anchoredVerification = service.verifyAuditChain(checkpoint);
  assert.equal(anchoredVerification.valid, false);
  assert.match(anchoredVerification.issue, /shorter than the external checkpoint/);
  assert.equal(service.verifyExecutionConsistency().valid, false);
  assert.equal(service.verifyAuditChain({ sequence: -1, timestamp: null, eventHash: null }).valid, false);
  service.close();
});
