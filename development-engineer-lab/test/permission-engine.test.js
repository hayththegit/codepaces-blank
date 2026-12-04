'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');

const {
  DECISIONS,
  evaluateAuthorization,
} = require('../src/permission-engine');

const NOW = Date.parse('2026-12-01T20:00:00.000Z');

const policy = {
  allowedRepositories: ['owner/test-repo'],
  allowedBranches: ['main', 'develop'],
};

function request(overrides = {}) {
  return {
    principal: {
      id: 'user-1',
      authenticated: true,
    },
    resource: {
      repository: 'owner/test-repo',
      branch: 'main',
    },
    operation: 'read',
    requestId: 'request-123',
    ...overrides,
  };
}

function validApproval(overrides = {}) {
  return {
    approved: true,
    approverId: 'reviewer-2',
    requestId: 'request-123',
    principalId: 'user-1',
    repository: 'owner/test-repo',
    branch: 'main',
    operation: 'update',
    expiresAt: '2026-12-01T21:00:00.000Z',
    ...overrides,
  };
}

test('allows read on an allowlisted repository and branch', () => {
  assert.equal(
    evaluateAuthorization(request(), policy, NOW).decision,
    DECISIONS.ALLOW
  );
});

test('blocks unauthenticated identities', () => {
  const input = request({
    principal: { id: 'user-1', authenticated: false },
  });

  assert.equal(
    evaluateAuthorization(input, policy, NOW).decision,
    DECISIONS.BLOCKED_UNVERIFIED
  );
});

test('denies repositories outside the allowlist', () => {
  const input = request({
    resource: { repository: 'owner/other', branch: 'main' },
  });

  assert.equal(
    evaluateAuthorization(input, policy, NOW).decision,
    DECISIONS.DENY
  );
});

test('denies branches outside the allowlist', () => {
  const input = request({
    resource: { repository: 'owner/test-repo', branch: 'production' },
  });

  assert.equal(
    evaluateAuthorization(input, policy, NOW).decision,
    DECISIONS.DENY
  );
});

test('requires approval for write operations', () => {
  const input = request({ operation: 'update' });

  assert.equal(
    evaluateAuthorization(input, policy, NOW).decision,
    DECISIONS.REQUIRE_APPROVAL
  );
});

test('allows an update with a valid independent approval', () => {
  const input = request({
    operation: 'update',
    approval: validApproval(),
  });

  assert.equal(
    evaluateAuthorization(input, policy, NOW).decision,
    DECISIONS.ALLOW
  );
});

test('blocks expired approvals', () => {
  const input = request({
    operation: 'update',
    approval: validApproval({
      expiresAt: '2026-12-01T19:00:00.000Z',
    }),
  });

  assert.equal(
    evaluateAuthorization(input, policy, NOW).decision,
    DECISIONS.BLOCKED_UNVERIFIED
  );
});

test('blocks self-approval', () => {
  const input = request({
    operation: 'update',
    approval: validApproval({ approverId: 'user-1' }),
  });

  assert.equal(
    evaluateAuthorization(input, policy, NOW).decision,
    DECISIONS.BLOCKED_UNVERIFIED
  );
});

test('blocks approval bound to another operation', () => {
  const input = request({
    operation: 'delete',
    approval: validApproval(),
  });

  assert.equal(
    evaluateAuthorization(input, policy, NOW).decision,
    DECISIONS.BLOCKED_UNVERIFIED
  );
});

test('denies publish, deploy and permission-management by default', () => {
  for (const operation of ['publish', 'deploy', 'manage_permissions']) {
    const input = request({ operation });

    assert.equal(
      evaluateAuthorization(input, policy, NOW).decision,
      DECISIONS.DENY
    );
  }
});

test('blocks unknown operations', () => {
  const input = request({ operation: 'transfer_ownership' });

  assert.equal(
    evaluateAuthorization(input, policy, NOW).decision,
    DECISIONS.BLOCKED_UNVERIFIED
  );
});

test('blocks write requests without a request ID', () => {
  const input = request({ operation: 'update', requestId: '' });

  assert.equal(
    evaluateAuthorization(input, policy, NOW).decision,
    DECISIONS.BLOCKED_UNVERIFIED
  );
});

test('blocks null and array requests', () => {
  assert.equal(
    evaluateAuthorization(null, policy, NOW).decision,
    DECISIONS.BLOCKED_UNVERIFIED
  );

  assert.equal(
    evaluateAuthorization([], policy, NOW).decision,
    DECISIONS.BLOCKED_UNVERIFIED
  );
});

test('blocks empty principal identifiers', () => {
  const input = request({
    principal: { id: '   ', authenticated: true },
  });

  assert.equal(
    evaluateAuthorization(input, policy, NOW).decision,
    DECISIONS.BLOCKED_UNVERIFIED
  );
});

test('blocks missing policy configuration', () => {
  assert.equal(
    evaluateAuthorization(request(), {}, NOW).decision,
    DECISIONS.DENY
  );
});

test('blocks approval bound to another request', () => {
  const input = request({
    operation: 'update',
    approval: validApproval({ requestId: 'different-request' }),
  });

  assert.equal(
    evaluateAuthorization(input, policy, NOW).decision,
    DECISIONS.BLOCKED_UNVERIFIED
  );
});

test('blocks approval bound to another principal', () => {
  const input = request({
    operation: 'update',
    approval: validApproval({ principalId: 'another-user' }),
  });

  assert.equal(
    evaluateAuthorization(input, policy, NOW).decision,
    DECISIONS.BLOCKED_UNVERIFIED
  );
});

test('blocks approval bound to another repository', () => {
  const input = request({
    operation: 'update',
    approval: validApproval({ repository: 'owner/other-repo' }),
  });

  assert.equal(
    evaluateAuthorization(input, policy, NOW).decision,
    DECISIONS.BLOCKED_UNVERIFIED
  );
});

test('blocks approval bound to another branch', () => {
  const input = request({
    operation: 'update',
    approval: validApproval({ branch: 'develop' }),
  });

  assert.equal(
    evaluateAuthorization(input, policy, NOW).decision,
    DECISIONS.BLOCKED_UNVERIFIED
  );
});

test('blocks approvals with invalid expiration dates', () => {
  const input = request({
    operation: 'update',
    approval: validApproval({ expiresAt: 'not-a-date' }),
  });

  assert.equal(
    evaluateAuthorization(input, policy, NOW).decision,
    DECISIONS.BLOCKED_UNVERIFIED
  );
});

test('blocks approvals expiring exactly at the current time', () => {
  const input = request({
    operation: 'update',
    approval: validApproval({
      expiresAt: new Date(NOW).toISOString(),
    }),
  });

  assert.equal(
    evaluateAuthorization(input, policy, NOW).decision,
    DECISIONS.BLOCKED_UNVERIFIED
  );
});

const { guardedExecute } = require('../src/guarded-executor');

test('guarded executor executes an authorized read', async () => {
  let calls = 0;

  const result = await guardedExecute(
    request(),
    policy,
    async () => {
      calls++;
      return 'read-result';
    },
    NOW
  );

  assert.equal(result.executed, true);
  assert.equal(result.value, 'read-result');
  assert.equal(calls, 1);
});

test('guarded executor never executes a denied request', async () => {
  let calls = 0;

  const result = await guardedExecute(
    request({
      resource: { repository: 'owner/other', branch: 'main' },
    }),
    policy,
    async () => {
      calls++;
    },
    NOW
  );

  assert.equal(result.executed, false);
  assert.equal(result.decision, DECISIONS.DENY);
  assert.equal(calls, 0);
});

test('guarded executor never executes without approval', async () => {
  let calls = 0;

  const result = await guardedExecute(
    request({ operation: 'update' }),
    policy,
    async () => {
      calls++;
    },
    NOW
  );

  assert.equal(result.executed, false);
  assert.equal(result.decision, DECISIONS.REQUIRE_APPROVAL);
  assert.equal(calls, 0);
});

test('guarded executor blocks a missing executor', async () => {
  const result = await guardedExecute(request(), policy, null, NOW);

  assert.equal(result.executed, false);
  assert.equal(result.decision, DECISIONS.BLOCKED_UNVERIFIED);
});

test('guarded executor catches execution errors', async () => {
  const result = await guardedExecute(
    request(),
    policy,
    async () => {
      throw new Error('Simulated failure');
    },
    NOW
  );

  assert.equal(result.executed, false);
  assert.equal(result.decision, DECISIONS.BLOCKED_UNVERIFIED);
});



const { createAuditRecord } = require('../src/audit-log');

test('audit record contains authorization decision and context', () => {
  const record = createAuditRecord(
    request(),
    { decision: DECISIONS.ALLOW, reason: 'Read allowed' },
    '2026-12-01T20:00:00.000Z'
  );

  assert.equal(record.decision, DECISIONS.ALLOW);
  assert.equal(record.principalId, 'user-1');
  assert.equal(record.repository, 'owner/test-repo');
});

test('audit record excludes arbitrary secret fields', () => {
  const input = request({
    password: 'secret-password',
    apiKey: 'secret-api-key',
  });

  const record = createAuditRecord(
    input,
    { decision: DECISIONS.DENY, reason: 'Denied' }
  );

  assert.equal('password' in record, false);
  assert.equal('apiKey' in record, false);
  assert.equal(JSON.stringify(record).includes('secret-password'), false);
  assert.equal(JSON.stringify(record).includes('secret-api-key'), false);
});

test('audit record rejects unknown decisions', () => {
  assert.throws(
    () => createAuditRecord(request(), { decision: 'BYPASS' }),
    /Invalid authorization decision/
  );
});

test('audit record rejects invalid timestamps', () => {
  assert.throws(
    () => createAuditRecord(
      request(),
      { decision: DECISIONS.DENY },
      'invalid-date'
    ),
    /Invalid timestamp/
  );
});

test('audit record limits reason length', () => {
  const record = createAuditRecord(
    request(),
    { decision: DECISIONS.DENY, reason: 'x'.repeat(1000) }
  );

  assert.equal(record.reason.length, 300);
});

test('audit record is immutable', () => {
  const record = createAuditRecord(
    request(),
    { decision: DECISIONS.ALLOW }
  );

  assert.equal(Object.isFrozen(record), true);
});
