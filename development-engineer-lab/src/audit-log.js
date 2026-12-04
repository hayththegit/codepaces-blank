'use strict';

const ALLOWED_DECISIONS = new Set([
  'ALLOW',
  'DENY',
  'REQUIRE_APPROVAL',
  'BLOCKED_UNVERIFIED',
]);

function createAuditRecord(request, authorization, timestamp = new Date().toISOString()) {
  if (!request || typeof request !== 'object' || Array.isArray(request)) {
    throw new TypeError('Invalid audit request');
  }

  if (!authorization || !ALLOWED_DECISIONS.has(authorization.decision)) {
    throw new TypeError('Invalid authorization decision');
  }

  if (!Number.isFinite(Date.parse(timestamp))) {
    throw new TypeError('Invalid timestamp');
  }

  const principal = request.principal || {};
  const resource = request.resource || {};

  return Object.freeze({
    timestamp,
    requestId: typeof request.requestId === 'string' ? request.requestId : null,
    principalId: typeof principal.id === 'string' ? principal.id : null,
    repository: typeof resource.repository === 'string' ? resource.repository : null,
    branch: typeof resource.branch === 'string' ? resource.branch : null,
    operation: typeof request.operation === 'string' ? request.operation : null,
    decision: authorization.decision,
    reason: String(authorization.reason || 'No reason supplied').slice(0, 300),
  });
}

module.exports = { createAuditRecord };
