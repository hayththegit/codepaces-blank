'use strict';

const DECISIONS = Object.freeze({
  ALLOW: 'ALLOW',
  DENY: 'DENY',
  REQUIRE_APPROVAL: 'REQUIRE_APPROVAL',
  BLOCKED_UNVERIFIED: 'BLOCKED_UNVERIFIED',
});

const KNOWN_OPERATIONS = new Set([
  'read',
  'create',
  'update',
  'delete',
  'execute',
  'publish',
  'deploy',
  'manage_permissions',
]);

const NEVER_ALLOWED_BY_DEFAULT = new Set([
  'publish',
  'deploy',
  'manage_permissions',
]);

const WRITE_OPERATIONS = new Set([
  'create',
  'update',
  'delete',
  'execute',
]);

function result(decision, reason) {
  return Object.freeze({ decision, reason });
}

/**
 * @deprecated Compatibility-only helper. It trusts caller-supplied identity
 * and policy data; it must not be used as a security enforcement boundary.
 * Use AuthorizationService with trusted server-side adapters instead.
 */
function evaluateAuthorization(request, policy = {}, now = Date.now()) {
  if (!request || typeof request !== 'object' || Array.isArray(request)) {
    return result(DECISIONS.BLOCKED_UNVERIFIED, 'Invalid request');
  }

  const { principal, resource, operation, requestId, approval } = request;

  if (
    !principal ||
    typeof principal.id !== 'string' ||
    !principal.id.trim() ||
    principal.authenticated !== true
  ) {
    return result(DECISIONS.BLOCKED_UNVERIFIED, 'Identity not verified');
  }

  if (
    !resource ||
    typeof resource.repository !== 'string' ||
    !resource.repository.trim() ||
    typeof resource.branch !== 'string' ||
    !resource.branch.trim()
  ) {
    return result(DECISIONS.BLOCKED_UNVERIFIED, 'Resource not verified');
  }

  if (typeof operation !== 'string' || !KNOWN_OPERATIONS.has(operation)) {
    return result(DECISIONS.BLOCKED_UNVERIFIED, 'Unknown operation');
  }

  if (NEVER_ALLOWED_BY_DEFAULT.has(operation)) {
    return result(DECISIONS.DENY, 'Operation prohibited by default policy');
  }

  const repositories = policy.allowedRepositories;
  const branches = policy.allowedBranches;

  if (
    !Array.isArray(repositories) ||
    !repositories.includes(resource.repository)
  ) {
    return result(DECISIONS.DENY, 'Repository is not allowlisted');
  }

  if (
    !Array.isArray(branches) ||
    !branches.includes(resource.branch)
  ) {
    return result(DECISIONS.DENY, 'Branch is not allowlisted');
  }

  if (operation === 'read') {
    return result(DECISIONS.ALLOW, 'Read access allowed by policy');
  }

  if (!WRITE_OPERATIONS.has(operation)) {
    return result(DECISIONS.BLOCKED_UNVERIFIED, 'No policy for operation');
  }

  if (typeof requestId !== 'string' || !requestId.trim()) {
    return result(DECISIONS.BLOCKED_UNVERIFIED, 'Request ID required');
  }

  if (!approval) {
    return result(DECISIONS.REQUIRE_APPROVAL, 'Explicit approval required');
  }

  const expiresAt = Date.parse(approval.expiresAt);

  const approvalMatches =
    approval.approved === true &&
    typeof approval.approverId === 'string' &&
    approval.approverId.trim() !== '' &&
    approval.approverId !== principal.id &&
    approval.requestId === requestId &&
    approval.principalId === principal.id &&
    approval.repository === resource.repository &&
    approval.branch === resource.branch &&
    approval.operation === operation &&
    Number.isFinite(expiresAt) &&
    expiresAt > now;

  if (!approvalMatches) {
    return result(
      DECISIONS.BLOCKED_UNVERIFIED,
      'Approval missing, invalid, expired or not bound to this request'
    );
  }

  return result(DECISIONS.ALLOW, 'Valid independent approval');
}

module.exports = {
  DECISIONS,
  evaluateAuthorization,
};
