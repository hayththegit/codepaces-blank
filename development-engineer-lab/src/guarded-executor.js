'use strict';

const {
  DECISIONS,
  evaluateAuthorization,
} = require('./permission-engine');

/**
 * @deprecated Compatibility-only helper. It accepts caller-controlled policy,
 * identity assertions, and an arbitrary callback; it is not a security boundary.
 * Use AuthorizationService with trusted server-side handlers instead.
 */
async function guardedExecute(request, policy, executor, now = Date.now()) {
  if (typeof executor !== 'function') {
    return {
      executed: false,
      decision: DECISIONS.BLOCKED_UNVERIFIED,
      reason: 'Executor is not a function',
    };
  }

  let authorization;

  try {
    authorization = evaluateAuthorization(request, policy, now);
  } catch {
    return {
      executed: false,
      decision: DECISIONS.BLOCKED_UNVERIFIED,
      reason: 'Authorization evaluation failed',
    };
  }

  if (authorization.decision !== DECISIONS.ALLOW) {
    return {
      executed: false,
      decision: authorization.decision,
      reason: authorization.reason,
    };
  }

  try {
    const value = await executor();

    return {
      executed: true,
      decision: DECISIONS.ALLOW,
      value,
    };
  } catch {
    return {
      executed: false,
      decision: DECISIONS.BLOCKED_UNVERIFIED,
      reason: 'Execution failed',
    };
  }
}

module.exports = { guardedExecute };
