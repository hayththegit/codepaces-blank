'use strict';

const crypto = require('node:crypto');
const { types: utilTypes } = require('node:util');

const WRITE_OPERATIONS = new Set(['create', 'update', 'delete', 'execute']);
const FORBIDDEN_OPERATIONS = new Set([
  'publish',
  'deploy',
  'manage_permissions',
  'merge',
  'push',
  'share',
]);

const ACTION_LIMITS = Object.freeze({
  maxSerializedLength: 65_536,
  maxDepth: 64,
  maxNodes: 10_000,
  maxObjectKeys: 2_048,
});

const INPUT_LIMITS = Object.freeze({
  requestId: 128,
  principalToken: 8_192,
  approvalToken: 4_096,
  repository: 255,
  branch: 1_024,
  operation: 64,
  expiresAt: 64,
  principalId: 255,
});

function stableStringify(value, limits = {}) {
  const maxLength = limits.maxSerializedLength ?? Infinity;
  const maxDepth = limits.maxDepth ?? Infinity;
  const maxNodes = limits.maxNodes ?? Infinity;
  const maxObjectKeys = limits.maxObjectKeys ?? Infinity;
  const state = { length: 0, nodes: 0, seen: new WeakSet(), parts: [] };

  function append(part) {
    state.length += part.length;
    if (state.length > maxLength) throw new TypeError('Action payload is too large');
    state.parts.push(part);
  }

  function encode(input, depth) {
    state.nodes++;
    if (state.nodes > maxNodes) throw new TypeError('Action payload contains too many values');
    if (depth > maxDepth) throw new TypeError('Action payload is nested too deeply');

    if (input === null) {
      append('null');
      return;
    }

    const inputType = typeof input;
    if (inputType === 'string') {
      if (input.length > maxLength) throw new TypeError('Action payload is too large');
      append(JSON.stringify(input));
      return;
    }
    if (inputType === 'boolean') {
      append(input ? 'true' : 'false');
      return;
    }
    if (inputType === 'number') {
      if (!Number.isFinite(input)) {
        throw new TypeError('Action payload must contain only finite JSON numbers');
      }
      append(JSON.stringify(input));
      return;
    }
    if (inputType !== 'object') {
      throw new TypeError('Action payload must contain only JSON values');
    }
    if (utilTypes.isProxy(input)) {
      throw new TypeError('Action payload must not contain Proxy objects');
    }

    if (state.seen.has(input)) throw new TypeError('Action payload must not contain circular references');
    state.seen.add(input);
    try {
      if (Array.isArray(input)) {
        if (input.length > maxNodes - state.nodes) {
          throw new TypeError('Action payload contains too many values');
        }
        const ownKeys = Reflect.ownKeys(input);
        if (ownKeys.length !== input.length + 1 ||
            ownKeys.some((key) => key !== 'length' &&
              (typeof key !== 'string' || !/^(0|[1-9]\d*)$/.test(key) ||
               Number(key) >= input.length || Number(key) > 4_294_967_294))) {
          throw new TypeError('Action arrays must not contain holes or extra properties');
        }

        append('[');
        for (let index = 0; index < input.length; index++) {
          if (index > 0) append(',');
          const descriptor = Object.getOwnPropertyDescriptor(input, String(index));
          if (!descriptor || !descriptor.enumerable ||
              !Object.prototype.hasOwnProperty.call(descriptor, 'value')) {
            throw new TypeError('Action arrays must contain enumerable data values only');
          }
          encode(descriptor.value, depth + 1);
        }
        append(']');
        return;
      }

      const prototype = Object.getPrototypeOf(input);
      if (prototype !== Object.prototype && prototype !== null) {
        throw new TypeError('Action payload objects must be plain JSON objects');
      }

      const ownKeys = Reflect.ownKeys(input);
      if (ownKeys.length > maxObjectKeys) {
        throw new TypeError('Action object contains too many properties');
      }
      if (ownKeys.some((key) => typeof key !== 'string')) {
        throw new TypeError('Action payload must not contain symbol properties');
      }

      const keys = ownKeys.sort();
      const entries = keys.map((key) => {
        if (key.length > maxLength) throw new TypeError('Action payload is too large');
        const descriptor = Object.getOwnPropertyDescriptor(input, key);
        if (!descriptor || !descriptor.enumerable ||
            !Object.prototype.hasOwnProperty.call(descriptor, 'value')) {
          throw new TypeError('Action objects must contain enumerable data properties only');
        }
        return [key, descriptor.value];
      });

      append('{');
      for (let index = 0; index < entries.length; index++) {
        if (index > 0) append(',');
        const [key, entryValue] = entries[index];
        append(JSON.stringify(key));
        append(':');
        encode(entryValue, depth + 1);
      }
      append('}');
    } finally {
      state.seen.delete(input);
    }
  }

  encode(value, 0);
  return state.parts.join('');
}

function sha256(value) {
  return crypto.createHash('sha256').update(value).digest('hex');
}

function hmac(secret, value) {
  return crypto.createHmac('sha256', secret).update(value).digest('base64url');
}

function safeEqual(left, right) {
  if (typeof left !== 'string' || typeof right !== 'string') return false;
  const a = Buffer.from(left);
  const b = Buffer.from(right);
  return a.length === b.length && crypto.timingSafeEqual(a, b);
}

function requireString(value, label, maxLength = Number.MAX_SAFE_INTEGER) {
  if (typeof value !== 'string' || !value.trim()) {
    throw new TypeError(label + ' is required');
  }
  if (value.length > maxLength) throw new TypeError(label + ' is too long');
  return value;
}

function deepFreeze(value) {
  if (value && typeof value === 'object' && !Object.isFrozen(value)) {
    for (const child of Object.values(value)) deepFreeze(child);
    Object.freeze(value);
  }
  return value;
}

function normalizeAction(action) {
  if (action && typeof action === 'object' && utilTypes.isProxy(action)) {
    throw new TypeError('Action payload must not contain Proxy objects');
  }
  if (!action || typeof action !== 'object' || Array.isArray(action)) {
    throw new TypeError('A typed action object is required');
  }
  const serialized = stableStringify(action, ACTION_LIMITS);
  return deepFreeze(JSON.parse(serialized));
}

function snapshotResource(resource) {
  if (!resource || typeof resource !== 'object') {
    throw new TypeError('Resource must be a plain object');
  }
  if (utilTypes.isProxy(resource)) {
    throw new TypeError('Resource must not be a Proxy object');
  }
  if (Array.isArray(resource)) {
    throw new TypeError('Resource must be a plain object');
  }
  const prototype = Object.getPrototypeOf(resource);
  if (prototype !== Object.prototype && prototype !== null) {
    throw new TypeError('Resource must be a plain object');
  }

  const keys = Reflect.ownKeys(resource);
  if (keys.length !== 2 || keys.some((key) => key !== 'repository' && key !== 'branch')) {
    throw new TypeError('Resource must contain only repository and branch');
  }

  const repository = Object.getOwnPropertyDescriptor(resource, 'repository');
  const branch = Object.getOwnPropertyDescriptor(resource, 'branch');
  if (!repository || !repository.enumerable ||
      !Object.prototype.hasOwnProperty.call(repository, 'value') ||
      !branch || !branch.enumerable ||
      !Object.prototype.hasOwnProperty.call(branch, 'value')) {
    throw new TypeError('Resource must contain enumerable data properties only');
  }

  return Object.freeze({
    repository: requireString(repository.value, 'Repository', INPUT_LIMITS.repository),
    branch: requireString(branch.value, 'Branch', INPUT_LIMITS.branch),
  });
}

function snapshotPlainRecord(value, label, allowedKeys, requiredKeys = allowedKeys) {
  if (!value || typeof value !== 'object' || Array.isArray(value)) {
    throw new TypeError(label + ' must be a plain object');
  }
  if (utilTypes.isProxy(value)) {
    throw new TypeError(label + ' must not be a Proxy object');
  }
  const prototype = Object.getPrototypeOf(value);
  if (prototype !== Object.prototype && prototype !== null) {
    throw new TypeError(label + ' must be a plain object');
  }

  const keys = Reflect.ownKeys(value);
  if (keys.some((key) => typeof key !== 'string') ||
      keys.some((key) => !allowedKeys.includes(key)) ||
      requiredKeys.some((key) => !keys.includes(key))) {
    throw new TypeError(label + ' contains missing or unsupported properties');
  }

  const snapshot = Object.create(null);
  for (const key of keys) {
    const descriptor = Object.getOwnPropertyDescriptor(value, key);
    if (!descriptor || !descriptor.enumerable ||
        !Object.prototype.hasOwnProperty.call(descriptor, 'value')) {
      throw new TypeError(label + ' must contain enumerable data properties only');
    }
    snapshot[key] = descriptor.value;
  }
  return Object.freeze(snapshot);
}

function requestBinding(request, principalId) {
  return sha256(stableStringify({
    requestId: request.requestId,
    principalId,
    resource: request.resource,
    operation: request.operation,
    action: normalizeAction(request.action),
  }));
}

class AuthorizationService {
  #db;
  #policy;
  #verifyPrincipal;
  #authorizeApprover;
  #actionHandlers;
  #signingKey;
  #auditKey;

  constructor({ db, policy, verifyPrincipal, authorizeApprover, actionHandlers, signingKey, busyTimeoutMs = 5000 }) {
    if (!db || typeof db.prepare !== 'function' || typeof db.exec !== 'function') {
      throw new TypeError('A SQLite-compatible database connection is required');
    }
    if (!policy || !Array.isArray(policy.allowedRepositories) ||
        !Array.isArray(policy.allowedBranches)) {
      throw new TypeError('Explicit repository and branch allowlists are required');
    }
    if (typeof verifyPrincipal !== 'function') {
      throw new TypeError('A trusted principal verifier is required');
    }
    if (typeof authorizeApprover !== 'function') {
      throw new TypeError('A trusted approver authorization policy is required');
    }
    if (!actionHandlers || typeof actionHandlers !== 'object') {
      throw new TypeError('A trusted action-handler registry is required');
    }
    if (typeof signingKey !== 'string' || Buffer.byteLength(signingKey) < 32) {
      throw new TypeError('A signing key of at least 32 bytes is required');
    }
    if (!Number.isSafeInteger(busyTimeoutMs) || busyTimeoutMs < 0 || busyTimeoutMs > 60_000) {
      throw new TypeError('SQLite busy timeout must be an integer between 0 and 60000 ms');
    }

    this.#db = db;
    this.#policy = Object.freeze({
      allowedRepositories: Object.freeze([...policy.allowedRepositories]),
      allowedBranches: Object.freeze([...policy.allowedBranches]),
    });
    this.#verifyPrincipal = verifyPrincipal;
    this.#authorizeApprover = authorizeApprover;
    this.#actionHandlers = Object.freeze({ ...actionHandlers });
    this.#signingKey = signingKey;
    this.#auditKey = crypto.createHmac('sha256', signingKey)
      .update('development-engineer:audit-chain-key:v1').digest();

    this.#db.exec(`
      PRAGMA busy_timeout = ${busyTimeoutMs};
      PRAGMA foreign_keys = ON;
      CREATE TABLE IF NOT EXISTS approvals (
        approval_id TEXT PRIMARY KEY,
        token_hash TEXT NOT NULL UNIQUE,
        request_binding TEXT NOT NULL,
        approver_id TEXT NOT NULL,
        expires_at INTEGER NOT NULL,
        consumed_at INTEGER
      );
      CREATE TABLE IF NOT EXISTS executions (
        request_id TEXT PRIMARY KEY,
        request_binding TEXT NOT NULL,
        status TEXT NOT NULL CHECK (status IN ('STARTED', 'COMPLETED', 'FAILED')),
        started_at INTEGER NOT NULL,
        completed_at INTEGER
      );
      CREATE TABLE IF NOT EXISTS audit_events (
        sequence INTEGER PRIMARY KEY AUTOINCREMENT,
        event_id TEXT NOT NULL UNIQUE,
        timestamp TEXT NOT NULL,
        request_id TEXT,
        principal_id TEXT,
        approver_id TEXT,
        repository TEXT,
        branch TEXT,
        operation TEXT,
        decision TEXT NOT NULL,
        reason TEXT NOT NULL,
        action_hash TEXT,
        previous_hash TEXT,
        event_hash TEXT NOT NULL
      );
    `);
    // Security-sensitive dependencies must not be replaceable after construction.
    Object.freeze(this);
  }

  async #principal(token) {
    requireString(token, 'Authentication token', INPUT_LIMITS.principalToken);
    let principal;
    try {
      principal = await this.#verifyPrincipal(token);
    } catch {
      throw new Error('Trusted identity verification failed');
    }
    if (!principal || typeof principal.id !== 'string' || !principal.id.trim()) {
      throw new Error('Trusted identity verification failed');
    }
    const id = requireString(principal.id, 'Verified principal ID', INPUT_LIMITS.principalId).trim();
    return Object.freeze({ id });
  }

  #validateTarget(request) {
    requireString(request.requestId, 'Request ID', INPUT_LIMITS.requestId);
    if (!request.resource || typeof request.resource !== 'object') {
      throw new TypeError('Resource is required');
    }
    const repository = requireString(request.resource.repository, 'Repository', INPUT_LIMITS.repository);
    const branch = requireString(request.resource.branch, 'Branch', INPUT_LIMITS.branch);
    const operation = requireString(request.operation, 'Operation', INPUT_LIMITS.operation);

    if (FORBIDDEN_OPERATIONS.has(operation)) {
      throw new Error('Operation is prohibited by default policy');
    }
    if (!this.#policy.allowedRepositories.includes(repository)) {
      throw new Error('Repository is not allowlisted');
    }
    if (!this.#policy.allowedBranches.includes(branch)) {
      throw new Error('Branch is not allowlisted');
    }
    if (!['read', ...WRITE_OPERATIONS].includes(operation)) {
      throw new Error('Unknown or unsupported operation');
    }
    return Object.freeze({ repository, branch, operation });
  }

  #appendAudit(event) {
    const previous = this.#db.prepare(
      'SELECT event_hash FROM audit_events ORDER BY sequence DESC LIMIT 1'
    ).get();
    const record = {
      eventId: crypto.randomUUID(),
      timestamp: new Date().toISOString(),
      requestId: event.requestId || null,
      principalId: event.principalId || null,
      approverId: event.approverId || null,
      repository: event.repository || null,
      branch: event.branch || null,
      operation: event.operation || null,
      decision: event.decision,
      reason: String(event.reason || '').slice(0, 300),
      actionHash: event.actionHash || null,
      previousHash: previous ? previous.event_hash : null,
    };
    const eventHash = hmac(this.#auditKey, 'audit-chain-v1:' + stableStringify(record));
    this.#db.prepare(`
      INSERT INTO audit_events (
        event_id, timestamp, request_id, principal_id, approver_id,
        repository, branch, operation, decision, reason, action_hash,
        previous_hash, event_hash
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    `).run(
      record.eventId, record.timestamp, record.requestId, record.principalId,
      record.approverId, record.repository, record.branch, record.operation,
      record.decision, record.reason, record.actionHash, record.previousHash,
      eventHash
    );
    return Object.freeze({ ...record, eventHash });
  }

  #transaction(work) {
    this.#db.exec('BEGIN IMMEDIATE');
    try {
      const result = work();
      this.#db.exec('COMMIT');
      return result;
    } catch (error) {
      try {
        this.#db.exec('ROLLBACK');
      } catch (rollbackError) {
        // Preserve the operation failure; expose rollback failure as diagnostic metadata.
        if (error && (typeof error === 'object' || typeof error === 'function')) {
          try {
            Object.defineProperty(error, 'rollbackError', {
              value: rollbackError,
              configurable: true,
            });
          } catch {
            // A frozen or non-extensible error must not replace the original failure.
          }
        }
      }
      throw error;
    }
  }

  async issueApproval(input) {
    const approvalInput = snapshotPlainRecord(
      input,
      'Approval input',
      ['request', 'principalToken', 'approverToken', 'expiresAt']
    );
    // Snapshot every approval-bound field before crossing an async trust boundary.
    const requestInput = snapshotPlainRecord(
      approvalInput.request,
      'Approval-bound request',
      ['requestId', 'resource', 'operation', 'action', 'principalToken', 'approvalToken'],
      ['requestId', 'resource', 'operation', 'action']
    );
    const snapshot = {
      requestId: requireString(requestInput.requestId, 'Request ID', INPUT_LIMITS.requestId),
      resource: snapshotResource(requestInput.resource),
      operation: requireString(requestInput.operation, 'Operation', INPUT_LIMITS.operation),
      action: normalizeAction(requestInput.action),
    };
    const principalToken = requireString(
      approvalInput.principalToken, 'Authentication token', INPUT_LIMITS.principalToken
    );
    const approverToken = requireString(
      approvalInput.approverToken, 'Approver token', INPUT_LIMITS.principalToken
    );
    const expiresAt = requireString(approvalInput.expiresAt, 'Approval expiry', INPUT_LIMITS.expiresAt);
    const expiry = Date.parse(expiresAt);
    const now = Date.now();
    if (!Number.isFinite(expiry) || expiry <= now || expiry > now + 24 * 60 * 60 * 1000) {
      throw new Error('Approval expiry must be within the next 24 hours');
    }
    const target = this.#validateTarget(snapshot);
    const principal = await this.#principal(principalToken);
    const approver = await this.#principal(approverToken);
    if (!WRITE_OPERATIONS.has(target.operation)) {
      throw new Error('Approvals are only issued for write operations');
    }
    if (approver.id === principal.id) throw new Error('Self-approval is prohibited');
    let approverAuthorized;
    try {
      approverAuthorized = await this.#authorizeApprover(approver, principal, target);
    } catch {
      throw new Error('Trusted approver authorization failed');
    }
    if (approverAuthorized !== true) {
      throw new Error('Approver is not authorized for this operation');
    }

    const binding = requestBinding(snapshot, principal.id);
    const claims = {
      approvalId: crypto.randomUUID(),
      requestBinding: binding,
      approverId: approver.id,
      expiresAt: expiry,
    };
    const payload = Buffer.from(stableStringify(claims)).toString('base64url');
    const token = payload + '.' + hmac(this.#signingKey, payload);
    const tokenHash = sha256(token);

    this.#transaction(() => {
      this.#db.prepare(`
        INSERT INTO approvals (
          approval_id, token_hash, request_binding, approver_id, expires_at
        ) VALUES (?, ?, ?, ?, ?)
      `).run(claims.approvalId, tokenHash, binding, approver.id, expiry);
      this.#appendAudit({
        requestId: snapshot.requestId,
        principalId: principal.id,
        approverId: approver.id,
        ...target,
        decision: 'APPROVAL_ISSUED',
        reason: 'Independent approval issued',
        actionHash: sha256(stableStringify(snapshot.action)),
      });
    });

    return Object.freeze({ approvalToken: token, expiresAt: new Date(expiry).toISOString() });
  }

  #consumeApproval(token, binding, request, principal, target) {
    requireString(token, 'Approval token', INPUT_LIMITS.approvalToken);
    const parts = token.split('.');
    if (parts.length !== 2) throw new Error('Malformed approval token');
    const expected = hmac(this.#signingKey, parts[0]);
    if (!safeEqual(parts[1], expected)) throw new Error('Approval signature is invalid');

    let claims;
    try {
      claims = JSON.parse(Buffer.from(parts[0], 'base64url').toString('utf8'));
    } catch {
      throw new Error('Approval claims are invalid');
    }
    const tokenHash = sha256(token);
    const row = this.#db.prepare(
      'SELECT * FROM approvals WHERE approval_id = ?'
    ).get(claims.approvalId);

    if (!row || !safeEqual(row.token_hash, tokenHash) ||
        !safeEqual(row.request_binding, binding) ||
        claims.requestBinding !== binding ||
        claims.approverId !== row.approver_id ||
        claims.expiresAt !== row.expires_at ||
        claims.approverId === principal.id ||
        row.expires_at <= Date.now() ||
        row.consumed_at !== null) {
      throw new Error('Approval is invalid, expired, mismatched or already consumed');
    }

    const result = this.#db.prepare(`
      UPDATE approvals SET consumed_at = ?
      WHERE approval_id = ? AND consumed_at IS NULL AND expires_at > ?
    `).run(Date.now(), claims.approvalId, Date.now());
    if (result.changes !== 1) throw new Error('Approval was already consumed');
    return claims.approverId;
  }

  async execute(request) {
    let principal;
    let target;
    let action;
    let actionHash = null;
    let approverId = null;
    let auditRequestId = null;

    try {
      if (!request || typeof request !== 'object' || Array.isArray(request)) {
        throw new TypeError('Execution request must be an object');
      }
      const input = snapshotPlainRecord(
        request,
        'Execution request',
        ['requestId', 'principalToken', 'resource', 'operation', 'action', 'approvalToken'],
        ['requestId', 'principalToken', 'resource', 'operation', 'action']
      );
      const requestId = requireString(input.requestId, 'Request ID', INPUT_LIMITS.requestId);
      auditRequestId = requestId;
      const principalToken = requireString(
        input.principalToken, 'Authentication token', INPUT_LIMITS.principalToken
      );
      const resource = snapshotResource(input.resource);
      request = Object.freeze({
        requestId,
        principalToken,
        resource,
        operation: requireString(input.operation, 'Operation', INPUT_LIMITS.operation),
        action: normalizeAction(input.action),
        approvalToken: input.approvalToken,
      });

      principal = await this.#principal(request.principalToken);
      target = this.#validateTarget(request);
      action = request.action;
      actionHash = sha256(stableStringify(action));
      const handler = this.#actionHandlers[target.operation];
      if (typeof handler !== 'function') throw new Error('No trusted handler for operation');

      const binding = requestBinding(request, principal.id);
      this.#transaction(() => {
        if (WRITE_OPERATIONS.has(target.operation)) {
          approverId = this.#consumeApproval(
            request.approvalToken, binding, request, principal, target
          );
        }
        this.#db.prepare(`
          INSERT INTO executions (request_id, request_binding, status, started_at)
          VALUES (?, ?, 'STARTED', ?)
        `).run(request.requestId, binding, Date.now());
        this.#appendAudit({
          requestId: request.requestId,
          principalId: principal.id,
          approverId,
          ...target,
          decision: 'ALLOW',
          reason: 'Authorization verified; trusted handler invoked',
          actionHash,
        });
      });

      let value;
      try {
        value = await handler(Object.freeze({
          principal,
          resource: target,
          operation: target.operation,
          action,
          requestId: request.requestId,
        }));
      } catch {
        let auditRecorded = false;
        try {
          this.#transaction(() => {
            this.#appendAudit({
              requestId: request.requestId,
              principalId: principal.id,
              approverId,
              ...target,
              decision: 'EXECUTION_IN_DOUBT',
              reason: 'Trusted handler failed; external outcome may be partial; approval remains consumed',
              actionHash,
            });
          });
          auditRecorded = true;
        } catch {
          // The STARTED row remains unresolved even if the in-doubt event cannot be persisted.
        }
        return Object.freeze({
          executed: null,
          outcome: 'IN_DOUBT',
          auditRecorded,
          decision: 'BLOCKED_UNVERIFIED',
          reason: 'Handler failed; external outcome is uncertain. Reconcile before retrying; approval remains consumed',
        });
      }

      try {
        this.#transaction(() => {
          this.#db.prepare("UPDATE executions SET status = 'COMPLETED', completed_at = ? WHERE request_id = ?")
            .run(Date.now(), request.requestId);
          this.#appendAudit({
          requestId: request.requestId,
          principalId: principal.id,
          approverId,
          ...target,
          decision: 'EXECUTED',
          reason: 'Trusted handler completed',
          actionHash,
          });
        });
        return Object.freeze({ executed: true, auditRecorded: true, decision: 'ALLOW', value });
      } catch {
        // The action already ran. Never report it as failed or invite an unsafe retry.
        return Object.freeze({
          executed: true,
          auditRecorded: false,
          decision: 'ALLOW',
          value,
          warning: 'Action completed, but its completion event could not be persisted',
        });
      }
    } catch (error) {
      const safeReason = error.message.includes('UNIQUE constraint failed: executions.request_id')
        ? 'Request ID has already been used'
        : error.message;
      try {
        this.#transaction(() => this.#appendAudit({
          requestId: auditRequestId,
          principalId: principal && principal.id,
          approverId,
          repository: target && target.repository,
          branch: target && target.branch,
          operation: target && target.operation,
          decision: 'DENY',
          reason: safeReason,
          actionHash,
        }));
      } catch {
        // Preserve the fail-closed result when audit persistence itself fails.
      }
      return Object.freeze({
        executed: false,
        decision: 'BLOCKED_UNVERIFIED',
        reason: safeReason,
      });
    }
  }

  getExecutionStatus(requestId) {
    const id = requireString(requestId, 'Request ID', INPUT_LIMITS.requestId);
    const row = this.#db.prepare(
      'SELECT status, started_at, completed_at FROM executions WHERE request_id = ?'
    ).get(id);
    if (!row) return null;
    return Object.freeze({
      requestId: id,
      status: row.status,
      startedAt: row.started_at,
      completedAt: row.completed_at,
    });
  }

  listUnresolvedExecutions(limit = 100) {
    if (!Number.isSafeInteger(limit) || limit < 1 || limit > 1_000) {
      throw new TypeError('Unresolved execution limit must be an integer between 1 and 1000');
    }
    const rows = this.#db.prepare(`
      SELECT request_id, status, started_at
      FROM executions
      WHERE status = 'STARTED'
      ORDER BY started_at ASC, request_id ASC
      LIMIT ?
    `).all(limit);
    return Object.freeze(rows.map((row) => Object.freeze({
      requestId: row.request_id,
      status: row.status,
      startedAt: row.started_at,
    })));
  }

  verifyExecutionConsistency() {
    const executions = this.#db.prepare(
      'SELECT request_id, status, started_at, completed_at FROM executions ORDER BY request_id ASC'
    ).all();
    const executionIds = new Set(executions.map((execution) => execution.request_id));

    for (const execution of executions) {
      const events = this.#db.prepare(
        'SELECT sequence, principal_id, approver_id, repository, branch, operation, action_hash, decision FROM audit_events WHERE request_id = ? ORDER BY sequence ASC'
      ).all(execution.request_id);
      const allows = events.filter((event) => event.decision === 'ALLOW');
      if (allows.length !== 1 || !allows[0].principal_id) {
        return Object.freeze({ valid: false, issue: 'Execution must have exactly one identifiable ALLOW event', requestId: execution.request_id });
      }
      const principalId = allows[0].principal_id;
      const outcomeEvents = events.filter((event) =>
        ['EXECUTED', 'EXECUTION_FAILED', 'EXECUTION_IN_DOUBT'].includes(event.decision)
      );
      const matchingOutcomeEvents = outcomeEvents.filter((event) => event.principal_id === principalId);
      if (outcomeEvents.length !== matchingOutcomeEvents.length) {
        return Object.freeze({ valid: false, issue: 'Outcome audit event belongs to a different principal', requestId: execution.request_id });
      }
      const terminal = matchingOutcomeEvents.filter((event) =>
        ['EXECUTED', 'EXECUTION_FAILED'].includes(event.decision)
      );
      const inDoubt = matchingOutcomeEvents.filter((event) => event.decision === 'EXECUTION_IN_DOUBT');
      if (execution.status === 'COMPLETED' &&
          (terminal.length !== 1 || terminal[0].decision !== 'EXECUTED' ||
           inDoubt.length !== 0 ||
           execution.completed_at === null || execution.completed_at < execution.started_at)) {
        return Object.freeze({ valid: false, issue: 'COMPLETED execution has inconsistent terminal audit events', requestId: execution.request_id });
      }
      if (execution.status === 'FAILED' &&
          (terminal.length !== 1 || terminal[0].decision !== 'EXECUTION_FAILED' ||
           inDoubt.length !== 0 ||
           execution.completed_at === null || execution.completed_at < execution.started_at)) {
        return Object.freeze({ valid: false, issue: 'FAILED execution has inconsistent terminal audit events', requestId: execution.request_id });
      }
      if (execution.status === 'STARTED' &&
          (terminal.length !== 0 || inDoubt.length > 1 || execution.completed_at !== null)) {
        return Object.freeze({ valid: false, issue: 'STARTED execution has inconsistent unresolved outcome metadata', requestId: execution.request_id });
      }
      const outcomeEvent = terminal[0] || inDoubt[0];
      if (outcomeEvent && outcomeEvent.sequence <= allows[0].sequence) {
        return Object.freeze({ valid: false, issue: 'Outcome audit event precedes authorization event', requestId: execution.request_id });
      }
      if (outcomeEvent) {
        const authorization = allows[0];
        const outcome = outcomeEvent;
        const boundFields = [
          'principal_id',
          'approver_id',
          'repository',
          'branch',
          'operation',
          'action_hash',
        ];
        if (boundFields.some((field) => outcome[field] !== authorization[field])) {
          return Object.freeze({
            valid: false,
            issue: 'Outcome audit event does not match the authorized execution context',
            requestId: execution.request_id,
          });
        }
      }
    }

    const orphanedAllow = this.#db.prepare(`
      SELECT request_id FROM audit_events
      WHERE decision = 'ALLOW' AND request_id IS NOT NULL
      ORDER BY sequence ASC
    `).all().find((event) => !executionIds.has(event.request_id));
    if (orphanedAllow) {
      return Object.freeze({ valid: false, issue: 'ALLOW audit event has no execution row', requestId: orphanedAllow.request_id });
    }

    const orphanedOutcome = this.#db.prepare(`
      SELECT request_id FROM audit_events
      WHERE decision IN ('EXECUTED', 'EXECUTION_FAILED', 'EXECUTION_IN_DOUBT')
        AND request_id IS NOT NULL
      ORDER BY sequence ASC
    `).all().find((event) => !executionIds.has(event.request_id));
    if (orphanedOutcome) {
      return Object.freeze({ valid: false, issue: 'Outcome audit event has no execution row', requestId: orphanedOutcome.request_id });
    }

    return Object.freeze({ valid: true, checkedExecutions: executions.length });
  }

  getAuditCheckpoint() {
    const row = this.#db.prepare(`
      SELECT sequence, timestamp, event_hash
      FROM audit_events
      ORDER BY sequence DESC
      LIMIT 1
    `).get();
    if (!row) return Object.freeze({ sequence: 0, timestamp: null, eventHash: null });
    return Object.freeze({
      sequence: row.sequence,
      timestamp: row.timestamp,
      eventHash: row.event_hash,
    });
  }

  verifyAuditChain(checkpoint = null) {
    const rows = this.#db.prepare(
      'SELECT * FROM audit_events ORDER BY sequence ASC'
    ).all();
    if (checkpoint !== null) {
      try {
        checkpoint = snapshotPlainRecord(
          checkpoint,
          'Audit checkpoint',
          ['sequence', 'timestamp', 'eventHash']
        );
      } catch {
        return Object.freeze({
          valid: false,
          checked: rows.length,
          issue: 'Invalid audit checkpoint',
        });
      }
    }
    let previousHash = null;
    let expectedSequence = 1;
    for (let index = 0; index < rows.length; index++) {
      const row = rows[index];
      const record = {
        eventId: row.event_id,
        timestamp: row.timestamp,
        requestId: row.request_id,
        principalId: row.principal_id,
        approverId: row.approver_id,
        repository: row.repository,
        branch: row.branch,
        operation: row.operation,
        decision: row.decision,
        reason: row.reason,
        actionHash: row.action_hash,
        previousHash: row.previous_hash,
      };
      let expectedHash;
      try {
        expectedHash = hmac(this.#auditKey, 'audit-chain-v1:' + stableStringify(record));
      } catch {
        return Object.freeze({ valid: false, checked: index });
      }
      if (row.sequence !== expectedSequence ||
          row.previous_hash !== previousHash ||
          !safeEqual(row.event_hash, expectedHash)) {
        return Object.freeze({ valid: false, checked: index });
      }
      previousHash = row.event_hash;
      expectedSequence++;
    }
    if (checkpoint !== null) {
      if (!checkpoint || typeof checkpoint !== 'object' || Array.isArray(checkpoint) ||
          !Number.isSafeInteger(checkpoint.sequence) || checkpoint.sequence < 0) {
        return Object.freeze({ valid: false, checked: rows.length, issue: 'Invalid audit checkpoint' });
      }
      if (checkpoint.sequence === 0) {
        if (checkpoint.timestamp !== null || checkpoint.eventHash !== null) {
          return Object.freeze({ valid: false, checked: rows.length, issue: 'Invalid empty audit checkpoint' });
        }
      } else {
        if (rows.length < checkpoint.sequence) {
          return Object.freeze({ valid: false, checked: rows.length, issue: 'Audit log is shorter than the external checkpoint' });
        }
        const anchored = rows[checkpoint.sequence - 1];
        if (!anchored || anchored.timestamp !== checkpoint.timestamp || anchored.event_hash !== checkpoint.eventHash) {
          return Object.freeze({ valid: false, checked: rows.length, issue: 'Audit log does not match the external checkpoint' });
        }
      }
      return Object.freeze({ valid: true, checked: rows.length, anchoredThrough: checkpoint.sequence });
    }
    return Object.freeze({ valid: true, checked: rows.length });
  }

  close() {
    this.#db.close();
  }
}

module.exports = { AuthorizationService };
