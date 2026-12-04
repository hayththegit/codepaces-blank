'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const { DatabaseSync } = require('node:sqlite');
const { GitHubReadOnlyAdapter, createGitHubReadHandler } = require('../src/github-readonly-adapter');
const { AuthorizationService } = require('../src/authorization-service');

const repo = 'owner/repo';
const branch = 'feature/read-only';
const sha = 'a'.repeat(40);
const headSha = 'd'.repeat(40);
const branchResponse = (value = headSha) => ({ name: branch, commit: { sha: value } });

function createAdapter(overrides = {}) {
  const calls = [];
  const responses = overrides.responses || [];
  const get = overrides.get || (async (path) => {
    calls.push(path);
    return responses.shift();
  });
  const adapter = new GitHubReadOnlyAdapter({
    get,
    allowedRepositories: [repo],
    allowedBranches: [branch, 'main'],
  });
  return { adapter, calls };
}

test('requires a trusted GET-only transport and explicit allowlists', () => {
  assert.throws(() => new GitHubReadOnlyAdapter({
    allowedRepositories: [repo],
    allowedBranches: ['main'],
  }), /GET-only GitHub transport/);
  assert.throws(() => new GitHubReadOnlyAdapter({
    get: async () => ({}),
    allowedRepositories: [],
    allowedBranches: ['main'],
  }), /Repository allowlist/);
});

test('reads repository metadata through the injected GET transport', async () => {
  const { adapter, calls } = createAdapter({
    responses: [{ full_name: repo, private: true, default_branch: 'main', permissions: { admin: true } }],
  });
  const result = await adapter.getRepositoryMetadata(repo);
  assert.deepEqual(result, { fullName: repo, private: true, defaultBranch: 'main' });
  assert.deepEqual(calls, ['/repos/owner/repo']);
  assert.equal(Object.isFrozen(adapter), true);
  assert.equal(Object.isFrozen(result), true);
});

test('blocks repositories outside the allowlist before transport invocation', async () => {
  let calls = 0;
  const { adapter } = createAdapter({ get: async () => { calls++; return {}; } });
  await assert.rejects(() => adapter.getRepositoryMetadata('other/repo'), /not allowlisted/);
  assert.equal(calls, 0);
});

test('reads only allowlisted branch metadata and safely encodes branch names', async () => {
  const { adapter, calls } = createAdapter({
    responses: [{ name: branch, commit: { sha } }],
  });
  const result = await adapter.getBranchMetadata(repo, branch);
  assert.deepEqual(result, { repository: repo, name: branch, commitSha: sha });
  assert.deepEqual(calls, ['/repos/owner/repo/branches/feature%2Fread-only']);
});

test('blocks branches outside the allowlist before transport invocation', async () => {
  let calls = 0;
  const { adapter } = createAdapter({ get: async () => { calls++; return {}; } });
  await assert.rejects(() => adapter.getBranchMetadata(repo, 'release'), /not allowlisted/);
  assert.equal(calls, 0);
});

test('reads minimal commit metadata only after confirming branch reachability', async () => {
  const { adapter, calls } = createAdapter({
    responses: [
      { sha, parents: [{ sha: 'b'.repeat(40) }], commit: { message: 'private details' }, stats: { additions: 9 } },
      branchResponse(),
      { status: 'ahead', ahead_by: 3, behind_by: 0, base_commit: { sha } },
      branchResponse(),
    ],
  });
  const result = await adapter.getCommitMetadata(repo, branch, sha);
  assert.deepEqual(result, {
    repository: repo,
    requestedBranch: branch,
    branchHeadSha: headSha,
    sha,
    parentShas: ['b'.repeat(40)],
  });
  assert.deepEqual(calls, [
    '/repos/owner/repo/commits/' + sha,
    '/repos/owner/repo/branches/feature%2Fread-only',
    '/repos/owner/repo/compare/' + sha + '...' + headSha,
    '/repos/owner/repo/branches/feature%2Fread-only',
  ]);
  assert.equal(JSON.stringify(result).includes('private details'), false);
});

test('rejects malformed commit identifiers without transport invocation', async () => {
  let calls = 0;
  const { adapter } = createAdapter({ get: async () => { calls++; return {}; } });
  await assert.rejects(() => adapter.getCommitMetadata(repo, branch, '../write'), /Commit SHA is invalid/);
  assert.equal(calls, 0);
});

test('normalizes transport errors without exposing provider details', async () => {
  const { adapter } = createAdapter({
    get: async () => { throw new Error('private-provider-response'); },
  });
  await assert.rejects(
    () => adapter.getRepositoryMetadata(repo),
    (error) => {
      assert.equal(error.message, 'GitHub read request failed');
      assert.equal(error.message.includes('private-provider'), false);
      return true;
    }
  );
});

test('rejects mismatched provider resources and malformed responses', async () => {
  const { adapter } = createAdapter({
    responses: [{ full_name: 'attacker/other', private: false, default_branch: 'main' }],
  });
  await assert.rejects(
    () => adapter.getRepositoryMetadata(repo),
    /did not match the requested resource/
  );
});
test('authorization service gates the GitHub read handler before transport access', async () => {
  const calls = [];
  const adapter = new GitHubReadOnlyAdapter({
    allowedRepositories: ['owner/repo'],
    allowedBranches: ['main'],
    get: async (path) => {
      calls.push(path);
      return { name: 'main', commit: { sha: 'c'.repeat(40) } };
    },
  });
  const db = new DatabaseSync(':memory:');
  const service = new AuthorizationService({
    db,
    policy: { allowedRepositories: ['owner/repo'], allowedBranches: ['main'] },
    verifyPrincipal: async (token) => token === 'trusted-user' ? { id: 'user-1' } : null,
    authorizeApprover: async () => false,
    actionHandlers: { read: createGitHubReadHandler(adapter) },
    signingKey: 'integration-test-signing-key-at-least-32-bytes',
  });

  const allowed = await service.execute({
    requestId: 'github-read-1',
    principalToken: 'trusted-user',
    resource: { repository: 'owner/repo', branch: 'main' },
    operation: 'read',
    action: { type: 'branch_metadata' },
  });
  assert.equal(allowed.executed, true);
  assert.equal(allowed.value.commitSha, 'c'.repeat(40));
  assert.deepEqual(calls, ['/repos/owner/repo/branches/main']);

  const denied = await service.execute({
    requestId: 'github-read-2',
    principalToken: 'trusted-user',
    resource: { repository: 'owner/repo', branch: 'release' },
    operation: 'read',
    action: { type: 'branch_metadata' },
  });
  assert.equal(denied.executed, false);
  assert.equal(calls.length, 1);
  service.close();
});

test('GitHub read handler rejects unsupported actions without transport access', async () => {
  let calls = 0;
  const adapter = new GitHubReadOnlyAdapter({
    allowedRepositories: ['owner/repo'],
    allowedBranches: ['main'],
    get: async () => { calls++; return {}; },
  });
  const handler = createGitHubReadHandler(adapter);
  await assert.rejects(
    () => handler({
      resource: { repository: 'owner/repo', branch: 'main' },
      action: { type: 'delete_repository' },
    }),
    /Unsupported GitHub read action/
  );
  assert.equal(calls, 0);
});

test('rejects repository metadata with an empty default branch', async () => {
  const { adapter } = createAdapter({
    responses: [{ full_name: repo, private: true, default_branch: '   ' }],
  });
  await assert.rejects(
    () => adapter.getRepositoryMetadata(repo),
    /did not match the requested resource/
  );
});

test('rejects a branch response that does not match the requested branch', async () => {
  const { adapter } = createAdapter({
    responses: [{ name: 'main', commit: { sha } }],
  });
  await assert.rejects(
    () => adapter.getBranchMetadata(repo, branch),
    /did not match the requested resource/
  );
});

test('rejects abbreviated SHAs returned as branch, commit, parent, or compare metadata', async () => {
  const short = sha.slice(0, 7);
  const invalidResponses = [
    [
      { sha: short, parents: [] },
    ],
    [
      { sha, parents: [{ sha: short }] },
    ],
    [
      { sha, parents: [] },
      branchResponse(),
      { status: 'ahead', ahead_by: 1, behind_by: 0, base_commit: { sha: short } },
    ],
  ];

  for (const responses of invalidResponses) {
    const { adapter } = createAdapter({ responses });
    await assert.rejects(
      () => adapter.getCommitMetadata(repo, branch, sha),
      /commit response|parent|not reachable/
    );
  }
});

test('rejects malformed parent commit identifiers', async () => {
  const { adapter } = createAdapter({
    responses: [{ sha, parents: [{ sha: 'not-a-sha' }] }],
  });
  await assert.rejects(
    () => adapter.getCommitMetadata(repo, branch, sha),
    /invalid parent/
  );
});


test('rejects a commit that is not reachable from the requested allowlisted branch', async () => {
  const { adapter, calls } = createAdapter({
    responses: [
      { sha, parents: [] },
      branchResponse(),
      { status: 'diverged', ahead_by: 2, behind_by: 1, base_commit: { sha } },
    ],
  });
  await assert.rejects(
    () => adapter.getCommitMetadata(repo, branch, sha),
    /not reachable from the requested branch/
  );
  assert.equal(calls.length, 3);
});

test('rejects a comparison response bound to a different base commit', async () => {
  const { adapter } = createAdapter({
    responses: [
      { sha, parents: [] },
      branchResponse(),
      { status: 'ahead', ahead_by: 1, behind_by: 0, base_commit: { sha: 'c'.repeat(40) } },
    ],
  });
  await assert.rejects(
    () => adapter.getCommitMetadata(repo, branch, sha),
    /not reachable from the requested branch/
  );
});

test('rejects repository and branch path traversal segments before transport access', async () => {
  let calls = 0;
  const adapter = new GitHubReadOnlyAdapter({
    allowedRepositories: ['owner/..', 'owner/repo'],
    allowedBranches: ['main', 'feature/../main'],
    get: async () => { calls++; return {}; },
  });
  await assert.rejects(
    () => adapter.getRepositoryMetadata('owner/..'),
    /not allowlisted/
  );
  await assert.rejects(
    () => adapter.getBranchMetadata('owner/repo', 'feature/../main'),
    /not allowlisted/
  );
  assert.equal(calls, 0);
});

test('normalizes a failed branch comparison request', async () => {
  let calls = 0;
  const { adapter } = createAdapter({
    get: async () => {
      calls++;
      if (calls === 1) return { sha, parents: [] };
      if (calls === 2) return branchResponse();
      throw new Error('provider-internal-detail');
    },
  });
  await assert.rejects(
    () => adapter.getCommitMetadata(repo, branch, sha),
    (error) => {
      assert.equal(error.message, 'GitHub read request failed');
      assert.equal(error.message.includes('provider-internal'), false);
      return true;
    }
  );
  assert.equal(calls, 3);
});


test('resolves an abbreviated commit SHA before checking branch reachability', async () => {
  const shortSha = sha.slice(0, 10);
  const { adapter, calls } = createAdapter({
    responses: [
      { sha, parents: [] },
      branchResponse(sha),
      { status: 'identical', ahead_by: 0, behind_by: 0, base_commit: { sha } },
      branchResponse(sha),
    ],
  });
  const result = await adapter.getCommitMetadata(repo, branch, shortSha);
  assert.equal(result.sha, sha);
  assert.deepEqual(calls, [
    '/repos/owner/repo/commits/' + shortSha,
    '/repos/owner/repo/branches/feature%2Fread-only',
    '/repos/owner/repo/compare/' + sha + '...' + sha,
    '/repos/owner/repo/branches/feature%2Fread-only',
  ]);
});


test('authorization service gates commit metadata and verifies branch reachability end to end', async () => {
  const calls = [];
  const responses = [
    { sha, parents: [{ sha: 'b'.repeat(40) }] },
    branchResponse(),
    { status: 'ahead', ahead_by: 2, behind_by: 0, base_commit: { sha } },
    branchResponse(),
  ];
  const adapter = new GitHubReadOnlyAdapter({
    allowedRepositories: [repo],
    allowedBranches: [branch],
    get: async (path) => {
      calls.push(path);
      return responses.shift();
    },
  });
  const db = new DatabaseSync(':memory:');
  const service = new AuthorizationService({
    db,
    policy: { allowedRepositories: [repo], allowedBranches: [branch] },
    verifyPrincipal: async (token) => token === 'trusted-user' ? { id: 'user-1' } : null,
    authorizeApprover: async () => false,
    actionHandlers: { read: createGitHubReadHandler(adapter) },
    signingKey: 'integration-test-signing-key-at-least-32-bytes',
  });

  const result = await service.execute({
    requestId: 'github-commit-read-1',
    principalToken: 'trusted-user',
    resource: { repository: repo, branch },
    operation: 'read',
    action: { type: 'commit_metadata', sha },
  });
  assert.equal(result.executed, true);
  assert.equal(result.value.requestedBranch, branch);
  assert.equal(calls.length, 4);

  const denied = await service.execute({
    requestId: 'github-commit-read-2',
    principalToken: 'trusted-user',
    resource: { repository: repo, branch: 'release' },
    operation: 'read',
    action: { type: 'commit_metadata', sha },
  });
  assert.equal(denied.executed, false);
  assert.equal(calls.length, 4);
  service.close();
});


test('rejects invalid branch-head SHAs before comparison', async () => {
  const invalidBranchResponses = [
    { name: branch, commit: {} },
    { name: branch, commit: { sha: 'not-a-sha' } },
    { name: branch, commit: { sha: 'g'.repeat(40) } },
    { name: branch, commit: { sha: 'a'.repeat(7) } },
  ];
  for (const invalidBranch of invalidBranchResponses) {
    const { adapter } = createAdapter({
      responses: [{ sha, parents: [] }, invalidBranch],
    });
    await assert.rejects(
      () => adapter.getCommitMetadata(repo, branch, sha),
      /branch response did not match/
    );
  }
});

test('rejects a branch ref that changes during commit verification', async () => {
  const { adapter, calls } = createAdapter({
    responses: [
      { sha, parents: [] },
      branchResponse(headSha),
      { status: 'ahead', ahead_by: 1, behind_by: 0, base_commit: { sha } },
      branchResponse('e'.repeat(40)),
    ],
  });
  await assert.rejects(
    () => adapter.getCommitMetadata(repo, branch, sha),
    /branch changed during commit verification/
  );
  assert.equal(calls.length, 4);
});

test('rejects inconsistent or incomplete commit comparison metrics', async () => {
  const invalidComparisons = [
    { status: 'ahead', behind_by: 0, base_commit: { sha }, },
    { status: 'identical', ahead_by: 1, behind_by: 0, base_commit: { sha } },
    { status: 'ahead', ahead_by: -1, behind_by: 0, base_commit: { sha } },
    { status: 'ahead', ahead_by: 1, behind_by: '0', base_commit: { sha } },
  ];

  for (const comparison of invalidComparisons) {
    const { adapter } = createAdapter({
      responses: [{ sha, parents: [] }, branchResponse(), comparison],
    });
    await assert.rejects(
      () => adapter.getCommitMetadata(repo, branch, sha),
      /not reachable from the requested branch/
    );
  }
});
