'use strict';

const REPOSITORY_PATTERN = /^[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+$/;
const SHA_PATTERN = /^[a-f0-9]{7,64}$/i;
const FULL_SHA_PATTERN = /^(?:[a-f0-9]{40}|[a-f0-9]{64})$/i;

function requireString(value, label) {
  if (typeof value !== 'string' || !value.trim()) {
    throw new TypeError(label + ' is required');
  }
  return value;
}

function requireAllowlist(values, label) {
  if (!Array.isArray(values) || values.length === 0 ||
      values.some((value) => typeof value !== 'string' || !value.trim())) {
    throw new TypeError(label + ' must be a non-empty string array');
  }
  return Object.freeze([...new Set(values)]);
}

class GitHubReadOnlyAdapter {
  constructor({ get, allowedRepositories, allowedBranches }) {
    if (typeof get !== 'function') {
      throw new TypeError('A trusted GET-only GitHub transport is required');
    }
    this.get = get;
    this.allowedRepositories = requireAllowlist(allowedRepositories, 'Repository allowlist');
    this.allowedBranches = requireAllowlist(allowedBranches, 'Branch allowlist');
    Object.freeze(this);
  }

  _repository(repository) {
    requireString(repository, 'Repository');
    const [owner, name] = repository.split('/');
    if (!REPOSITORY_PATTERN.test(repository) ||
        owner === '.' || owner === '..' ||
        name === '.' || name === '..' ||
        !this.allowedRepositories.includes(repository)) {
      throw new Error('Repository is not allowlisted');
    }
    return repository;
  }

  _branch(branch) {
    requireString(branch, 'Branch');
    if (branch.split('/').some((segment) => segment === '.' || segment === '..') ||
        !this.allowedBranches.includes(branch)) {
      throw new Error('Branch is not allowlisted');
    }
    return branch;
  }

  async _get(path) {
    let response;
    try {
      response = await this.get(path);
    } catch {
      throw new Error('GitHub read request failed');
    }
    if (!response || typeof response !== 'object' || Array.isArray(response)) {
      throw new Error('GitHub returned an invalid response');
    }
    return response;
  }

  async getRepositoryMetadata(repository) {
    const repo = this._repository(repository);
    const data = await this._get('/repos/' + repo);
    if (data.full_name !== repo || typeof data.private !== 'boolean' ||
        typeof data.default_branch !== 'string' || !data.default_branch.trim()) {
      throw new Error('GitHub repository response did not match the requested resource');
    }
    return Object.freeze({
      fullName: data.full_name,
      private: data.private,
      defaultBranch: data.default_branch,
    });
  }

  async getBranchMetadata(repository, branch) {
    const repo = this._repository(repository);
    const name = this._branch(branch);
    const data = await this._get('/repos/' + repo + '/branches/' + encodeURIComponent(name));
    if (data.name !== name || !data.commit || typeof data.commit.sha !== 'string' ||
        !FULL_SHA_PATTERN.test(data.commit.sha)) {
      throw new Error('GitHub branch response did not match the requested resource');
    }
    return Object.freeze({ repository: repo, name, commitSha: data.commit.sha });
  }

  async getCommitMetadata(repository, branch, sha) {
    const repo = this._repository(repository);
    const name = this._branch(branch);
    requireString(sha, 'Commit SHA');
    if (!SHA_PATTERN.test(sha)) throw new TypeError('Commit SHA is invalid');

    const data = await this._get('/repos/' + repo + '/commits/' + encodeURIComponent(sha));
    if (typeof data.sha !== 'string' || !FULL_SHA_PATTERN.test(data.sha) ||
        !data.sha.toLowerCase().startsWith(sha.toLowerCase()) ||
        !Array.isArray(data.parents)) {
      throw new Error('GitHub commit response did not match the requested resource');
    }
    const parentShas = data.parents.map((parent) => {
      if (!parent || typeof parent.sha !== 'string' || !FULL_SHA_PATTERN.test(parent.sha)) {
        throw new Error('GitHub commit response contained an invalid parent');
      }
      return parent.sha;
    });

    // Resolve the branch to an immutable SHA, compare against that SHA, then
    // re-read the branch to detect a ref update during the verification window.
    const branchBefore = await this.getBranchMetadata(repo, name);
    const branchHeadSha = branchBefore.commitSha;
    const comparison = await this._get(
      '/repos/' + repo + '/compare/' + encodeURIComponent(data.sha + '...' + branchHeadSha)
    );
    if (!comparison.base_commit ||
        typeof comparison.base_commit.sha !== 'string' ||
        !FULL_SHA_PATTERN.test(comparison.base_commit.sha) ||
        comparison.base_commit.sha.toLowerCase() !== data.sha.toLowerCase() ||
        !Number.isSafeInteger(comparison.ahead_by) ||
        comparison.ahead_by < 0 ||
        comparison.behind_by !== 0 ||
        !Number.isSafeInteger(comparison.behind_by) ||
        !(
          (comparison.status === 'identical' && comparison.ahead_by === 0) ||
          (comparison.status === 'ahead' && comparison.ahead_by > 0)
        )) {
      throw new Error('GitHub commit is not reachable from the requested branch');
    }

    const branchAfter = await this.getBranchMetadata(repo, name);
    if (branchAfter.commitSha !== branchHeadSha) {
      throw new Error('GitHub branch changed during commit verification');
    }

    return Object.freeze({
      repository: repo,
      requestedBranch: name,
      branchHeadSha,
      sha: data.sha,
      parentShas: Object.freeze(parentShas),
    });
  }
}

function createGitHubReadHandler(adapter) {
  if (!adapter ||
      typeof adapter.getRepositoryMetadata !== 'function' ||
      typeof adapter.getBranchMetadata !== 'function' ||
      typeof adapter.getCommitMetadata !== 'function') {
    throw new TypeError('A configured GitHub read-only adapter is required');
  }

  return async ({ resource, action }) => {
    if (!action || typeof action.type !== 'string') {
      throw new TypeError('A GitHub read action type is required');
    }
    switch (action.type) {
      case 'repository_metadata':
        return adapter.getRepositoryMetadata(resource.repository);
      case 'branch_metadata':
        return adapter.getBranchMetadata(resource.repository, resource.branch);
      case 'commit_metadata':
        return adapter.getCommitMetadata(resource.repository, resource.branch, action.sha);
      default:
        throw new Error('Unsupported GitHub read action');
    }
  };
}

module.exports = { GitHubReadOnlyAdapter, createGitHubReadHandler };
