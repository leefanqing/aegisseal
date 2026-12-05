/**
 * Fail-Closed Per-Caller Jira Authorization & REST API v3 Adapter (M1.2)
 *
 * Security & Consistency Invariants:
 * - ALWAYS uses api.asUser() (never app-level Jira identity) so Jira's native project permissions
 *   and Issue Security Levels strictly govern every read, write, project summary, and Rovo/MCP call.
 * - Fails CLOSED on HTTP 401/403/404, missing permissions, or network errors (returns NO KVS data).
 * - Resolves immutable Jira numeric issueId and projectId for resilient storage primary keys.
 * - filterVisibleIssueIds() consumes ALL Jira JQL nextPageToken pages and returns each issue's
 *   CURRENT projectId so moved issues are immediately excluded from their former project's ledger.
 * - findExistingReceiptComment() paginates exhaustively, FAILS CLOSED on HTTP errors (never treats
 *   a failed comment read as "not found"), and verifies BOTH operationId marker AND digestSha256.
 */

export class JiraAccessDeniedError extends Error {
  constructor(message, statusCode = 403) {
    super(message);
    this.name = 'JiraAccessDeniedError';
    this.code = 'ERR_JIRA_ACCESS_DENIED';
    this.statusCode = statusCode;
  }
}

export class JiraCommentReconciliationError extends Error {
  constructor(message, statusCode = 502) {
    super(message);
    this.name = 'JiraCommentReconciliationError';
    this.code = 'ERR_JIRA_COMMENT_RECONCILIATION';
    this.statusCode = statusCode;
  }
}

const MAX_COMMENT_SCAN_PAGES = 20; // Up to 2,000 comments per issue before failing closed
const MAX_JQL_PAGES_PER_BATCH = 10;

let cachedForgeApi = null;
async function getForgeApi() {
  if (!cachedForgeApi) {
    cachedForgeApi = await import('@forge/api');
  }
  return cachedForgeApi;
}

function extractCommentPlainText(adfOrString) {
  if (typeof adfOrString === 'string') return adfOrString;
  if (!adfOrString || typeof adfOrString !== 'object') return '';
  const parts = [];
  const walk = (node) => {
    if (!node) return;
    if (typeof node.text === 'string') parts.push(node.text);
    if (Array.isArray(node.content)) {
      for (const child of node.content) walk(child);
    }
  };
  walk(adfOrString);
  return parts.join('\n');
}

export function createForgeJiraClient() {
  return {
    async authorizeIssueAccess(issueIdOrKey, { requireWrite = false, requireComment = false } = {}) {
      const ref = String(issueIdOrKey ?? '').trim();
      if (!ref) {
        throw new JiraAccessDeniedError('Missing Jira issue identifier', 400);
      }
      const { default: api, route } = await getForgeApi();

      const issueRes = await api.asUser().requestJira(
        route`/rest/api/3/issue/${ref}?fields=summary,status,priority,issuetype,project`,
        { headers: { Accept: 'application/json' } }
      );
      if (!issueRes.ok) {
        throw new JiraAccessDeniedError(
          `Caller is not authorized to access Jira issue "${ref}" (HTTP ${issueRes.status})`,
          issueRes.status
        );
      }
      const issueData = await issueRes.json();
      const issueId = String(issueData?.id ?? '').trim();
      const projectId = String(issueData?.fields?.project?.id ?? '').trim();
      const issueKey = String(issueData?.key ?? ref).trim().toUpperCase();
      const projectKey = String(issueData?.fields?.project?.key ?? issueKey.split('-')[0]).trim().toUpperCase();
      if (!issueId || !projectId) {
        throw new JiraAccessDeniedError(`Incomplete Jira issue metadata for "${ref}"`, 502);
      }

      // Always query EDIT_ISSUES alongside BROWSE_PROJECTS so read-only viewers browse cleanly
      // while editors get accurate permissions.edit for moved-issue projectId index reconciliation.
      const permList = ['BROWSE_PROJECTS', 'EDIT_ISSUES'];
      if (requireComment) permList.push('ADD_COMMENTS');
      const permsQuery = permList.join(',');

      const permRes = await api.asUser().requestJira(
        route`/rest/api/3/mypermissions?issueId=${issueId}&permissions=${permsQuery}`,
        { headers: { Accept: 'application/json' } }
      );
      if (!permRes.ok) {
        throw new JiraAccessDeniedError(
          `Unable to verify caller Jira permissions for issue ${issueKey} (HTTP ${permRes.status})`,
          permRes.status
        );
      }
      const permData = await permRes.json();
      const perms = permData?.permissions || {};
      if (!perms.BROWSE_PROJECTS?.havePermission) {
        throw new JiraAccessDeniedError(`Caller lacks BROWSE_PROJECTS permission on ${issueKey}`, 403);
      }
      if (requireWrite && !perms.EDIT_ISSUES?.havePermission) {
        throw new JiraAccessDeniedError(`Caller lacks EDIT_ISSUES permission on ${issueKey}`, 403);
      }
      if (requireComment && !perms.ADD_COMMENTS?.havePermission) {
        throw new JiraAccessDeniedError(`Caller lacks ADD_COMMENTS permission on ${issueKey}`, 403);
      }

      return {
        issueId,
        issueKey,
        projectId,
        projectKey,
        projectName: issueData?.fields?.project?.name || '',
        summary: issueData?.fields?.summary || '',
        statusName: issueData?.fields?.status?.name || 'Unknown',
        priorityName: issueData?.fields?.priority?.name || 'Medium',
        issueType: issueData?.fields?.issuetype?.name || 'Task',
        permissions: {
          browse: Boolean(perms.BROWSE_PROJECTS?.havePermission),
          edit: Boolean(perms.EDIT_ISSUES?.havePermission),
          comment: Boolean(perms.ADD_COMMENTS?.havePermission)
        }
      };
    },

    async authorizeProjectAccess(projectIdOrKey) {
      const ref = String(projectIdOrKey ?? '').trim();
      if (!ref) {
        throw new JiraAccessDeniedError('Missing Jira project identifier', 400);
      }
      const { default: api, route } = await getForgeApi();

      const projRes = await api.asUser().requestJira(route`/rest/api/3/project/${ref}`, {
        headers: { Accept: 'application/json' }
      });
      if (!projRes.ok) {
        throw new JiraAccessDeniedError(
          `Caller is not authorized to access Jira project "${ref}" (HTTP ${projRes.status})`,
          projRes.status
        );
      }
      const proj = await projRes.json();
      const projectId = String(proj?.id ?? '').trim();
      const projectKey = String(proj?.key ?? ref).trim().toUpperCase();
      if (!projectId) {
        throw new JiraAccessDeniedError(`Incomplete Jira project metadata for "${ref}"`, 502);
      }

      const permRes = await api.asUser().requestJira(
        route`/rest/api/3/mypermissions?projectId=${projectId}&permissions=BROWSE_PROJECTS`,
        { headers: { Accept: 'application/json' } }
      );
      if (!permRes.ok) {
        throw new JiraAccessDeniedError(
          `Unable to verify caller project permissions (HTTP ${permRes.status})`,
          permRes.status
        );
      }
      const permData = await permRes.json();
      if (!permData?.permissions?.BROWSE_PROJECTS?.havePermission) {
        throw new JiraAccessDeniedError(`Caller lacks BROWSE_PROJECTS permission on project ${projectKey}`, 403);
      }

      return {
        projectId,
        projectKey,
        projectName: proj?.name || projectKey
      };
    },

    /**
     * Filters candidate issueIds strictly to those visible to the invoking user via Jira JQL asUser(),
     * consuming ALL nextPageToken pages and returning currentProjectId so moved issues are never
     * misattributed to their former project.
     */
    async filterVisibleIssueIds(issueIds) {
      const cleanIds = [...new Set((issueIds || []).map((id) => String(id).trim()).filter((id) => /^[0-9]+$/.test(id)))];
      const visibleMap = new Map();
      if (cleanIds.length === 0) return visibleMap;

      const { default: api, route } = await getForgeApi();
      for (let i = 0; i < cleanIds.length; i += 50) {
        const batch = cleanIds.slice(i, i + 50);
        const jql = `id in (${batch.join(',')})`;
        let nextPageToken = null;
        let pages = 0;

        while (pages < MAX_JQL_PAGES_PER_BATCH) {
          pages += 1;
          const reqRoute = nextPageToken
            ? route`/rest/api/3/search/jql?jql=${jql}&maxResults=50&fields=key,summary,status,project&nextPageToken=${nextPageToken}`
            : route`/rest/api/3/search/jql?jql=${jql}&maxResults=50&fields=key,summary,status,project`;

          const res = await api.asUser().requestJira(reqRoute, {
            headers: { Accept: 'application/json' }
          });
          if (!res.ok) {
            throw new JiraAccessDeniedError(
              `Unable to verify per-issue visibility via Jira search (HTTP ${res.status})`,
              res.status
            );
          }
          const data = await res.json();
          for (const item of data?.issues || []) {
            visibleMap.set(String(item.id), {
              issueId: String(item.id),
              issueKey: String(item.key || '').toUpperCase(),
              currentProjectId: String(item.fields?.project?.id || ''),
              currentProjectKey: String(item.fields?.project?.key || '').toUpperCase(),
              summary: item.fields?.summary || '',
              statusName: item.fields?.status?.name || 'Unknown'
            });
          }

          if (!data?.nextPageToken || data?.isLast === true) {
            break;
          }
          nextPageToken = String(data.nextPageToken);
          if (pages === MAX_JQL_PAGES_PER_BATCH) {
            throw new JiraAccessDeniedError(
              'Jira JQL visibility search exceeded pagination limit; refusing partial project projection.',
              502
            );
          }
        }
      }
      return visibleMap;
    },

    /**
     * Exhaustively scans Jira comments on the issue to reconcile existing digest comments.
     * FAILS CLOSED on HTTP error or truncated scan (never returns null on error).
     */
    async findExistingReceiptComment(issueId, operationId, expectedDigestSha256 = null) {
      const { default: api, route } = await getForgeApi();
      const marker = `[aegisseal-op:${operationId}]`;
      let startAt = 0;
      const maxResults = 100;

      for (let page = 0; page < MAX_COMMENT_SCAN_PAGES; page += 1) {
        const res = await api.asUser().requestJira(
          route`/rest/api/3/issue/${issueId}/comment?orderBy=-created&startAt=${startAt}&maxResults=${maxResults}`,
          { headers: { Accept: 'application/json' } }
        );
        if (!res.ok) {
          throw new JiraCommentReconciliationError(
            `Unable to reconcile existing Jira comments for issue ${issueId} (HTTP ${res.status}); aborting to prevent duplicate comment.`,
            res.status
          );
        }
        const data = await res.json();
        const comments = Array.isArray(data?.comments) ? data.comments : [];
        for (const c of comments) {
          const txt = extractCommentPlainText(c.body);
          if (txt.includes(marker) && (!expectedDigestSha256 || txt.includes(expectedDigestSha256))) {
            return { commentId: String(c.id), created: c.created, deduplicated: true };
          }
        }
        startAt += comments.length;
        const total = Number.isInteger(data?.total) ? data.total : startAt;
        if (comments.length === 0 || startAt >= total) {
          return null;
        }
      }

      throw new JiraCommentReconciliationError(
        `Issue ${issueId} exceeds ${MAX_COMMENT_SCAN_PAGES * maxResults} comments during reconciliation; refusing to risk duplicate post.`,
        409
      );
    },

    async postComplianceComment(issueId, lines) {
      const { default: api, route } = await getForgeApi();
      const body = {
        body: {
          version: 1,
          type: 'doc',
          content: lines.map((line) => ({
            type: 'paragraph',
            content: [{ type: 'text', text: String(line) }]
          }))
        }
      };
      const res = await api.asUser().requestJira(route`/rest/api/3/issue/${issueId}/comment`, {
        method: 'POST',
        headers: {
          Accept: 'application/json',
          'Content-Type': 'application/json'
        },
        body: JSON.stringify(body)
      });
      if (!res.ok) {
        throw new Error(`Failed to post Jira compliance digest comment (HTTP ${res.status})`);
      }
      const data = await res.json();
      return { commentId: String(data.id), created: data.created, deduplicated: false };
    }
  };
}

/**
 * Full-fidelity mock Jira client for deterministic authorization, moved-issue project checks,
 * security-level filtering, comment read failure, and concurrent receipt deduplication tests.
 */
export function createMockJiraClient({ projects = {}, issues = {}, callerPermissions = {}, failMode = null } = {}) {
  const commentsByIssueId = new Map();
  let commentSeq = 1;
  let failCommentReadOnce = null;

  function findIssue(ref) {
    const keyOrId = String(ref ?? '').trim();
    if (issues[keyOrId]) return issues[keyOrId];
    const upper = keyOrId.toUpperCase();
    return Object.values(issues).find((it) => it.issueKey === upper || it.issueId === keyOrId) || null;
  }

  function findProject(ref) {
    const keyOrId = String(ref ?? '').trim();
    if (projects[keyOrId]) return projects[keyOrId];
    const upper = keyOrId.toUpperCase();
    return Object.values(projects).find((p) => p.projectKey === upper || p.projectId === keyOrId) || null;
  }

  function getPerms(issueId, projectId) {
    const issueOverride = callerPermissions[issueId];
    if (issueOverride) return issueOverride;
    const projectOverride = callerPermissions[projectId];
    if (projectOverride) return projectOverride;
    return { browse: true, edit: true, comment: true };
  }

  return {
    injectNextCommentReadFailure(err) {
      failCommentReadOnce = err;
    },

    getPostedComments(issueId) {
      return [...(commentsByIssueId.get(String(issueId)) || [])];
    },

    moveIssue(issueId, newIssueKey, newProjectId = null, newProjectKey = null) {
      const issue = findIssue(issueId);
      if (!issue) throw new Error(`Mock issue ${issueId} not found`);
      issue.issueKey = newIssueKey.toUpperCase();
      if (newProjectId) issue.projectId = String(newProjectId);
      if (newProjectKey) issue.projectKey = newProjectKey.toUpperCase();
    },

    async authorizeIssueAccess(issueIdOrKey, { requireWrite = false, requireComment = false } = {}) {
      if (failMode) throw new JiraAccessDeniedError(`Simulated Jira error (${failMode})`, failMode);
      const issue = findIssue(issueIdOrKey);
      if (!issue) throw new JiraAccessDeniedError(`Issue "${issueIdOrKey}" not found or hidden`, 404);
      const perms = getPerms(issue.issueId, issue.projectId);
      if (!perms.browse) throw new JiraAccessDeniedError(`Access denied to ${issue.issueKey}`, 403);
      if (requireWrite && !perms.edit) throw new JiraAccessDeniedError(`Write denied on ${issue.issueKey}`, 403);
      if (requireComment && !perms.comment) throw new JiraAccessDeniedError(`Comment denied on ${issue.issueKey}`, 403);
      return { ...issue, permissions: perms };
    },

    async authorizeProjectAccess(projectIdOrKey) {
      if (failMode) throw new JiraAccessDeniedError(`Simulated Jira error (${failMode})`, failMode);
      const proj = findProject(projectIdOrKey);
      if (!proj) throw new JiraAccessDeniedError(`Project "${projectIdOrKey}" not found or hidden`, 404);
      const perms = getPerms(null, proj.projectId);
      if (!perms.browse) throw new JiraAccessDeniedError(`Access denied to project ${proj.projectKey}`, 403);
      return { ...proj };
    },

    async filterVisibleIssueIds(issueIds) {
      if (failMode) throw new JiraAccessDeniedError(`Simulated Jira error (${failMode})`, failMode);
      const map = new Map();
      for (const id of issueIds || []) {
        const issue = findIssue(id);
        if (!issue) continue;
        const perms = getPerms(issue.issueId, issue.projectId);
        if (perms.browse) {
          map.set(issue.issueId, {
            issueId: issue.issueId,
            issueKey: issue.issueKey,
            currentProjectId: issue.projectId,
            currentProjectKey: issue.projectKey,
            summary: issue.summary,
            statusName: issue.statusName
          });
        }
      }
      return map;
    },

    async findExistingReceiptComment(issueId, operationId, expectedDigestSha256 = null) {
      if (failCommentReadOnce) {
        const err = failCommentReadOnce;
        failCommentReadOnce = null;
        throw err;
      }
      const list = commentsByIssueId.get(String(issueId)) || [];
      const marker = `[aegisseal-op:${operationId}]`;
      const found = list.find(
        (c) => c.text.includes(marker) && (!expectedDigestSha256 || c.text.includes(expectedDigestSha256))
      );
      return found ? { commentId: found.commentId, created: found.created, deduplicated: true } : null;
    },

    async postComplianceComment(issueId, lines) {
      const id = String(issueId);
      const commentId = `mock-comment-${commentSeq++}`;
      const record = { commentId, created: new Date().toISOString(), text: lines.join('\n') };
      if (!commentsByIssueId.has(id)) commentsByIssueId.set(id, []);
      commentsByIssueId.get(id).push(record);
      return { commentId, created: record.created, deduplicated: false };
    }
  };
}
