/**
 * Grounded Rovo Agent & rovo:mcp Action Handlers (M1.1)
 *
 * Security & Compatibility Guarantees:
 * - Supports BOTH rovo:agent payload.* AND rovo:mcp payload.input.* argument shapes.
 * - Executes strictly under invoking user's Jira permissions (api.asUser() fail-closed).
 * - Separates LIVE (authoritative default) vs DEMO (explicitly non-authoritative sandbox) lanes.
 * - Explicitly distinguishes omitted candidateClaim from empty/whitespace candidateClaim (never silently substitutes).
 */

import { normalizeLane } from '../core/crypto.js';

function getInputParam(payload, key) {
  if (payload && payload.input && Object.prototype.hasOwnProperty.call(payload.input, key)) {
    return payload.input[key];
  }
  if (payload && Object.prototype.hasOwnProperty.call(payload, key)) {
    return payload[key];
  }
  return undefined;
}

export function resolveIssueRefFromInvocation(payload, context) {
  const candidates = [
    getInputParam(payload, 'issueKey'),
    payload?.context?.jira?.issueKey,
    payload?.context?.jira?.issueId,
    payload?.context?.jira?.key,
    context?.jira?.issueKey,
    context?.jira?.issueId,
    context?.extension?.issue?.id,
    context?.extension?.issue?.key
  ];
  for (const c of candidates) {
    if (typeof c === 'string' && c.trim().length > 0) {
      return c.trim();
    }
  }
  return null;
}

export function resolveProjectRefFromInvocation(payload, context) {
  const direct = [
    getInputParam(payload, 'projectKey'),
    payload?.context?.jira?.projectKey,
    payload?.context?.jira?.projectId,
    context?.jira?.projectKey,
    context?.jira?.projectId,
    context?.extension?.project?.id,
    context?.extension?.project?.key
  ];
  for (const c of direct) {
    if (typeof c === 'string' && c.trim().length > 0) {
      return c.trim();
    }
  }
  const issueRef = resolveIssueRefFromInvocation(payload, context);
  if (issueRef && issueRef.includes('-')) {
    return issueRef.split('-')[0].toUpperCase();
  }
  return null;
}

function formatError(err, fallback) {
  return {
    ok: false,
    code: err?.code || 'ERR_ACTION_FAILED',
    error: err?.message || fallback
  };
}

export function createRovoActionHandlers(ledgerService) {
  return {
    async getChangeReadinessAction(payload = {}, context = {}) {
      const issueRef = resolveIssueRefFromInvocation(payload, context);
      if (!issueRef) {
        return {
          ok: false,
          code: 'ERR_MISSING_ISSUE_REF',
          error: 'Missing issueKey. Provide a Jira issue key (e.g., FIN-12) or invoke from a Jira issue view.'
        };
      }
      try {
        const lane = normalizeLane(getInputParam(payload, 'lane') || 'LIVE');
        const dash = await ledgerService.getIssueDashboard({ issueIdOrKey: issueRef, lane });
        return {
          ok: true,
          lane: dash.lane,
          authoritative: dash.authoritative,
          issueId: dash.issueId,
          issueKey: dash.issueKey,
          jiraSummary: dash.jira.summary,
          jiraStatus: dash.jira.statusName,
          policyProfile: dash.readiness.policyProfile,
          gateStatus: dash.readiness.gateStatus,
          readinessScore: dash.readiness.overallScoreDisplay,
          readinessScoreBps: dash.readiness.overallScoreBps,
          gateReasons: dash.readiness.gateReasons,
          missingRequiredPillars: dash.readiness.missingRequiredPillars,
          activeBlockers: dash.readiness.activeBlockers,
          pillars: dash.readiness.pillars,
          counts: dash.counts,
          merkleCommitment: dash.merkle.issueCommitment
        };
      } catch (err) {
        return formatError(err, 'Failed to fetch change readiness');
      }
    },

    async verifyEvidenceSealAction(payload = {}, context = {}) {
      const issueRef = resolveIssueRefFromInvocation(payload, context);
      const rawEvidenceId = getInputParam(payload, 'evidenceId');
      const evidenceId = typeof rawEvidenceId === 'string' ? rawEvidenceId.trim() : '';
      if (!issueRef || !evidenceId) {
        return {
          ok: false,
          code: 'ERR_MISSING_PARAMS',
          error: 'Both issueKey (or Jira issue context) and evidenceId (e.g., ev-000001) are required.'
        };
      }
      try {
        const lane = normalizeLane(getInputParam(payload, 'lane') || 'LIVE');
        const hasCandidate =
          (payload?.input && Object.prototype.hasOwnProperty.call(payload.input, 'candidateClaim')) ||
          Object.prototype.hasOwnProperty.call(payload, 'candidateClaim');
        const candidateClaim = hasCandidate ? getInputParam(payload, 'candidateClaim') : undefined;

        const verification = await ledgerService.verifyEvidence({
          issueIdOrKey: issueRef,
          lane,
          evidenceId,
          candidateClaim
        });
        return {
          ok: true,
          authoritative: lane === 'LIVE',
          ...verification
        };
      } catch (err) {
        return formatError(err, 'Evidence verification failed');
      }
    },

    async listEvidencePacketsAction(payload = {}, context = {}) {
      const issueRef = resolveIssueRefFromInvocation(payload, context);
      if (!issueRef) {
        return {
          ok: false,
          code: 'ERR_MISSING_ISSUE_REF',
          error: 'Missing issueKey. Provide a Jira issue key (e.g., FIN-12) or invoke from a Jira issue view.'
        };
      }
      try {
        const lane = normalizeLane(getInputParam(payload, 'lane') || 'LIVE');
        const statusFilter = getInputParam(payload, 'statusFilter') || 'ALL';
        const list = await ledgerService.listEvidence({
          issueIdOrKey: issueRef,
          lane,
          statusFilter
        });
        return { ok: true, ...list };
      } catch (err) {
        return formatError(err, 'Failed to list evidence packets');
      }
    },

    async getProjectGovernanceSummaryAction(payload = {}, context = {}) {
      const projectRef = resolveProjectRefFromInvocation(payload, context);
      if (!projectRef) {
        return {
          ok: false,
          code: 'ERR_MISSING_PROJECT_REF',
          error: 'Missing projectKey. Provide a Jira project key (e.g., FIN) or invoke from a Jira project/issue.'
        };
      }
      try {
        const lane = normalizeLane(getInputParam(payload, 'lane') || 'LIVE');
        const ledger = await ledgerService.getProjectLedger({ projectIdOrKey: projectRef, lane });
        return { ok: true, ...ledger };
      } catch (err) {
        return formatError(err, 'Failed to load project governance ledger');
      }
    },

    async evaluateReleaseGatePolicyAction(payload = {}, context = {}) {
      const issueRef = resolveIssueRefFromInvocation(payload, context);
      if (!issueRef) {
        return {
          ok: false,
          code: 'ERR_MISSING_ISSUE_REF',
          error: 'Missing issueKey. Provide a Jira issue key (e.g., FIN-12) or invoke from a Jira issue view.'
        };
      }
      try {
        const lane = normalizeLane(getInputParam(payload, 'lane') || 'LIVE');
        const policyProfile = getInputParam(payload, 'policyProfile') || null;
        const evaluation = await ledgerService.evaluatePolicy({
          issueIdOrKey: issueRef,
          lane,
          policyProfile
        });
        return { ok: true, ...evaluation };
      } catch (err) {
        return formatError(err, 'Policy evaluation failed');
      }
    }
  };
}
