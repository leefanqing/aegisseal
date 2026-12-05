/**
 * AegisSeal Forge Backend Entrypoint (M1.1)
 *
 * Security Invariants:
 * - UI Kit resolvers bind strictly to trusted Forge req.context.extension.issue / project IDs
 *   (NEVER accept caller-supplied payload.issueKey / projectKey to cross issue/project boundaries).
 * - Simulated judge personas are allowlisted AND strictly restricted to lane === 'DEMO'.
 */

import Resolver from '@forge/resolver';
import { normalizeLane } from './core/crypto.js';
import { createLedgerService } from './services/ledger-service.js';
import { createRovoActionHandlers } from './services/rovo-actions.js';

// Forge 16 Webpack compiles ESM default-import of CJS @forge/resolver@1.8.0 as a namespace object
const ResolverCtor = Resolver.default ?? Resolver;
const resolver = new ResolverCtor();
const ledgerService = createLedgerService();
const rovoActions = createRovoActionHandlers(ledgerService);

const SANDBOX_PERSONA_ALLOWLIST = new Set([
  'sandbox-compliance-1',
  'sandbox-compliance-2',
  'sandbox-challenger-3',
  'sandbox-challenger-4'
]);

function requireTrustedActor(req) {
  const accountId = req?.context?.accountId;
  if (typeof accountId !== 'string' || accountId.trim().length === 0) {
    throw new Error('ERR_UNAUTHENTICATED_CONTEXT: Forge caller accountId is required');
  }
  return {
    accountId: accountId.trim(),
    shortLabel: `Jira:${accountId.trim().slice(-8)}`
  };
}

function requireTrustedIssueRef(req) {
  const issue = req?.context?.extension?.issue;
  const ref = issue?.id || issue?.key;
  if (!ref) {
    throw new Error('ERR_UNTRUSTED_CONTEXT: Jira issue context is missing');
  }
  return String(ref);
}

function requireTrustedProjectRef(req) {
  const project = req?.context?.extension?.project;
  const ref = project?.id || project?.key;
  if (!ref) {
    throw new Error('ERR_UNTRUSTED_CONTEXT: Jira project context is missing');
  }
  return String(ref);
}

function resolveSandboxPersonaForLane(lane, rawPersona) {
  if (rawPersona === null || rawPersona === undefined || rawPersona === '') {
    return null;
  }
  if (lane !== 'DEMO') {
    throw new Error('ERR_SIMULATED_FORBIDDEN_IN_LIVE: Simulated judge personas are strictly prohibited in LIVE governance');
  }
  const clean = String(rawPersona).trim();
  if (!SANDBOX_PERSONA_ALLOWLIST.has(clean)) {
    throw new Error(`ERR_INVALID_SANDBOX_PERSONA: "${clean}" is not in the allowed sandbox persona list`);
  }
  return clean;
}

resolver.define('getIssueDashboard', async (req) => {
  requireTrustedActor(req);
  const issueRef = requireTrustedIssueRef(req);
  const lane = normalizeLane(req?.payload?.lane || 'LIVE');
  return ledgerService.getIssueDashboard({ issueIdOrKey: issueRef, lane });
});

resolver.define('setPolicyProfile', async (req) => {
  const actor = requireTrustedActor(req);
  const issueRef = requireTrustedIssueRef(req);
  const lane = normalizeLane(req?.payload?.lane || 'LIVE');
  return ledgerService.setPolicyProfile({
    issueIdOrKey: issueRef,
    lane,
    policyProfile: req?.payload?.policyProfile,
    actorId: actor.accountId,
    actorLabel: actor.shortLabel
  });
});

resolver.define('submitEvidence', async (req) => {
  const actor = requireTrustedActor(req);
  const issueRef = requireTrustedIssueRef(req);
  const lane = normalizeLane(req?.payload?.lane || 'LIVE');
  return ledgerService.submitEvidence({
    issueIdOrKey: issueRef,
    lane,
    submittedBy: actor.accountId,
    submittedByLabel: actor.shortLabel,
    controlPillar: req?.payload?.controlPillar,
    verdict: req?.payload?.verdict,
    confidenceBps: Number(req?.payload?.confidenceBps),
    claim: req?.payload?.claim,
    sources: req?.payload?.sources,
    expectedSeal: req?.payload?.expectedSeal
  });
});

resolver.define('reviewEvidence', async (req) => {
  const actor = requireTrustedActor(req);
  const issueRef = requireTrustedIssueRef(req);
  const lane = normalizeLane(req?.payload?.lane || 'LIVE');
  const simPersona = resolveSandboxPersonaForLane(lane, req?.payload?.simulatedPersona);

  return ledgerService.reviewEvidence({
    issueIdOrKey: issueRef,
    lane,
    evidenceId: req?.payload?.evidenceId,
    reviewerId: simPersona ? `sim:${simPersona}` : actor.accountId,
    reviewerLabel: simPersona ? `${simPersona} (Demo Sandbox)` : actor.shortLabel,
    decision: req?.payload?.decision,
    rationale: req?.payload?.rationale,
    isSimulated: Boolean(simPersona)
  });
});

resolver.define('challengeEvidence', async (req) => {
  const actor = requireTrustedActor(req);
  const issueRef = requireTrustedIssueRef(req);
  const lane = normalizeLane(req?.payload?.lane || 'LIVE');
  const simPersona = resolveSandboxPersonaForLane(lane, req?.payload?.simulatedPersona);

  return ledgerService.challengeEvidence({
    issueIdOrKey: issueRef,
    lane,
    evidenceId: req?.payload?.evidenceId,
    challengerId: simPersona ? `sim:${simPersona}` : actor.accountId,
    challengerLabel: simPersona ? `${simPersona} (Demo Sandbox)` : actor.shortLabel,
    rationale: req?.payload?.rationale,
    isSimulated: Boolean(simPersona)
  });
});

resolver.define('seedDemoCase', async (req) => {
  requireTrustedActor(req);
  const issueRef = requireTrustedIssueRef(req);
  return ledgerService.seedDemoCase({ issueIdOrKey: issueRef });
});

resolver.define('verifyEvidence', async (req) => {
  requireTrustedActor(req);
  const issueRef = requireTrustedIssueRef(req);
  const lane = normalizeLane(req?.payload?.lane || 'LIVE');
  const hasCandidate = req?.payload && Object.prototype.hasOwnProperty.call(req.payload, 'candidateClaim');
  return ledgerService.verifyEvidence({
    issueIdOrKey: issueRef,
    lane,
    evidenceId: req?.payload?.evidenceId,
    candidateClaim: hasCandidate ? req.payload.candidateClaim : undefined
  });
});

resolver.define('publishReceiptComment', async (req) => {
  const actor = requireTrustedActor(req);
  const issueRef = requireTrustedIssueRef(req);
  const lane = normalizeLane(req?.payload?.lane || 'LIVE');
  return ledgerService.publishGovernanceDigestComment({
    issueIdOrKey: issueRef,
    lane,
    actorLabel: actor.shortLabel
  });
});

resolver.define('getProjectLedger', async (req) => {
  requireTrustedActor(req);
  const projectRef = requireTrustedProjectRef(req);
  const lane = normalizeLane(req?.payload?.lane || 'LIVE');
  return ledgerService.getProjectLedger({ projectIdOrKey: projectRef, lane });
});

export const handler = resolver.getDefinitions();
export const getChangeReadinessAction = rovoActions.getChangeReadinessAction;
export const verifyEvidenceSealAction = rovoActions.verifyEvidenceSealAction;
export const listEvidencePacketsAction = rovoActions.listEvidencePacketsAction;
export const getProjectGovernanceSummaryAction = rovoActions.getProjectGovernanceSummaryAction;
export const evaluateReleaseGatePolicyAction = rovoActions.evaluateReleaseGatePolicyAction;
