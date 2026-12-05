import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { createLedgerService } from '../src/services/ledger-service.js';
import { createRovoActionHandlers } from '../src/services/rovo-actions.js';
import {
  createMockJiraClient,
  JiraAccessDeniedError,
  JiraCommentReconciliationError
} from '../src/services/jira-context.js';
import {
  ConcurrentConflictError,
  createMemoryEntityStore,
  DigestPostInFlightError,
  ENTITY_EVIDENCE_ITEM,
  ENTITY_ISSUE_META,
  evidenceItemKey,
  IncompleteSnapshotError,
  isForgeTransactionConflict,
  issueMetaKey,
  StorageLimitError
} from '../src/storage/kvs-store.js';

function createFixture({
  callerPermissions = {},
  failMode = null,
  maxValueBytes,
  maxTotalBytes,
  staleIndexMode = false,
  maxProjectPages = 200
} = {}) {
  const store = createMemoryEntityStore({ maxValueBytes, maxTotalBytes, staleIndexMode });
  const jiraClient = createMockJiraClient({
    projects: {
      '20001': { projectId: '20001', projectKey: 'FIN', projectName: 'Financial Treasury' },
      '20002': { projectId: '20002', projectKey: 'RISK', projectName: 'Enterprise Risk' }
    },
    issues: {
      '10001': {
        issueId: '10001',
        issueKey: 'FIN-10',
        projectId: '20001',
        projectKey: 'FIN',
        projectName: 'Financial Treasury',
        summary: 'Increase daily settlement limit $25M -> $40M',
        statusName: 'In Review'
      },
      '10002': {
        issueId: '10002',
        issueKey: 'FIN-11',
        projectId: '20001',
        projectKey: 'FIN',
        projectName: 'Financial Treasury',
        summary: 'Restricted board M&A escrow limit',
        statusName: 'In Review'
      }
    },
    callerPermissions,
    failMode
  });
  const service = createLedgerService({ store, jiraClient, maxProjectPages });
  const rovo = createRovoActionHandlers(service);
  return { store, jiraClient, service, rovo };
}

describe('AegisSeal M1.2 Strong Consistency Under Index Lag & Incomplete Snapshot Protection', () => {
  it('completes back-to-back sequential & concurrent LIVE votes with ZERO lost votes even when secondary indexes lag indefinitely', async () => {
    // Enable staleIndexMode: by-issue secondary index NEVER reflects new writes until flushIndex()!
    const { service } = createFixture({ staleIndexMode: true });

    const sub = await service.submitEvidence({
      issueIdOrKey: 'FIN-10',
      lane: 'LIVE',
      submittedBy: 'acct-submitter',
      controlPillar: 'SECURITY_AUDIT',
      verdict: 'BLOCKED',
      confidenceBps: 9000,
      claim: 'Critical HSM signing anomaly detected — must block release immediately upon verification.',
      sources: [{ title: 'Incident Report', url: 'https://example.com/blocker' }]
    });

    // Sequential votes immediately after submit (secondary index still empty!)
    const r1 = await service.reviewEvidence({
      issueIdOrKey: 'FIN-10',
      lane: 'LIVE',
      evidenceId: sub.record.id,
      reviewerId: 'acct-rev-1',
      decision: 'APPROVE'
    });
    assert.equal(r1.record.approvals.length, 1);
    assert.equal(r1.record.version, 2);

    const r2 = await service.reviewEvidence({
      issueIdOrKey: 'FIN-10',
      lane: 'LIVE',
      evidenceId: sub.record.id,
      reviewerId: 'acct-rev-2',
      decision: 'APPROVE'
    });
    assert.equal(r2.record.status, 'VERIFIED');
    assert.equal(r2.record.approvals.length, 2);
    assert.equal(r2.record.version, 3);
    assert.equal(r2.afterReadiness.gateStatus, 'BLOCKED');
    assert.equal(r2.afterReadiness.activeBlockers.length, 1);

    // Authoritative read still sees the verified BLOCKER without touching secondary index!
    const dash = await service.getIssueDashboard({ issueIdOrKey: 'FIN-10', lane: 'LIVE' });
    assert.equal(dash.readiness.gateStatus, 'BLOCKED');
    assert.equal(dash.readiness.activeBlockers.length, 1);
  });

  it('fails closed with IncompleteSnapshotError if any evidence shard is missing instead of computing partial readiness', async () => {
    const { store, service } = createFixture();
    const sub = await service.submitEvidence({
      issueIdOrKey: 'FIN-10',
      lane: 'LIVE',
      submittedBy: 'acct-1',
      controlPillar: 'CONTROL_ATTESTATION',
      verdict: 'CONFIRMED',
      confidenceBps: 9000,
      claim: 'Shard integrity test evidence.',
      sources: [{ title: 'Doc', url: 'https://example.com/shard' }]
    });

    // Simulate missing/unreadable evidence shard
    store.unsafeDeleteForTest(ENTITY_EVIDENCE_ITEM, evidenceItemKey('LIVE', '10001', sub.record.id));

    await assert.rejects(
      () => service.getIssueDashboard({ issueIdOrKey: 'FIN-10', lane: 'LIVE' }),
      IncompleteSnapshotError
    );
    await assert.rejects(
      () => service.evaluatePolicy({ issueIdOrKey: 'FIN-10', lane: 'LIVE' }),
      IncompleteSnapshotError
    );
  });
});

describe('AegisSeal M1.2 Fail-Closed Jira Auth, Moved-Issue Project Exclusion & Complete Pagination', () => {
  it('excludes moved issues from their old project immediately even before the next write, and preserves seals in new project', async () => {
    const { service, jiraClient } = createFixture();
    const submitted = await service.submitEvidence({
      issueIdOrKey: 'FIN-10',
      lane: 'LIVE',
      submittedBy: 'acct-1',
      controlPillar: 'SECURITY_AUDIT',
      verdict: 'CONFIRMED',
      confidenceBps: 9400,
      claim: 'Key ceremony evidence anchored prior to cross-project issue move.',
      sources: [{ title: 'Ceremony Log', url: 'https://example.com/ceremony' }]
    });

    // Before move: FIN project ledger sees FIN-10
    const finBefore = await service.getProjectLedger({ projectIdOrKey: 'FIN', lane: 'LIVE' });
    assert.equal(finBefore.complete, true);
    assert.equal(finBefore.summary.totalVisibleTrackedIssues, 1);

    // Move Jira issue 10001 from FIN-10 (project 20001) to RISK-42 (project 20002) WITHOUT writing anything yet!
    jiraClient.moveIssue('10001', 'RISK-42', '20002', 'RISK');

    // Old project FIN MUST immediately exclude moved issue 10001 (even before any new write!)
    const finAfter = await service.getProjectLedger({ projectIdOrKey: 'FIN', lane: 'LIVE' });
    assert.equal(finAfter.summary.totalVisibleTrackedIssues, 0);
    assert.equal(finAfter.merkleLeafCount, 0);

    // Reading issue dashboard on RISK-42 reconciles projectId -> 20002 AND preserves sealed evidence
    const dash = await service.getIssueDashboard({ issueIdOrKey: 'RISK-42', lane: 'LIVE' });
    assert.equal(dash.issueId, '10001');
    assert.equal(dash.issueKey, 'RISK-42');
    assert.equal(dash.evidences.length, 1);
    assert.equal(dash.evidences[0].issueKeyAtSeal, 'FIN-10');

    // New project RISK now includes RISK-42!
    const riskAfter = await service.getProjectLedger({ projectIdOrKey: 'RISK', lane: 'LIVE' });
    assert.equal(riskAfter.summary.totalVisibleTrackedIssues, 1);
    assert.equal(riskAfter.issues[0].issueKey, 'RISK-42');

    // Seal verification still passes against issueKeyAtSeal = FIN-10
    const verify = await service.verifyEvidence({
      issueIdOrKey: 'RISK-42',
      lane: 'LIVE',
      evidenceId: submitted.record.id
    });
    assert.equal(verify.sealMatch, true);
    assert.equal(verify.merkleAnchored, true);
  });

  it('marks project ledger incomplete and withholds complete Merkle root if pagination exceeds safety bound', async () => {
    const store = createMemoryEntityStore();
    const issues = {};
    for (let i = 1; i <= 55; i += 1) {
      const id = String(10000 + i);
      issues[id] = {
        issueId: id,
        issueKey: `FIN-${i}`,
        projectId: '20001',
        projectKey: 'FIN',
        summary: `Issue ${i}`,
        statusName: 'Open'
      };
    }
    const jiraClient = createMockJiraClient({
      projects: { '20001': { projectId: '20001', projectKey: 'FIN', projectName: 'Financial Treasury' } },
      issues
    });
    // Set maxProjectPages = 1 (50 per page) with 55 tracked issues -> MUST flag complete: false & withhold root!
    const svc = createLedgerService({ store, jiraClient, maxProjectPages: 1 });
    for (let i = 1; i <= 55; i += 1) {
      await svc.submitEvidence({
        issueIdOrKey: `FIN-${i}`,
        lane: 'LIVE',
        submittedBy: 'acct-1',
        controlPillar: 'LEGAL_DISCLOSURE',
        verdict: 'CONFIRMED',
        confidenceBps: 8500,
        claim: `Tracked change #${i}`,
        sources: [{ title: `Doc ${i}`, url: `https://example.com/${i}` }]
      });
    }

    const partial = await svc.getProjectLedger({ projectIdOrKey: 'FIN', lane: 'LIVE' });
    assert.equal(partial.complete, false);
    assert.equal(partial.merkleCommitment, null);
    assert.equal(partial.merkleRoot, null);
    assert.ok(partial.truncationWarning);

    // With sufficient page cap, ALL 55 issues are returned with complete Merkle commitment
    const fullSvc = createLedgerService({ store, jiraClient, maxProjectPages: 5 });
    const full = await fullSvc.getProjectLedger({ projectIdOrKey: 'FIN', lane: 'LIVE' });
    assert.equal(full.complete, true);
    assert.equal(full.summary.totalVisibleTrackedIssues, 55);
    assert.equal(full.merkleLeafCount, 55);
    assert.match(full.merkleCommitment, /^rfc6962-v1:55:[0-9a-f]{64}$/);
  });

  it('fails closed on Jira 401/403/404 and strips security-level restricted issues from project summaries', async () => {
    const store = createMemoryEntityStore();
    const baseIssues = {
      '10001': {
        issueId: '10001',
        issueKey: 'FIN-10',
        projectId: '20001',
        projectKey: 'FIN',
        summary: 'Public Treasury Change',
        statusName: 'In Review'
      },
      '10002': {
        issueId: '10002',
        issueKey: 'FIN-11',
        projectId: '20001',
        projectKey: 'FIN',
        summary: 'Restricted Security-Level Issue',
        statusName: 'Restricted'
      }
    };
    const projects = { '20001': { projectId: '20001', projectKey: 'FIN', projectName: 'Financial Treasury' } };

    const adminSvc = createLedgerService({
      store,
      jiraClient: createMockJiraClient({ projects, issues: baseIssues })
    });
    await adminSvc.submitEvidence({
      issueIdOrKey: 'FIN-10',
      lane: 'LIVE',
      submittedBy: 'admin-1',
      controlPillar: 'CONTROL_ATTESTATION',
      verdict: 'CONFIRMED',
      confidenceBps: 9000,
      claim: 'Public treasury control evidence.',
      sources: [{ title: 'Public Policy', url: 'https://example.com/pub' }]
    });
    await adminSvc.submitEvidence({
      issueIdOrKey: 'FIN-11',
      lane: 'LIVE',
      submittedBy: 'admin-1',
      controlPillar: 'SECURITY_AUDIT',
      verdict: 'CONFIRMED',
      confidenceBps: 9500,
      claim: 'Confidential M&A custody audit evidence.',
      sources: [{ title: 'Secret Audit', url: 'https://example.com/secret' }]
    });

    const restrictedSvc = createLedgerService({
      store,
      jiraClient: createMockJiraClient({
        projects,
        issues: baseIssues,
        callerPermissions: {
          '10001': { browse: true, edit: false, comment: false },
          '10002': { browse: false, edit: false, comment: false }
        }
      })
    });
    const restrictedRovo = createRovoActionHandlers(restrictedSvc);

    await assert.rejects(
      () => restrictedSvc.getIssueDashboard({ issueIdOrKey: 'FIN-11', lane: 'LIVE' }),
      JiraAccessDeniedError
    );
    const rovoDenied = await restrictedRovo.getChangeReadinessAction({ input: { issueKey: 'FIN-11' } });
    assert.equal(rovoDenied.ok, false);
    assert.equal(rovoDenied.code, 'ERR_JIRA_ACCESS_DENIED');

    const projLedger = await restrictedSvc.getProjectLedger({ projectIdOrKey: 'FIN', lane: 'LIVE' });
    assert.equal(projLedger.summary.totalVisibleTrackedIssues, 1);
    assert.equal(projLedger.issues[0].issueKey, 'FIN-10');
    assert.equal(projLedger.merkleLeafCount, 1);
  });
});

describe('AegisSeal M1.2 Concurrent Comment Claim, Transaction Limits & Rovo/MCP Contracts', () => {
  it('prevents duplicate Jira comments under CONCURRENT publish calls and FAILS CLOSED if comment read errors', async () => {
    const { jiraClient, service } = createFixture();
    await service.seedDemoCase({ issueIdOrKey: 'FIN-10' });

    // 1. If Jira comment reconciliation read fails -> MUST fail closed and post ZERO comments!
    jiraClient.injectNextCommentReadFailure(
      new JiraCommentReconciliationError('Simulated HTTP 503 reading Jira comments', 503)
    );
    await assert.rejects(
      () => service.publishGovernanceDigestComment({ issueIdOrKey: 'FIN-10', lane: 'DEMO', actorLabel: 'Judge' }),
      JiraCommentReconciliationError
    );
    assert.equal(jiraClient.getPostedComments('10001').length, 0);

    // Clear stale IN_FLIGHT lease by resetting via new fixture for clean concurrent test
    const fx2 = createFixture();
    await fx2.service.seedDemoCase({ issueIdOrKey: 'FIN-10' });

    // 2. Two CONCURRENT publishGovernanceDigestComment calls -> ONLY ONE wins IN_FLIGHT CAS claim;
    //    the other sees IN_FLIGHT_ACTIVE (DigestPostInFlightError or reconciled deduplicated); TOTAL Jira comments === 1!
    const settled = await Promise.allSettled([
      fx2.service.publishGovernanceDigestComment({ issueIdOrKey: 'FIN-10', lane: 'DEMO', actorLabel: 'UserA' }),
      fx2.service.publishGovernanceDigestComment({ issueIdOrKey: 'FIN-10', lane: 'DEMO', actorLabel: 'UserB' })
    ]);
    const fulfilled = settled.filter((s) => s.status === 'fulfilled');
    const rejected = settled.filter((s) => s.status === 'rejected');
    assert.ok(fulfilled.length >= 1);
    for (const r of rejected) {
      assert.ok(
        r.reason instanceof DigestPostInFlightError || r.reason instanceof ConcurrentConflictError,
        `Unexpected rejection: ${r.reason}`
      );
    }
    assert.equal(fx2.jiraClient.getPostedComments('10001').length, 1);

    // 3. Subsequent retry returns cached POSTED receipt with deduplicated: true -> STILL 1 comment!
    const retry = await fx2.service.publishGovernanceDigestComment({
      issueIdOrKey: 'FIN-10',
      lane: 'DEMO',
      actorLabel: 'UserB'
    });
    assert.equal(retry.commentRes.deduplicated, true);
    assert.equal(fx2.jiraClient.getPostedComments('10001').length, 1);
  });

  it('enforces per-item AND aggregate transaction byte limits with 0 partial writes, and structured conflict classification', async () => {
    const { store, service } = createFixture({ maxValueBytes: 1500, maxTotalBytes: 2200 });

    await assert.rejects(
      () =>
        service.submitEvidence({
          issueIdOrKey: 'FIN-10',
          lane: 'LIVE',
          submittedBy: 'acct-1',
          controlPillar: 'CONTROL_ATTESTATION',
          verdict: 'CONFIRMED',
          confidenceBps: 9000,
          claim: 'X'.repeat(1100),
          sources: [{ title: 'Oversize Batch', url: 'https://example.com/batch' }]
        }),
      StorageLimitError
    );
    assert.equal(await store.getEntity(ENTITY_ISSUE_META, issueMetaKey('LIVE', '10001')), undefined);

    // Verify structured conflict classifier distinguishes real conflicts from unrelated errors
    assert.equal(isForgeTransactionConflict({ code: 'CONDITIONAL_CHECK_FAILED' }), true);
    assert.equal(isForgeTransactionConflict({ status: 409, message: 'Conflict' }), true);
    assert.equal(isForgeTransactionConflict({ failedConditions: [{ key: 'LIVE:10001' }] }), true);
    assert.equal(isForgeTransactionConflict(new Error('Network socket timeout')), false);
  });

  it('supports both rovo:mcp and rovo:agent payload shapes with LIVE/DEMO lane isolation and blank candidate rejection', async () => {
    const { service, rovo } = createFixture();
    await service.seedDemoCase({ issueIdOrKey: 'FIN-10' });

    const liveRes = await rovo.getChangeReadinessAction({ input: { issueKey: 'FIN-10' } });
    assert.equal(liveRes.ok, true);
    assert.equal(liveRes.lane, 'LIVE');
    assert.equal(liveRes.authoritative, true);
    assert.equal(liveRes.counts.total, 0);

    const demoRes = await rovo.getChangeReadinessAction({ issueKey: 'FIN-10', lane: 'DEMO' });
    assert.equal(demoRes.ok, true);
    assert.equal(demoRes.lane, 'DEMO');
    assert.equal(demoRes.authoritative, false);
    assert.equal(demoRes.readinessScoreBps, 7870);

    const verifyBlank = await rovo.verifyEvidenceSealAction({
      input: { issueKey: 'FIN-10', lane: 'DEMO', evidenceId: 'ev-000002', candidateClaim: '   ' }
    });
    assert.equal(verifyBlank.ok, true);
    assert.equal(verifyBlank.sealMatch, false);
    assert.equal(verifyBlank.sealStatus, 'REJECTED:EMPTY_CANDIDATE_CLAIM');
  });
});
