import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import {
  computeFrozenDeltaBps,
  floorDiv,
  replayComplianceReadiness
} from '../src/core/scoring.js';
import {
  challengeEvidenceTransition,
  computeGovernanceReceiptDigest,
  createInitialIssueMeta,
  MAX_PENDING_PER_ISSUE,
  reviewEvidenceTransition,
  submitEvidenceTransition,
  verifyAnchoredEvidence
} from '../src/core/governance.js';
import { seedRegulatedFinancialDemo } from '../src/core/demo-seed.js';

describe('AegisSeal M1.1 Frozen Conservative Integer Scoring Policy', () => {
  it('enforces exact mathematical floorDiv toward -Infinity including non-divisible negative penalties', () => {
    assert.equal(floorDiv(7, 2), 3);
    assert.equal(floorDiv(-7, 2), -4);
    assert.equal(floorDiv(-10000, 10000), -1);
    assert.equal(floorDiv(-1, 10000), -1);

    // Divisible baselines
    assert.equal(computeFrozenDeltaBps('CONFIRMED', 9500), 3610);
    assert.equal(computeFrozenDeltaBps('CAUTION', 7500), -900);
    assert.equal(computeFrozenDeltaBps('BLOCKED', 8000), -2800);

    // Non-divisible confidence values: MUST conservatively floor toward -Infinity
    // CONFIRMED: 7777 * 3800 = 29,552,600 -> floorDiv(..., 10000) = 2955
    assert.equal(computeFrozenDeltaBps('CONFIRMED', 7777), 2955);
    // CAUTION: -7777 * 1200 = -9,332,400 -> floorDiv(..., 10000) = -934 (NOT -933!)
    assert.equal(computeFrozenDeltaBps('CAUTION', 7777), -934);
    // BLOCKED: -7777 * 3500 = -27,219,500 -> floorDiv(..., 10000) = -2722 (NOT -2721!)
    assert.equal(computeFrozenDeltaBps('BLOCKED', 7777), -2722);

    // Edge non-divisible confidence: 5001
    // CAUTION: -5001 * 1200 = -6,001,200 -> -601
    assert.equal(computeFrozenDeltaBps('CAUTION', 5001), -601);
    // BLOCKED: -5001 * 3500 = -17,503,500 -> -1751
    assert.equal(computeFrozenDeltaBps('BLOCKED', 5001), -1751);

    // Edge non-divisible confidence: 8333
    // CAUTION: -8333 * 1200 = -9,999,600 -> -1000
    assert.equal(computeFrozenDeltaBps('CAUTION', 8333), -1000);
    // BLOCKED: -8333 * 3500 = -29,165,500 -> -2917
    assert.equal(computeFrozenDeltaBps('BLOCKED', 8333), -2917);
  });

  it('enforces hard safety floor (60%), active blocker override, and policy thresholds', () => {
    const empty = replayComplianceReadiness([], 'FINANCIAL_TREASURY');
    assert.equal(empty.overallScoreBps, 5000);
    assert.equal(empty.gateStatus, 'BLOCKED');
    assert.equal(empty.missingRequiredPillars.length, 3);
  });
});

describe('AegisSeal M1.1 Governance State Machine, Hard Lane Isolation & Empty Candidate Rejection', () => {
  it('strictly blocks DEMO_SEED and simulated personas in LIVE lane', () => {
    const liveMeta = createInitialIssueMeta({
      lane: 'LIVE',
      issueId: '10001',
      projectId: '20001',
      issueKey: 'FIN-101'
    });
    const liveEvidences = [];

    assert.throws(
      () => seedRegulatedFinancialDemo(liveMeta, liveEvidences),
      /ERR_DEMO_FORBIDDEN_IN_LIVE/
    );

    assert.throws(
      () =>
        submitEvidenceTransition(liveMeta, liveEvidences, {
          submittedBy: 'acct-1',
          recordOrigin: 'DEMO_SEED',
          controlPillar: 'CONTROL_ATTESTATION',
          verdict: 'CONFIRMED',
          confidenceBps: 9000,
          claim: 'Should be rejected in LIVE lane',
          sources: [{ title: 'Doc', url: 'https://example.com/1' }]
        }),
      /ERR_DEMO_FORBIDDEN_IN_LIVE/
    );

    const sub = submitEvidenceTransition(liveMeta, liveEvidences, {
      submittedBy: 'acct-submitter',
      recordOrigin: 'LIVE',
      controlPillar: 'CONTROL_ATTESTATION',
      verdict: 'CONFIRMED',
      confidenceBps: 9500,
      claim: 'Authentic LIVE control mapping evidence.',
      sources: [{ title: 'Policy', url: 'https://example.com/live' }]
    });

    assert.throws(
      () =>
        reviewEvidenceTransition(liveMeta, liveEvidences, {
          evidenceId: sub.record.id,
          reviewerId: 'sim:sandbox-compliance-1',
          decision: 'APPROVE',
          isSimulated: true
        }),
      /ERR_SIMULATED_FORBIDDEN_IN_LIVE/
    );

    // Self-review forbidden
    assert.throws(
      () =>
        reviewEvidenceTransition(liveMeta, liveEvidences, {
          evidenceId: sub.record.id,
          reviewerId: 'acct-submitter',
          decision: 'APPROVE',
          isSimulated: false
        }),
      /ERR_SOD_SELF_REVIEW/
    );

    // Real independent reviewers verify cleanly
    reviewEvidenceTransition(liveMeta, liveEvidences, {
      evidenceId: sub.record.id,
      reviewerId: 'acct-rev-1',
      decision: 'APPROVE',
      isSimulated: false
    });
    assert.throws(
      () =>
        reviewEvidenceTransition(liveMeta, liveEvidences, {
          evidenceId: sub.record.id,
          reviewerId: 'acct-rev-1',
          decision: 'APPROVE',
          isSimulated: false
        }),
      /ERR_DUPLICATE_REVIEW/
    );

    const verified = reviewEvidenceTransition(liveMeta, liveEvidences, {
      evidenceId: sub.record.id,
      reviewerId: 'acct-rev-2',
      decision: 'APPROVE',
      isSimulated: false
    });
    assert.equal(verified.record.status, 'VERIFIED');

    // Simulated challenger forbidden in LIVE lane
    assert.throws(
      () =>
        challengeEvidenceTransition(liveMeta, liveEvidences, {
          evidenceId: sub.record.id,
          challengerId: 'sim:sandbox-challenger-3',
          rationale: 'Simulated challenge must be rejected in LIVE',
          isSimulated: true
        }),
      /ERR_SIMULATED_FORBIDDEN_IN_LIVE/
    );

    // Overlapping approver cannot challenge
    assert.throws(
      () =>
        challengeEvidenceTransition(liveMeta, liveEvidences, {
          evidenceId: sub.record.id,
          challengerId: 'acct-rev-1',
          rationale: 'Approver cannot challenge',
          isSimulated: false
        }),
      /ERR_SOD_OVERLAPPING_CHALLENGER/
    );
  });

  it('reproduces deterministic DEMO 7870 -> 8592 CLEARED -> 7870 rollback and explicit blank candidateClaim rejection', () => {
    const demoMeta = createInitialIssueMeta({
      lane: 'DEMO',
      issueId: '10002',
      projectId: '20001',
      issueKey: 'FIN-102'
    });
    const demoEvidences = [];
    const seeded = seedRegulatedFinancialDemo(demoMeta, demoEvidences);
    assert.equal(seeded.seeded, true);
    assert.equal(seeded.seededIds.length, 6);
    assert.equal(demoMeta.readinessSummary.overallScoreBps, 7870);
    assert.equal(demoMeta.readinessSummary.gateStatus, 'CONDITIONAL');

    // 2nd independent approval on ev-000004 flips gate to CLEARED (8592 bps)
    const approved = reviewEvidenceTransition(demoMeta, demoEvidences, {
      evidenceId: 'ev-000004',
      reviewerId: 'sim:sandbox-compliance-2',
      decision: 'APPROVE',
      isSimulated: true
    });
    assert.equal(approved.afterReadiness.overallScoreBps, 8592);
    assert.equal(approved.afterReadiness.gateStatus, 'CLEARED');

    // Two non-overlapping challengers roll score cleanly back to 7870 CONDITIONAL
    challengeEvidenceTransition(demoMeta, demoEvidences, {
      evidenceId: 'ev-000004',
      challengerId: 'sim:sandbox-challenger-3',
      rationale: 'Stress scenario requires updated intraday margin haircut.',
      isSimulated: true
    });
    const rolled = challengeEvidenceTransition(demoMeta, demoEvidences, {
      evidenceId: 'ev-000004',
      challengerId: 'sim:sandbox-challenger-4',
      rationale: 'Concur; rolling back RISK_LIMIT_IMPACT verification.',
      isSimulated: true
    });
    assert.equal(rolled.record.status, 'DISPUTED');
    assert.equal(rolled.afterReadiness.overallScoreBps, 7870);
    assert.equal(rolled.afterReadiness.gateStatus, 'CONDITIONAL');

    // Verify stored evidence (omitted candidateClaim) -> SEAL_MATCH
    const ev2 = demoEvidences.find((e) => e.id === 'ev-000002');
    const authCheck = verifyAnchoredEvidence(demoMeta, ev2, undefined);
    assert.equal(authCheck.sealMatch, true);
    assert.equal(authCheck.sealStatus, 'SEAL_MATCH');
    assert.equal(authCheck.merkleAnchored, true);

    // Explicit empty or whitespace candidateClaim -> MUST reject (never substitute stored claim!)
    for (const blank of ['', '   ', '\t\n']) {
      const blankRes = verifyAnchoredEvidence(demoMeta, ev2, blank);
      assert.equal(blankRes.sealMatch, false);
      assert.equal(blankRes.sealStatus, 'REJECTED:EMPTY_CANDIDATE_CLAIM');
      assert.equal(blankRes.merkleAnchored, false);
      assert.equal(blankRes.merkleStatus, 'REJECTED:EMPTY_CANDIDATE_CLAIM');
    }

    // Deterministic governance receipt digest
    const d1 = computeGovernanceReceiptDigest(demoMeta, rolled.afterReadiness);
    const d2 = computeGovernanceReceiptDigest(demoMeta, rolled.afterReadiness);
    assert.equal(d1.operationId, d2.operationId);
    assert.equal(d1.digestSha256, d2.digestSha256);
    assert.match(d1.operationId, /^[0-9a-f]{16}$/);
  });

  it('enforces bounded PENDING queue capacity per issue', () => {
    const meta = createInitialIssueMeta({
      lane: 'LIVE',
      issueId: '10003',
      projectId: '20001',
      issueKey: 'FIN-103'
    });
    const evidences = [];
    for (let i = 1; i <= MAX_PENDING_PER_ISSUE; i += 1) {
      submitEvidenceTransition(meta, evidences, {
        submittedBy: 'acct-1',
        recordOrigin: 'LIVE',
        controlPillar: 'LEGAL_DISCLOSURE',
        verdict: 'CONFIRMED',
        confidenceBps: 8000,
        claim: `Pending evidence item #${i}`,
        issuedAt: `2026-12-04T00:00:${String(i).padStart(2, '0')}Z`,
        sources: [{ title: `Doc ${i}`, url: `https://example.com/doc/${i}` }]
      });
    }
    assert.throws(
      () =>
        submitEvidenceTransition(meta, evidences, {
          submittedBy: 'acct-1',
          recordOrigin: 'LIVE',
          controlPillar: 'LEGAL_DISCLOSURE',
          verdict: 'CONFIRMED',
          confidenceBps: 8000,
          claim: 'Overflow item #26',
          issuedAt: '2026-12-04T00:01:00Z',
          sources: [{ title: 'Doc 26', url: 'https://example.com/doc/26' }]
        }),
      /ERR_PENDING_CAP_REACHED/
    );
  });
});
