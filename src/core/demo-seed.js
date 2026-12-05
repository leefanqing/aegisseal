/**
 * Regulated Financial Services Demo Seeder — Strictly Isolated to DEMO Lane (M1.1)
 *
 * Refuses to execute on LIVE lane (ERR_DEMO_FORBIDDEN_IN_LIVE).
 * Populates a realistic institutional Treasury Limit Change inside the isolated DEMO sandbox:
 * - ev-000001: CONTROL_ATTESTATION  -> VERIFIED (2/2)
 * - ev-000002: SECURITY_AUDIT       -> VERIFIED (2/2, 3 public sources)
 * - ev-000003: RISK_LIMIT_IMPACT    -> VERIFIED then DISPUTED_ROLLBACK (2 non-overlapping challengers)
 * - ev-000004: RISK_LIMIT_IMPACT    -> PENDING (1/2; 2nd independent approval flips 78.7% -> 85.9% CLEARED!)
 * - ev-000005: OPERATIONAL_ROLLBACK -> VERIFIED (2/2)
 * - ev-000006: LEGAL_DISCLOSURE     -> VERIFIED (2/2)
 */

import {
  challengeEvidenceTransition,
  reviewEvidenceTransition,
  submitEvidenceTransition
} from './governance.js';

export function seedRegulatedFinancialDemo(meta, allEvidences) {
  if (meta.lane !== 'DEMO') {
    throw new Error('ERR_DEMO_FORBIDDEN_IN_LIVE: Demo compliance seeding is strictly confined to the DEMO sandbox lane');
  }
  if (allEvidences.some((e) => e.recordOrigin === 'DEMO_SEED')) {
    return { seeded: false, reason: 'Demo compliance records are already present in this issue DEMO sandbox.', newEvidences: [], newEvents: [] };
  }

  const newEvents = [];
  const newEvidences = [];

  const track = (res) => {
    if (res.record && !newEvidences.includes(res.record)) newEvidences.push(res.record);
    if (res.event) newEvents.push(res.event);
    return res;
  };

  // 1. Control & Regulatory Mapping -> VERIFIED (2/2)
  const ev1 = track(submitEvidenceTransition(meta, allEvidences, {
    submittedBy: 'demo-submitter-treasury-ops',
    submittedByLabel: 'Treasury Ops Lead (Demo)',
    recordOrigin: 'DEMO_SEED',
    controlPillar: 'CONTROL_ATTESTATION',
    verdict: 'CONFIRMED',
    confidenceBps: 9400,
    issuedAt: '2026-12-01T09:00:00Z',
    claim: 'Change ticket maps daily institutional settlement limit increase ($25M to $40M) to DORA ICT Change Control Art. 9 and FSA Operational Risk guidelines with zero unresolved policy exceptions.',
    sources: [
      { title: 'EU DORA Operational Resilience Framework (EIOPA)', url: 'https://www.eiopa.europa.eu/digital-operational-resilience-act-dora_en' },
      { title: 'FSA Japan English Supervisory Guidelines Portal', url: 'https://www.fsa.go.jp/en/' }
    ]
  }));
  track(reviewEvidenceTransition(meta, allEvidences, {
    evidenceId: ev1.record.id,
    reviewerId: 'demo-compliance-officer-1',
    reviewerLabel: 'Compliance Officer A (Demo)',
    decision: 'APPROVE',
    rationale: 'Verified policy mapping against ICT change governance matrix.',
    isSimulated: true,
    timestamp: '2026-12-01T09:15:00Z'
  }));
  track(reviewEvidenceTransition(meta, allEvidences, {
    evidenceId: ev1.record.id,
    reviewerId: 'demo-compliance-officer-2',
    reviewerLabel: 'Compliance Officer B (Demo)',
    decision: 'APPROVE',
    rationale: 'Second independent attestation confirmed; control mapping complete.',
    isSimulated: true,
    timestamp: '2026-12-01T09:20:00Z'
  }));

  // 2. Security & Audit Verification -> VERIFIED (2/2, 3 sources)
  const ev2 = track(submitEvidenceTransition(meta, allEvidences, {
    submittedBy: 'demo-submitter-sec-eng',
    submittedByLabel: 'Custody Security Eng (Demo)',
    recordOrigin: 'DEMO_SEED',
    controlPillar: 'SECURITY_AUDIT',
    verdict: 'CONFIRMED',
    confidenceBps: 9600,
    issuedAt: '2026-12-01T10:00:00Z',
    claim: 'HSM multisig quorum policy and signing circuit breakers passed independent penetration and cryptographic key-ceremony audit with 0 critical or high findings.',
    sources: [
      { title: 'NIST Cybersecurity Framework 2.0 Reference', url: 'https://www.nist.gov/cyberframework' },
      { title: 'RFC 6962 Certificate Transparency Merkle Spec', url: 'https://www.rfc-editor.org/rfc/rfc6962' },
      { title: 'BIS Principles for Operational Resilience', url: 'https://www.bis.org/bcbs/publ/d515.htm' }
    ]
  }));
  track(reviewEvidenceTransition(meta, allEvidences, {
    evidenceId: ev2.record.id,
    reviewerId: 'demo-sec-auditor-1',
    reviewerLabel: 'Security Auditor A (Demo)',
    decision: 'APPROVE',
    rationale: 'Audit report digest and zero-high-finding attestation verified.',
    isSimulated: true,
    timestamp: '2026-12-01T10:15:00Z'
  }));
  track(reviewEvidenceTransition(meta, allEvidences, {
    evidenceId: ev2.record.id,
    reviewerId: 'demo-sec-auditor-2',
    reviewerLabel: 'Security Auditor B (Demo)',
    decision: 'APPROVE',
    rationale: 'Independent sign-off on HSM threshold ceremony evidence.',
    isSimulated: true,
    timestamp: '2026-12-01T10:25:00Z'
  }));

  // 3. Risk Limit Impact -> VERIFIED then challenged by 2 NON-OVERLAPPING challengers -> DISPUTED_ROLLBACK
  const ev3 = track(submitEvidenceTransition(meta, allEvidences, {
    submittedBy: 'demo-submitter-treasury-ops',
    submittedByLabel: 'Treasury Ops Lead (Demo)',
    recordOrigin: 'DEMO_SEED',
    controlPillar: 'RISK_LIMIT_IMPACT',
    verdict: 'CONFIRMED',
    confidenceBps: 9000,
    issuedAt: '2026-12-01T11:00:00Z',
    claim: 'Initial intraday liquidity stress simulation used Q3 baseline volatility instead of peak tail-event shock parameters for the $40M settlement tier.',
    sources: [
      { title: 'BIS Liquidity Risk Management Principles', url: 'https://www.bis.org/publ/bcbs144.htm' }
    ]
  }));
  track(reviewEvidenceTransition(meta, allEvidences, {
    evidenceId: ev3.record.id,
    reviewerId: 'demo-risk-reviewer-1',
    reviewerLabel: 'Risk Analyst A (Demo)',
    decision: 'APPROVE',
    rationale: 'Preliminary stress run checked.',
    isSimulated: true,
    timestamp: '2026-12-01T11:10:00Z'
  }));
  track(reviewEvidenceTransition(meta, allEvidences, {
    evidenceId: ev3.record.id,
    reviewerId: 'demo-risk-reviewer-2',
    reviewerLabel: 'Risk Analyst B (Demo)',
    decision: 'APPROVE',
    rationale: 'Approved initial stress run.',
    isSimulated: true,
    timestamp: '2026-12-01T11:12:00Z'
  }));
  track(challengeEvidenceTransition(meta, allEvidences, {
    evidenceId: ev3.record.id,
    challengerId: 'demo-risk-challenger-3',
    challengerLabel: 'Chief Risk Reviewer C (Demo)',
    rationale: 'Q3 baseline omits 99.9% tail-stress scenario required for $40M daily limit tier.',
    isSimulated: true,
    timestamp: '2026-12-01T11:30:00Z'
  }));
  track(challengeEvidenceTransition(meta, allEvidences, {
    evidenceId: ev3.record.id,
    challengerId: 'demo-risk-challenger-4',
    challengerLabel: 'Internal Audit Lead D (Demo)',
    rationale: 'Concur with risk challenge; overturning ev-000003 pending updated tail-stress run.',
    isSimulated: true,
    timestamp: '2026-12-01T11:35:00Z'
  }));

  // 4. Updated Risk Stress Evidence -> PENDING (1/2)
  const ev4 = track(submitEvidenceTransition(meta, allEvidences, {
    submittedBy: 'demo-submitter-treasury-ops',
    submittedByLabel: 'Treasury Ops Lead (Demo)',
    recordOrigin: 'DEMO_SEED',
    controlPillar: 'RISK_LIMIT_IMPACT',
    verdict: 'CONFIRMED',
    confidenceBps: 9500,
    issuedAt: '2026-12-01T13:00:00Z',
    claim: 'Updated 99.9% tail-event liquidity stress test confirms 2.4x reserve coverage buffer under $40M daily settlement cap with automated 15-minute circuit breaker.',
    sources: [
      { title: 'BIS Principles for Sound Liquidity Risk Management', url: 'https://www.bis.org/publ/bcbs144.htm' },
      { title: 'Federal Reserve SR 11-7 Model Risk Management Guidance', url: 'https://www.federalreserve.gov/supervisionreg/srletters/sr1107.htm' }
    ]
  }));
  track(reviewEvidenceTransition(meta, allEvidences, {
    evidenceId: ev4.record.id,
    reviewerId: 'demo-risk-challenger-3',
    reviewerLabel: 'Chief Risk Reviewer C (Demo)',
    decision: 'APPROVE',
    rationale: 'Tail-event 99.9% stress buffer and circuit-breaker evidence verified (1/2 quorum).',
    isSimulated: true,
    timestamp: '2026-12-01T13:15:00Z'
  }));

  // 5. Operational Rollback Readiness -> VERIFIED (2/2)
  const ev5 = track(submitEvidenceTransition(meta, allEvidences, {
    submittedBy: 'demo-submitter-sre',
    submittedByLabel: 'Platform Reliability Lead (Demo)',
    recordOrigin: 'DEMO_SEED',
    controlPillar: 'OPERATIONAL_ROLLBACK',
    verdict: 'CONFIRMED',
    confidenceBps: 9500,
    issuedAt: '2026-12-01T13:20:00Z',
    claim: 'Automated settlement cap rollback drill completed in staging within 42 seconds with zero dropped ledger entries and full reconciliation parity.',
    sources: [
      { title: 'NIST SP 800-34 Contingency Planning Guide', url: 'https://csrc.nist.gov/publications/detail/sp/800-34/rev-1/final' }
    ]
  }));
  track(reviewEvidenceTransition(meta, allEvidences, {
    evidenceId: ev5.record.id,
    reviewerId: 'demo-compliance-officer-1',
    reviewerLabel: 'Compliance Officer A (Demo)',
    decision: 'APPROVE',
    rationale: 'Rollback rehearsal SLA (<60s) and zero-loss reconciliation verified.',
    isSimulated: true,
    timestamp: '2026-12-01T13:25:00Z'
  }));
  track(reviewEvidenceTransition(meta, allEvidences, {
    evidenceId: ev5.record.id,
    reviewerId: 'demo-sec-auditor-2',
    reviewerLabel: 'Security Auditor B (Demo)',
    decision: 'APPROVE',
    rationale: 'Second independent verification of rollback drill logs.',
    isSimulated: true,
    timestamp: '2026-12-01T13:28:00Z'
  }));

  // 6. Legal Disclosure -> VERIFIED (2/2)
  const ev6 = track(submitEvidenceTransition(meta, allEvidences, {
    submittedBy: 'demo-submitter-legal',
    submittedByLabel: 'Regulatory Counsel (Demo)',
    recordOrigin: 'DEMO_SEED',
    controlPillar: 'LEGAL_DISCLOSURE',
    verdict: 'CONFIRMED',
    confidenceBps: 9200,
    issuedAt: '2026-12-01T13:30:00Z',
    claim: 'Updated institutional client settlement schedule disclosure and immutable 7-year recordkeeping retention notice reviewed and signed off by legal.',
    sources: [
      { title: 'SEC Rule 17a-4 Electronic Recordkeeping Overview', url: 'https://www.sec.gov/rules-regulations' }
    ]
  }));
  track(reviewEvidenceTransition(meta, allEvidences, {
    evidenceId: ev6.record.id,
    reviewerId: 'demo-compliance-officer-2',
    reviewerLabel: 'Compliance Officer B (Demo)',
    decision: 'APPROVE',
    rationale: 'Client disclosure text and 7-year WORM retention mapping confirmed.',
    isSimulated: true,
    timestamp: '2026-12-01T13:35:00Z'
  }));
  track(reviewEvidenceTransition(meta, allEvidences, {
    evidenceId: ev6.record.id,
    reviewerId: 'demo-risk-challenger-4',
    reviewerLabel: 'Internal Audit Lead D (Demo)',
    decision: 'APPROVE',
    rationale: 'Independent sign-off on legal recordkeeping compliance.',
    isSimulated: true,
    timestamp: '2026-12-01T13:38:00Z'
  }));

  return {
    seeded: true,
    seededIds: newEvidences.map((e) => e.id),
    newEvidences,
    newEvents
  };
}
