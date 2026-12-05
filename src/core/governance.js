/**
 * AegisSeal Separation-of-Duties (SoD) Governance State Machine (M1.2)
 *
 * Security & Strong-Consistency Guarantees:
 * - Hard lane isolation: LIVE governance strictly forbids DEMO_SEED records and simulated personas.
 * - Strongly-consistent evidence index: issue-meta tracks evidenceIdsOrdered + evidenceVersions so
 *   authoritative reads fetch every evidence-item by strongly-consistent primary key and fail closed
 *   if any shard is missing or version-mismatched (NEVER relies on eventually-consistent secondary indexes).
 * - Per-evidence version CAS: submit/review/challenge return exact expectedPrevVersion + nextVersion
 *   for atomic dual-entity CAS commit in kvs.transact().
 * - Stable Jira IDs (issueId / projectId) as immutable primary keys; issueKeyAtSeal stored per evidence.
 * - Zero self-approval, independent dual-review quorum (2/2), non-overlapping dual-challenge rollback (2/2).
 */

import {
  computeEvidenceSeal,
  normalizeIssueKey,
  normalizeLane,
  normalizeStableId,
  nowIsoUtc,
  sha256Hex,
  validateSafeText
} from './crypto.js';
import {
  appendToFrontier,
  computeFrontierRoot,
  createEmptyFrontier,
  formatCommitment,
  generateInclusionProof,
  verifyInclusionProof
} from './merkle.js';
import {
  computeFrozenDeltaBps,
  DEFAULT_POLICY_PROFILE,
  replayComplianceReadiness,
  resolvePolicyProfile
} from './scoring.js';

export const APPROVAL_QUORUM = 2;
export const REJECTION_QUORUM = 2;
export const CHALLENGE_QUORUM = 2;
export const MAX_PENDING_PER_ISSUE = 25;
export const MAX_EVIDENCES_PER_ISSUE = 250;
export const AUDIT_CHUNK_SIZE = 25;

export function formatSeqId(prefix, seq) {
  return `${prefix}-${String(seq).padStart(6, '0')}`;
}

export function auditChunkIndexForSeq(auditSeq) {
  return Math.floor((auditSeq - 1) / AUDIT_CHUNK_SIZE);
}

export function formatChunkId(chunkIndex) {
  return String(chunkIndex).padStart(6, '0');
}

export function createInitialIssueMeta({
  lane,
  issueId,
  projectId,
  issueKey,
  policyProfile = DEFAULT_POLICY_PROFILE,
  timestamp
}) {
  const cleanLane = normalizeLane(lane);
  const cleanIssueId = normalizeStableId(issueId, 'issueId');
  const cleanProjectId = normalizeStableId(projectId, 'projectId');
  const cleanKey = normalizeIssueKey(issueKey);
  const profile = resolvePolicyProfile(policyProfile);
  const ts = timestamp || nowIsoUtc();

  const initialReadiness = replayComplianceReadiness([], profile.key);

  return {
    schemaVersion: 3,
    version: 0,
    lane: cleanLane,
    issueId: cleanIssueId,
    projectId: cleanProjectId,
    lastIssueKey: cleanKey,
    policyProfile: profile.key,
    nextEvidenceSeq: 1,
    nextApprovalOrder: 1,
    nextAuditSeq: 1,
    evidenceIdsOrdered: [],
    evidenceVersions: {},
    sealsOrdered: [],
    merkleFrontier: createEmptyFrontier(),
    evidenceCount: 0,
    counts: {
      total: 0,
      pending: 0,
      verified: 0,
      rejected: 0,
      disputed: 0,
      simulatedVotePackets: 0
    },
    readinessSummary: {
      policyProfile: initialReadiness.policyProfile,
      gateStatus: initialReadiness.gateStatus,
      overallScoreBps: initialReadiness.overallScoreBps,
      overallScoreDisplay: initialReadiness.overallScoreDisplay
    },
    publishedReceipts: {},
    createdAt: ts,
    updatedAt: ts
  };
}

function normalizeActorId(actorId, label = 'actorId') {
  return validateSafeText(String(actorId ?? ''), label, { maxBytes: 128, allowNewlines: false });
}

export function recomputeMetaSummaries(meta, allEvidences) {
  const counts = {
    total: 0,
    pending: 0,
    verified: 0,
    rejected: 0,
    disputed: 0,
    simulatedVotePackets: 0
  };
  for (const ev of allEvidences) {
    counts.total += 1;
    const key = ev.status.toLowerCase();
    if (key in counts) counts[key] += 1;
    const hasSim =
      ev.approvals.some((v) => v.isSimulated) ||
      ev.rejections.some((v) => v.isSimulated) ||
      ev.challenges.some((v) => v.isSimulated);
    if (hasSim) counts.simulatedVotePackets += 1;
  }

  const readiness = replayComplianceReadiness(allEvidences, meta.policyProfile);
  meta.evidenceCount = counts.total;
  meta.counts = counts;
  meta.readinessSummary = {
    policyProfile: readiness.policyProfile,
    gateStatus: readiness.gateStatus,
    overallScoreBps: readiness.overallScoreBps,
    overallScoreDisplay: readiness.overallScoreDisplay
  };
  return readiness;
}

export function setPolicyProfileTransition(
  meta,
  allEvidences,
  { policyProfile, actorId, actorLabel, issueKey, timestamp }
) {
  const profile = resolvePolicyProfile(policyProfile);
  const cleanActor = normalizeActorId(actorId);
  const ts = timestamp || nowIsoUtc();
  if (issueKey) meta.lastIssueKey = normalizeIssueKey(issueKey);

  const prevProfile = meta.policyProfile;
  const beforeReadiness = replayComplianceReadiness(allEvidences, prevProfile);
  meta.policyProfile = profile.key;
  meta.updatedAt = ts;
  const afterReadiness = recomputeMetaSummaries(meta, allEvidences);

  const auditSeq = meta.nextAuditSeq++;
  const event = {
    id: formatSeqId('au', auditSeq),
    seq: auditSeq,
    type: 'POLICY_PROFILE_UPDATED',
    lane: meta.lane,
    issueId: meta.issueId,
    issueKey: meta.lastIssueKey,
    actorId: cleanActor,
    actorLabel: actorLabel || cleanActor,
    fromProfile: prevProfile,
    toProfile: profile.key,
    beforeScoreBps: beforeReadiness.overallScoreBps,
    afterScoreBps: afterReadiness.overallScoreBps,
    beforeGate: beforeReadiness.gateStatus,
    afterGate: afterReadiness.gateStatus,
    timestamp: ts
  };

  return { event, readiness: afterReadiness };
}

/**
 * Submits a new cryptographically sealed evidence packet in PENDING state (0 initial votes).
 * Enforces hard lane isolation (DEMO_SEED strictly rejected in LIVE lane) and records initial version = 1.
 */
export function submitEvidenceTransition(meta, allEvidences, input) {
  const actorId = normalizeActorId(input.submittedBy, 'submittedBy');
  const actorLabel = validateSafeText(input.submittedByLabel || actorId, 'submittedByLabel', { maxBytes: 128 });
  const recordOrigin = input.recordOrigin === 'DEMO_SEED' ? 'DEMO_SEED' : 'LIVE';

  if (meta.lane === 'LIVE' && recordOrigin !== 'LIVE') {
    throw new Error('ERR_DEMO_FORBIDDEN_IN_LIVE: DEMO_SEED records cannot be written into the LIVE compliance lane');
  }
  const effectiveOrigin =
    meta.lane === 'LIVE' ? 'LIVE' : recordOrigin === 'DEMO_SEED' ? 'DEMO_SEED' : 'DEMO_SANDBOX';

  if (allEvidences.length >= MAX_EVIDENCES_PER_ISSUE) {
    throw new Error(
      `ERR_EVIDENCE_CAP_REACHED: issue ${meta.lastIssueKey} reached max ${MAX_EVIDENCES_PER_ISSUE} sealed records`
    );
  }

  const pendingCount = allEvidences.filter((e) => e.status === 'PENDING').length;
  if (pendingCount >= MAX_PENDING_PER_ISSUE) {
    throw new Error(
      `ERR_PENDING_CAP_REACHED: issue ${meta.lastIssueKey} already has ${MAX_PENDING_PER_ISSUE} pending packets`
    );
  }

  const issueKeyAtSeal = normalizeIssueKey(input.issueKey || meta.lastIssueKey);
  meta.lastIssueKey = issueKeyAtSeal;
  const issuedAt = input.issuedAt || nowIsoUtc();

  const sealed = computeEvidenceSeal({
    issueKey: issueKeyAtSeal,
    controlPillar: input.controlPillar,
    verdict: input.verdict,
    confidenceBps: input.confidenceBps,
    claim: input.claim,
    issuedAt,
    sources: input.sources
  });

  if (input.expectedSeal) {
    const cleanExpected = String(input.expectedSeal).trim().toLowerCase();
    if (cleanExpected !== sealed.seal) {
      throw new Error(`ERR_EXPECTED_SEAL_MISMATCH: expected ${cleanExpected}, computed ${sealed.seal}`);
    }
  }

  if (meta.sealsOrdered.includes(sealed.seal)) {
    throw new Error(
      `ERR_DUPLICATE_SEAL: evidence seal ${sealed.seal} is already anchored in ${meta.lane} lane for issue ${meta.issueId}`
    );
  }

  const issueLeafIndex = meta.sealsOrdered.length;
  const merkleStep = appendToFrontier(meta.merkleFrontier, sealed.seal);
  meta.merkleFrontier = merkleStep.frontier;
  meta.sealsOrdered.push(sealed.seal);

  const evidenceId = formatSeqId('ev', meta.nextEvidenceSeq++);
  const record = {
    id: evidenceId,
    version: 1,
    lane: meta.lane,
    issueId: meta.issueId,
    issueKeyAtSeal,
    controlPillar: sealed.envelope.controlPillar,
    verdict: sealed.envelope.verdict,
    confidenceBps: sealed.envelope.confidenceBps,
    claim: sealed.envelope.claim,
    issuedAt: sealed.envelope.issuedAt,
    sources: sealed.envelope.sources,
    seal: sealed.seal,
    canonicalBytesLen: sealed.canonicalBytesLen,
    issueLeafIndex,
    status: 'PENDING',
    recordOrigin: effectiveOrigin,
    submittedBy: actorId,
    submittedByLabel: actorLabel,
    submittedAt: issuedAt,
    approvals: [],
    rejections: [],
    challenges: [],
    approvedOrder: null,
    frozenDeltaBps: null,
    resolvedAt: null
  };

  if (!Array.isArray(meta.evidenceIdsOrdered)) meta.evidenceIdsOrdered = [];
  if (!meta.evidenceVersions || typeof meta.evidenceVersions !== 'object') meta.evidenceVersions = {};
  meta.evidenceIdsOrdered.push(evidenceId);
  meta.evidenceVersions[evidenceId] = 1;

  allEvidences.push(record);
  meta.updatedAt = issuedAt;
  const readiness = recomputeMetaSummaries(meta, allEvidences);

  const auditSeq = meta.nextAuditSeq++;
  const event = {
    id: formatSeqId('au', auditSeq),
    seq: auditSeq,
    type: 'EVIDENCE_SEALED',
    lane: meta.lane,
    issueId: meta.issueId,
    issueKey: meta.lastIssueKey,
    evidenceId,
    recordOrigin: effectiveOrigin,
    controlPillar: record.controlPillar,
    verdict: record.verdict,
    seal: record.seal,
    actorId,
    actorLabel,
    merkleCommitment: merkleStep.commitment,
    timestamp: issuedAt
  };

  return { record, expectedPrevVersion: 0, event, readiness, merkleStep };
}

/**
 * Records an independent review vote (APPROVE or REJECT) with strict SoD, lane checks,
 * and monotonic per-evidence version increment for atomic CAS commit.
 */
export function reviewEvidenceTransition(meta, allEvidences, input) {
  const isSimulated = Boolean(input.isSimulated);
  if (meta.lane === 'LIVE' && isSimulated) {
    throw new Error(
      'ERR_SIMULATED_FORBIDDEN_IN_LIVE: simulated reviewer personas are strictly prohibited in LIVE governance lane'
    );
  }

  const actorId = normalizeActorId(input.reviewerId, 'reviewerId');
  const actorLabel = validateSafeText(input.reviewerLabel || actorId, 'reviewerLabel', { maxBytes: 128 });
  const decision = String(input.decision ?? '').trim().toUpperCase();
  if (decision !== 'APPROVE' && decision !== 'REJECT') {
    throw new Error(`decision must be APPROVE or REJECT, got "${input.decision}"`);
  }
  const rationale = validateSafeText(
    input.rationale || `${decision} by independent compliance reviewer`,
    'rationale',
    { maxBytes: 400, allowNewlines: false }
  );
  const ts = input.timestamp || nowIsoUtc();

  const ev = allEvidences.find((item) => item.id === input.evidenceId);
  if (!ev) {
    throw new Error(`ERR_EVIDENCE_NOT_FOUND: ${input.evidenceId}`);
  }
  if (ev.status !== 'PENDING') {
    throw new Error(`ERR_INVALID_STATE: evidence ${ev.id} is ${ev.status}, expected PENDING`);
  }
  if (ev.submittedBy === actorId) {
    throw new Error(`ERR_SOD_SELF_REVIEW: submitter (${actorId}) cannot independently review their own evidence`);
  }
  if (ev.approvals.some((v) => v.actorId === actorId) || ev.rejections.some((v) => v.actorId === actorId)) {
    throw new Error(`ERR_DUPLICATE_REVIEW: reviewer (${actorId}) has already voted on ${ev.id}`);
  }

  const beforeReadiness = replayComplianceReadiness(allEvidences, meta.policyProfile);
  const expectedPrevVersion = Number.isSafeInteger(ev.version) ? ev.version : 1;
  const vote = { actorId, actorLabel, decision, rationale, isSimulated, timestamp: ts };

  let transitionType = decision === 'APPROVE' ? 'REVIEW_APPROVED_VOTE' : 'REVIEW_REJECTED_VOTE';
  if (decision === 'APPROVE') {
    ev.approvals.push(vote);
    if (ev.approvals.length >= APPROVAL_QUORUM) {
      ev.status = 'VERIFIED';
      ev.approvedOrder = meta.nextApprovalOrder++;
      ev.frozenDeltaBps = computeFrozenDeltaBps(ev.verdict, ev.confidenceBps);
      ev.resolvedAt = ts;
      transitionType = 'EVIDENCE_VERIFIED';
    }
  } else {
    ev.rejections.push(vote);
    if (ev.rejections.length >= REJECTION_QUORUM) {
      ev.status = 'REJECTED';
      ev.resolvedAt = ts;
      transitionType = 'EVIDENCE_REJECTED';
    }
  }

  ev.version = expectedPrevVersion + 1;
  if (!meta.evidenceVersions || typeof meta.evidenceVersions !== 'object') meta.evidenceVersions = {};
  meta.evidenceVersions[ev.id] = ev.version;

  meta.updatedAt = ts;
  const afterReadiness = recomputeMetaSummaries(meta, allEvidences);

  const auditSeq = meta.nextAuditSeq++;
  const event = {
    id: formatSeqId('au', auditSeq),
    seq: auditSeq,
    type: transitionType,
    lane: meta.lane,
    issueId: meta.issueId,
    issueKey: meta.lastIssueKey,
    evidenceId: ev.id,
    recordOrigin: ev.recordOrigin,
    isSimulated,
    actorId,
    actorLabel,
    rationale,
    frozenDeltaBps: ev.frozenDeltaBps,
    beforeScoreBps: beforeReadiness.overallScoreBps,
    afterScoreBps: afterReadiness.overallScoreBps,
    beforeGate: beforeReadiness.gateStatus,
    afterGate: afterReadiness.gateStatus,
    timestamp: ts
  };

  return { record: ev, expectedPrevVersion, event, beforeReadiness, afterReadiness };
}

/**
 * Records an independent non-overlapping challenge against a VERIFIED evidence packet
 * with monotonic per-evidence version increment for atomic CAS commit.
 */
export function challengeEvidenceTransition(meta, allEvidences, input) {
  const isSimulated = Boolean(input.isSimulated);
  if (meta.lane === 'LIVE' && isSimulated) {
    throw new Error(
      'ERR_SIMULATED_FORBIDDEN_IN_LIVE: simulated challenger personas are strictly prohibited in LIVE governance lane'
    );
  }

  const actorId = normalizeActorId(input.challengerId, 'challengerId');
  const actorLabel = validateSafeText(input.challengerLabel || actorId, 'challengerLabel', { maxBytes: 128 });
  const rationale = validateSafeText(input.rationale, 'rationale', { maxBytes: 500, allowNewlines: false });
  const ts = input.timestamp || nowIsoUtc();

  const ev = allEvidences.find((item) => item.id === input.evidenceId);
  if (!ev) {
    throw new Error(`ERR_EVIDENCE_NOT_FOUND: ${input.evidenceId}`);
  }
  if (ev.status !== 'VERIFIED') {
    throw new Error(`ERR_INVALID_STATE: evidence ${ev.id} is ${ev.status}, only VERIFIED records can be challenged`);
  }
  if (ev.submittedBy === actorId) {
    throw new Error(
      `ERR_SOD_OVERLAPPING_CHALLENGER: original submitter (${actorId}) cannot challenge their own evidence`
    );
  }
  if (ev.approvals.some((v) => v.actorId === actorId)) {
    throw new Error(
      `ERR_SOD_OVERLAPPING_CHALLENGER: original approver (${actorId}) cannot join independent challenge`
    );
  }
  if (ev.challenges.some((v) => v.actorId === actorId)) {
    throw new Error(`ERR_DUPLICATE_CHALLENGE: challenger (${actorId}) has already challenged ${ev.id}`);
  }

  const beforeReadiness = replayComplianceReadiness(allEvidences, meta.policyProfile);
  const expectedPrevVersion = Number.isSafeInteger(ev.version) ? ev.version : 1;
  ev.challenges.push({ actorId, actorLabel, rationale, isSimulated, timestamp: ts });

  let transitionType = 'CHALLENGE_FILED';
  if (ev.challenges.length >= CHALLENGE_QUORUM) {
    ev.status = 'DISPUTED';
    ev.resolvedAt = ts;
    transitionType = 'DISPUTED_ROLLBACK';
  }

  ev.version = expectedPrevVersion + 1;
  if (!meta.evidenceVersions || typeof meta.evidenceVersions !== 'object') meta.evidenceVersions = {};
  meta.evidenceVersions[ev.id] = ev.version;

  meta.updatedAt = ts;
  const afterReadiness = recomputeMetaSummaries(meta, allEvidences);

  const auditSeq = meta.nextAuditSeq++;
  const event = {
    id: formatSeqId('au', auditSeq),
    seq: auditSeq,
    type: transitionType,
    lane: meta.lane,
    issueId: meta.issueId,
    issueKey: meta.lastIssueKey,
    evidenceId: ev.id,
    recordOrigin: ev.recordOrigin,
    isSimulated,
    actorId,
    actorLabel,
    rationale,
    beforeScoreBps: beforeReadiness.overallScoreBps,
    afterScoreBps: afterReadiness.overallScoreBps,
    beforeGate: beforeReadiness.gateStatus,
    afterGate: afterReadiness.gateStatus,
    timestamp: ts
  };

  return { record: ev, expectedPrevVersion, event, beforeReadiness, afterReadiness };
}

/**
 * Verifies a stored evidence packet (or explicit candidateClaim) against its SHA-256 seal
 * AND its RFC 6962 §2.1.1 Merkle inclusion proof.
 */
export function verifyAnchoredEvidence(meta, evidenceRecord, candidateClaimOverride) {
  if (!evidenceRecord) {
    throw new Error('ERR_EVIDENCE_NOT_FOUND');
  }

  const hasExplicitCandidate = candidateClaimOverride !== undefined && candidateClaimOverride !== null;
  if (
    hasExplicitCandidate &&
    (typeof candidateClaimOverride !== 'string' || candidateClaimOverride.trim().length === 0)
  ) {
    const issueRoot = computeFrontierRoot(meta.merkleFrontier);
    return {
      evidenceId: evidenceRecord.id,
      lane: meta.lane,
      issueId: meta.issueId,
      issueKey: meta.lastIssueKey,
      issueKeyAtSeal: evidenceRecord.issueKeyAtSeal,
      recordOrigin: evidenceRecord.recordOrigin,
      governanceStatus: evidenceRecord.status,
      sealMatch: false,
      sealStatus: 'REJECTED:EMPTY_CANDIDATE_CLAIM',
      anchoredSeal: evidenceRecord.seal,
      recomputedSeal: null,
      merkleAnchored: false,
      merkleStatus: 'REJECTED:EMPTY_CANDIDATE_CLAIM',
      merkleCommitment: formatCommitment(meta.sealsOrdered.length, issueRoot),
      leafIndex: evidenceRecord.issueLeafIndex,
      treeSize: meta.sealsOrdered.length,
      auditPath: [],
      canonicalBytesLen: 0,
      canonicalText: '',
      tamperTestApplied: true,
      testedClaim: String(candidateClaimOverride ?? '')
    };
  }

  const effectiveClaim = hasExplicitCandidate ? candidateClaimOverride : evidenceRecord.claim;
  const candidateEnvelope = {
    issueKey: evidenceRecord.issueKeyAtSeal,
    controlPillar: evidenceRecord.controlPillar,
    verdict: evidenceRecord.verdict,
    confidenceBps: evidenceRecord.confidenceBps,
    claim: effectiveClaim,
    issuedAt: evidenceRecord.issuedAt,
    sources: evidenceRecord.sources
  };

  const recomputed = computeEvidenceSeal(candidateEnvelope);
  const sealMatch = recomputed.seal === evidenceRecord.seal;

  const issueRoot = computeFrontierRoot(meta.merkleFrontier);
  const proof = generateInclusionProof(meta.sealsOrdered, evidenceRecord.issueLeafIndex);
  const merkleCheck = verifyInclusionProof(
    recomputed.seal,
    evidenceRecord.issueLeafIndex,
    meta.sealsOrdered.length,
    proof.auditPath,
    issueRoot
  );

  return {
    evidenceId: evidenceRecord.id,
    lane: meta.lane,
    issueId: meta.issueId,
    issueKey: meta.lastIssueKey,
    issueKeyAtSeal: evidenceRecord.issueKeyAtSeal,
    recordOrigin: evidenceRecord.recordOrigin,
    governanceStatus: evidenceRecord.status,
    sealMatch,
    sealStatus: sealMatch ? 'SEAL_MATCH' : 'REJECTED:SEAL_MISMATCH',
    anchoredSeal: evidenceRecord.seal,
    recomputedSeal: recomputed.seal,
    merkleAnchored: merkleCheck.valid,
    merkleStatus: merkleCheck.status,
    merkleCommitment: formatCommitment(meta.sealsOrdered.length, issueRoot),
    leafIndex: evidenceRecord.issueLeafIndex,
    treeSize: meta.sealsOrdered.length,
    auditPath: proof.auditPath,
    canonicalBytesLen: recomputed.canonicalBytesLen,
    canonicalText: recomputed.canonicalText,
    tamperTestApplied: hasExplicitCandidate && effectiveClaim.trim() !== evidenceRecord.claim,
    testedClaim: effectiveClaim
  };
}

/**
 * Computes a deterministic governance digest & operationId for Jira receipt comment deduplication.
 * Independent of CAS state_version so publishing a digest comment is strictly idempotent.
 */
export function computeGovernanceReceiptDigest(meta, readiness) {
  const issueRoot = computeFrontierRoot(meta.merkleFrontier);
  const merkleCommitment = formatCommitment(meta.merkleFrontier.leafCount, issueRoot);
  const canonicalSummary = [
    'domain=aegisseal-governance-digest-v1',
    `lane=${meta.lane}`,
    `issue_id=${meta.issueId}`,
    `issue_key=${meta.lastIssueKey}`,
    `policy_profile=${readiness.policyProfile}`,
    `gate_status=${readiness.gateStatus}`,
    `score_bps=${readiness.overallScoreBps}`,
    `total_count=${meta.counts.total}`,
    `verified_count=${meta.counts.verified}`,
    `pending_count=${meta.counts.pending}`,
    `disputed_count=${meta.counts.disputed}`,
    `rejected_count=${meta.counts.rejected}`,
    `merkle_commitment=${merkleCommitment}`
  ].join('\n');

  const digestSha256 = sha256Hex(canonicalSummary);
  const operationId = digestSha256.slice(0, 16);
  return {
    operationId,
    digestSha256,
    merkleCommitment,
    canonicalSummary
  };
}
