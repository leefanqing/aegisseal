/**
 * AegisSeal Strongly-Consistent Sharded Governance Ledger Service (M1.2)
 *
 * Security & Strong-Consistency Architecture:
 * - Auth-first: EVERY read and mutation calls jiraClient.authorize* (api.asUser()) BEFORE touching KVS.
 * - Strongly-Consistent Authoritative Evidence Reads: loads issue-meta via getEntity() and loads EVERY
 *   evidence-item by strongly-consistent primary key from meta.evidenceIdsOrdered, verifying exact
 *   version parity against meta.evidenceVersions (NEVER reads authoritative scoring/write inputs from
 *   eventually-consistent secondary indexes; fails closed with ERR_INCOMPLETE_SNAPSHOT on any gap!).
 * - Dual-Entity Atomic CAS Transactions: checks BOTH issue-meta.version AND every modified
 *   evidence-item.version inside the same kvs.transact() batch (with automatic conflict retry).
 * - Exhaustive Project Projection: paginates without silent truncation (sets complete: false and omits
 *   complete Merkle root if safety bound reached) and filters by BOTH caller Jira visibility AND
 *   currentProjectId === jiraProj.projectId (immediately excludes moved issues from old projects).
 * - Distributed Atomic Claim for Jira Comments: claims IN_FLIGHT lease via CAS BEFORE posting,
 *   runs fail-closed paginated Jira comment reconciliation, and finalizes to POSTED atomically.
 */

import { randomUUID } from 'node:crypto';
import { normalizeLane, nowIsoUtc } from '../core/crypto.js';
import {
  AUDIT_CHUNK_SIZE,
  auditChunkIndexForSeq,
  challengeEvidenceTransition,
  computeGovernanceReceiptDigest,
  createInitialIssueMeta,
  formatChunkId,
  reviewEvidenceTransition,
  setPolicyProfileTransition,
  submitEvidenceTransition,
  verifyAnchoredEvidence
} from '../core/governance.js';
import {
  computeFrontierRoot,
  computeReferenceMerkleRoot,
  formatCommitment
} from '../core/merkle.js';
import {
  DEFAULT_POLICY_PROFILE,
  REGULATORY_PROFILES,
  replayComplianceReadiness,
  resolvePolicyProfile
} from '../core/scoring.js';
import { seedRegulatedFinancialDemo } from '../core/demo-seed.js';
import {
  auditChunkKey,
  ConcurrentConflictError,
  createForgeEntityStore,
  DigestPostInFlightError,
  ENTITY_AUDIT_CHUNK,
  ENTITY_EVIDENCE_ITEM,
  ENTITY_ISSUE_META,
  evidenceItemKey,
  IncompleteSnapshotError,
  issueMetaKey
} from '../storage/kvs-store.js';
import { createForgeJiraClient } from './jira-context.js';

const MAX_CAS_RETRIES = 3;
const EVIDENCE_FETCH_CONCURRENCY = 20;
const RECEIPT_LEASE_TTL_MS = 60_000;
const DEFAULT_MAX_PROJECT_PAGES = 200; // Up to 10,000 tracked issues before marking incomplete

export function createLedgerService({
  store = createForgeEntityStore(),
  jiraClient = createForgeJiraClient(),
  maxProjectPages = DEFAULT_MAX_PROJECT_PAGES
} = {}) {
  async function loadAllPartitionEntitiesExhaustive(entityName, indexName, partition, maxPages = maxProjectPages) {
    const items = [];
    let cursor = null;
    for (let page = 0; page < maxPages; page += 1) {
      const res = await store.queryByPartition(entityName, indexName, partition, { limit: 50, cursor });
      for (const row of res.results) {
        items.push(row.value);
      }
      if (!res.nextCursor) {
        return { items, complete: true };
      }
      cursor = res.nextCursor;
    }
    return { items, complete: false };
  }

  /**
   * Strongly-consistent authoritative issue & evidence snapshot loader.
   * Reads issue-meta AND every evidence-item strictly via primary key getEntity() — NEVER via
   * eventually-consistent secondary index query — and verifies 100% shard completeness & version parity.
   */
  async function loadAuthoritativeIssueBundle(lane, jiraIssue) {
    const mKey = issueMetaKey(lane, jiraIssue.issueId);
    const metaEntity = await store.getEntity(ENTITY_ISSUE_META, mKey);

    if (!metaEntity || !metaEntity.state) {
      const meta = createInitialIssueMeta({
        lane,
        issueId: jiraIssue.issueId,
        projectId: jiraIssue.projectId,
        issueKey: jiraIssue.issueKey,
        policyProfile: DEFAULT_POLICY_PROFILE
      });
      return { meta, existed: false, evidences: [] };
    }

    const meta = {
      ...metaEntity.state,
      version: metaEntity.version,
      evidenceIdsOrdered: Array.isArray(metaEntity.state.evidenceIdsOrdered)
        ? [...metaEntity.state.evidenceIdsOrdered]
        : [],
      evidenceVersions: { ...(metaEntity.state.evidenceVersions || {}) }
    };

    const ids = meta.evidenceIdsOrdered;
    const evidences = [];

    for (let i = 0; i < ids.length; i += EVIDENCE_FETCH_CONCURRENCY) {
      const batch = ids.slice(i, i + EVIDENCE_FETCH_CONCURRENCY);
      const rows = await Promise.all(
        batch.map((evId) => store.getEntity(ENTITY_EVIDENCE_ITEM, evidenceItemKey(lane, jiraIssue.issueId, evId)))
      );

      for (let j = 0; j < batch.length; j += 1) {
        const evId = batch[j];
        const row = rows[j];
        if (!row || !row.payload) {
          throw new IncompleteSnapshotError(
            `Authoritative snapshot incomplete for ${lane}/${jiraIssue.issueId}: missing evidence shard ${evId}; refusing to compute score or mutate state.`
          );
        }
        const expectedVer = meta.evidenceVersions[evId];
        const actualVer = row.version;
        if (!Number.isSafeInteger(expectedVer) || expectedVer < 1) {
          throw new IncompleteSnapshotError(
            `Authoritative snapshot metadata corrupt for ${lane}/${jiraIssue.issueId}/${evId}: missing valid expected version.`
          );
        }
        if (!Number.isSafeInteger(actualVer) || actualVer < 1) {
          throw new IncompleteSnapshotError(
            `Authoritative snapshot shard corrupt for ${lane}/${jiraIssue.issueId}/${evId}: missing valid shard version.`
          );
        }
        if (actualVer !== expectedVer) {
          throw new IncompleteSnapshotError(
            `Authoritative snapshot version mismatch for ${lane}/${jiraIssue.issueId}/${evId}: meta expects v${expectedVer}, shard has v${actualVer}; retry required.`
          );
        }
        evidences.push({ ...row.payload, version: actualVer });
      }
    }

    if (evidences.length !== meta.evidenceCount) {
      throw new IncompleteSnapshotError(
        `Authoritative snapshot count mismatch for ${lane}/${jiraIssue.issueId}: expected ${meta.evidenceCount}, loaded ${evidences.length}.`
      );
    }

    return { meta, existed: true, evidences };
  }

  async function loadRecentAuditEvents(lane, issueId, nextAuditSeq, limit = 30) {
    if (!nextAuditSeq || nextAuditSeq <= 1) return [];
    const lastSeq = nextAuditSeq - 1;
    const lastChunkIdx = auditChunkIndexForSeq(lastSeq);
    const chunksToRead = Math.min(lastChunkIdx + 1, Math.ceil(limit / AUDIT_CHUNK_SIZE) + 1);
    const events = [];

    for (let idx = lastChunkIdx; idx > lastChunkIdx - chunksToRead; idx -= 1) {
      const cid = formatChunkId(idx);
      const chunkEntity = await store.getEntity(ENTITY_AUDIT_CHUNK, auditChunkKey(lane, issueId, cid));
      if (chunkEntity && Array.isArray(chunkEntity.events)) {
        events.push(...chunkEntity.events);
      }
    }
    return events.sort((a, b) => (b.seq ?? 0) - (a.seq ?? 0)).slice(0, limit);
  }

  function buildMetaEntityOp(lane, jiraIssue, meta, expectedVersion, existed) {
    const nextVersion = expectedVersion + 1;
    const storedState = {
      ...meta,
      version: nextVersion,
      projectId: jiraIssue.projectId,
      lastIssueKey: jiraIssue.issueKey
    };
    return {
      entityName: ENTITY_ISSUE_META,
      key: issueMetaKey(lane, jiraIssue.issueId),
      value: {
        version: nextVersion,
        lane,
        issueId: jiraIssue.issueId,
        projectId: jiraIssue.projectId,
        lastIssueKey: jiraIssue.issueKey,
        policyProfile: storedState.policyProfile,
        state: storedState
      },
      condition: existed
        ? { type: 'EQUAL_TO', field: 'version', expected: expectedVersion }
        : { type: 'NOT_EXISTS', field: 'version' }
    };
  }

  function buildEvidenceEntityOp(lane, issueId, { record, expectedPrevVersion }) {
    const nextVer = Number.isSafeInteger(record.version) ? record.version : 1;
    return {
      entityName: ENTITY_EVIDENCE_ITEM,
      key: evidenceItemKey(lane, issueId, record.id),
      value: {
        version: nextVer,
        lane,
        issueId,
        evidenceId: record.id,
        status: record.status,
        seal: record.seal,
        payload: { ...record, version: nextVer }
      },
      condition:
        expectedPrevVersion === 0
          ? { type: 'NOT_EXISTS', field: 'version' }
          : { type: 'EQUAL_TO', field: 'version', expected: expectedPrevVersion }
    };
  }

  async function buildAuditChunkOps(lane, issueId, newEvents) {
    if (!newEvents || newEvents.length === 0) return [];
    const byChunk = new Map();
    for (const ev of newEvents) {
      const idx = auditChunkIndexForSeq(ev.seq);
      const cid = formatChunkId(idx);
      if (!byChunk.has(cid)) byChunk.set(cid, []);
      byChunk.get(cid).push(ev);
    }

    const ops = [];
    for (const [cid, added] of byChunk.entries()) {
      const key = auditChunkKey(lane, issueId, cid);
      const existing = await store.getEntity(ENTITY_AUDIT_CHUNK, key);
      const merged = [...(existing?.events || []), ...added];
      ops.push({
        entityName: ENTITY_AUDIT_CHUNK,
        key,
        value: {
          lane,
          issueId,
          chunkId: cid,
          events: merged
        }
      });
    }
    return ops;
  }

  async function runAtomicIssueMutation(lane, jiraIssue, mutatorFn) {
    const cleanLane = normalizeLane(lane);
    let lastErr = null;

    for (let attempt = 1; attempt <= MAX_CAS_RETRIES; attempt += 1) {
      let bundle;
      try {
        bundle = await loadAuthoritativeIssueBundle(cleanLane, jiraIssue);
      } catch (err) {
        if (err instanceof IncompleteSnapshotError && attempt < MAX_CAS_RETRIES) {
          lastErr = err;
          continue;
        }
        throw err;
      }
      const { meta, existed, evidences } = bundle;
      const expectedVersion = meta.version;

      const mutation = await mutatorFn({ meta, existed, evidences });
      if (mutation.noOp) {
        return { ...mutation, meta, evidences };
      }

      const ops = [buildMetaEntityOp(cleanLane, jiraIssue, meta, expectedVersion, existed)];
      for (const mod of mutation.modifiedEvidences || []) {
        ops.push(buildEvidenceEntityOp(cleanLane, jiraIssue.issueId, mod));
      }
      const auditOps = await buildAuditChunkOps(cleanLane, jiraIssue.issueId, mutation.newEvents || []);
      ops.push(...auditOps);

      try {
        await store.commitTransaction(ops);
        meta.version = expectedVersion + 1;
        return { ...mutation, meta, evidences };
      } catch (err) {
        if (err instanceof ConcurrentConflictError || err?.code === 'ERR_CONCURRENT_CONFLICT') {
          lastErr = err;
          continue;
        }
        throw err;
      }
    }

    throw lastErr || new ConcurrentConflictError('Exceeded max CAS retries due to concurrent updates');
  }

  async function buildIssueSnapshot(lane, jiraIssue, meta, evidences) {
    const readiness = replayComplianceReadiness(evidences, meta.policyProfile);
    const issueRoot = computeFrontierRoot(meta.merkleFrontier);
    const auditLog = await loadRecentAuditEvents(lane, jiraIssue.issueId, meta.nextAuditSeq, 30);

    return {
      lane,
      authoritative: lane === 'LIVE',
      issueId: jiraIssue.issueId,
      issueKey: jiraIssue.issueKey,
      projectId: jiraIssue.projectId,
      projectKey: jiraIssue.projectKey,
      jira: jiraIssue,
      stateVersion: meta.version,
      readiness,
      counts: meta.counts,
      merkle: {
        issueCommitment: formatCommitment(meta.merkleFrontier.leafCount, issueRoot),
        issueLeafCount: meta.merkleFrontier.leafCount,
        issueRoot
      },
      evidences: [...evidences].reverse(),
      auditLog,
      profiles: Object.values(REGULATORY_PROFILES),
      updatedAt: meta.updatedAt
    };
  }

  function pruneOldReceipts(mapObj) {
    const next = { ...(mapObj || {}) };
    const keys = Object.keys(next);
    while (keys.length >= 20) {
      const oldest = keys.shift();
      delete next[oldest];
    }
    return next;
  }

  return {
    async getIssueDashboard({ issueIdOrKey, lane = 'LIVE' }) {
      const cleanLane = normalizeLane(lane);
      const jiraIssue = await jiraClient.authorizeIssueAccess(issueIdOrKey);
      const { meta, existed, evidences } = await loadAuthoritativeIssueBundle(cleanLane, jiraIssue);

      // If issue moved to a new Jira project and caller has write permission, migrate projectId index cleanly
      if (existed && meta.projectId !== jiraIssue.projectId && jiraIssue.permissions?.edit) {
        try {
          await runAtomicIssueMutation(cleanLane, jiraIssue, async ({ meta: freshMeta }) => {
            if (freshMeta.projectId === jiraIssue.projectId) return { noOp: true };
            freshMeta.projectId = jiraIssue.projectId;
            freshMeta.lastIssueKey = jiraIssue.issueKey;
            freshMeta.updatedAt = nowIsoUtc();
            return { modifiedEvidences: [], newEvents: [] };
          });
          meta.projectId = jiraIssue.projectId;
          meta.lastIssueKey = jiraIssue.issueKey;
        } catch {
          // Non-fatal on read; next mutation will reconcile projectId
        }
      }

      return buildIssueSnapshot(cleanLane, jiraIssue, meta, evidences);
    },

    async setPolicyProfile({ issueIdOrKey, lane = 'LIVE', policyProfile, actorId, actorLabel }) {
      const cleanLane = normalizeLane(lane);
      const jiraIssue = await jiraClient.authorizeIssueAccess(issueIdOrKey, {
        requireWrite: cleanLane === 'LIVE'
      });

      const res = await runAtomicIssueMutation(cleanLane, jiraIssue, async ({ meta, evidences }) => {
        const tr = setPolicyProfileTransition(meta, evidences, {
          policyProfile,
          actorId,
          actorLabel,
          issueKey: jiraIssue.issueKey
        });
        return { ...tr, modifiedEvidences: [], newEvents: [tr.event] };
      });

      return {
        event: res.event,
        readiness: res.readiness,
        dashboard: await buildIssueSnapshot(cleanLane, jiraIssue, res.meta, res.evidences)
      };
    },

    async submitEvidence({
      issueIdOrKey,
      lane = 'LIVE',
      submittedBy,
      submittedByLabel,
      controlPillar,
      verdict,
      confidenceBps,
      claim,
      sources,
      expectedSeal
    }) {
      const cleanLane = normalizeLane(lane);
      const jiraIssue = await jiraClient.authorizeIssueAccess(issueIdOrKey, {
        requireWrite: cleanLane === 'LIVE'
      });

      const res = await runAtomicIssueMutation(cleanLane, jiraIssue, async ({ meta, evidences }) => {
        const tr = submitEvidenceTransition(meta, evidences, {
          issueKey: jiraIssue.issueKey,
          submittedBy,
          submittedByLabel,
          recordOrigin: cleanLane === 'LIVE' ? 'LIVE' : 'DEMO_SANDBOX',
          controlPillar,
          verdict,
          confidenceBps,
          claim,
          sources,
          expectedSeal
        });
        return {
          ...tr,
          modifiedEvidences: [{ record: tr.record, expectedPrevVersion: 0 }],
          newEvents: [tr.event]
        };
      });

      return {
        record: res.record,
        event: res.event,
        readiness: res.readiness,
        dashboard: await buildIssueSnapshot(cleanLane, jiraIssue, res.meta, res.evidences)
      };
    },

    async reviewEvidence({
      issueIdOrKey,
      lane = 'LIVE',
      evidenceId,
      reviewerId,
      reviewerLabel,
      decision,
      rationale,
      isSimulated = false
    }) {
      const cleanLane = normalizeLane(lane);
      if (cleanLane === 'LIVE' && isSimulated) {
        throw new Error('ERR_SIMULATED_FORBIDDEN_IN_LIVE: simulated reviewers are prohibited in LIVE lane');
      }
      const jiraIssue = await jiraClient.authorizeIssueAccess(issueIdOrKey, {
        requireWrite: cleanLane === 'LIVE'
      });

      const res = await runAtomicIssueMutation(cleanLane, jiraIssue, async ({ meta, evidences }) => {
        const tr = reviewEvidenceTransition(meta, evidences, {
          evidenceId,
          reviewerId,
          reviewerLabel,
          decision,
          rationale,
          isSimulated
        });
        return {
          ...tr,
          modifiedEvidences: [{ record: tr.record, expectedPrevVersion: tr.expectedPrevVersion }],
          newEvents: [tr.event]
        };
      });

      return {
        record: res.record,
        event: res.event,
        beforeReadiness: res.beforeReadiness,
        afterReadiness: res.afterReadiness,
        dashboard: await buildIssueSnapshot(cleanLane, jiraIssue, res.meta, res.evidences)
      };
    },

    async challengeEvidence({
      issueIdOrKey,
      lane = 'LIVE',
      evidenceId,
      challengerId,
      challengerLabel,
      rationale,
      isSimulated = false
    }) {
      const cleanLane = normalizeLane(lane);
      if (cleanLane === 'LIVE' && isSimulated) {
        throw new Error('ERR_SIMULATED_FORBIDDEN_IN_LIVE: simulated challengers are prohibited in LIVE lane');
      }
      const jiraIssue = await jiraClient.authorizeIssueAccess(issueIdOrKey, {
        requireWrite: cleanLane === 'LIVE'
      });

      const res = await runAtomicIssueMutation(cleanLane, jiraIssue, async ({ meta, evidences }) => {
        const tr = challengeEvidenceTransition(meta, evidences, {
          evidenceId,
          challengerId,
          challengerLabel,
          rationale,
          isSimulated
        });
        return {
          ...tr,
          modifiedEvidences: [{ record: tr.record, expectedPrevVersion: tr.expectedPrevVersion }],
          newEvents: [tr.event]
        };
      });

      return {
        record: res.record,
        event: res.event,
        beforeReadiness: res.beforeReadiness,
        afterReadiness: res.afterReadiness,
        dashboard: await buildIssueSnapshot(cleanLane, jiraIssue, res.meta, res.evidences)
      };
    },

    async seedDemoCase({ issueIdOrKey }) {
      const jiraIssue = await jiraClient.authorizeIssueAccess(issueIdOrKey);
      const res = await runAtomicIssueMutation('DEMO', jiraIssue, async ({ meta, evidences }) => {
        const seedRes = seedRegulatedFinancialDemo(meta, evidences);
        if (!seedRes.seeded) {
          return { ...seedRes, noOp: true };
        }
        return {
          ...seedRes,
          modifiedEvidences: seedRes.newEvidences.map((rec) => ({
            record: rec,
            expectedPrevVersion: 0
          })),
          newEvents: seedRes.newEvents
        };
      });

      return {
        seeded: res.seeded,
        seededIds: res.seededIds || [],
        reason: res.reason || null,
        dashboard: await buildIssueSnapshot('DEMO', jiraIssue, res.meta, res.evidences)
      };
    },

    async verifyEvidence({ issueIdOrKey, lane = 'LIVE', evidenceId, candidateClaim }) {
      const cleanLane = normalizeLane(lane);
      const jiraIssue = await jiraClient.authorizeIssueAccess(issueIdOrKey);
      const { meta } = await loadAuthoritativeIssueBundle(cleanLane, jiraIssue);
      const evEntity = await store.getEntity(
        ENTITY_EVIDENCE_ITEM,
        evidenceItemKey(cleanLane, jiraIssue.issueId, evidenceId)
      );
      if (!evEntity?.payload) {
        throw new Error(
          `ERR_EVIDENCE_NOT_FOUND: ${evidenceId} not found in ${cleanLane} lane for ${jiraIssue.issueKey}`
        );
      }
      return verifyAnchoredEvidence(meta, evEntity.payload, candidateClaim);
    },

    async listEvidence({ issueIdOrKey, lane = 'LIVE', statusFilter = 'ALL' }) {
      const cleanLane = normalizeLane(lane);
      const jiraIssue = await jiraClient.authorizeIssueAccess(issueIdOrKey);
      const { meta, evidences } = await loadAuthoritativeIssueBundle(cleanLane, jiraIssue);

      const filter = String(statusFilter || 'ALL').trim().toUpperCase();
      const validFilters = ['ALL', 'PENDING', 'VERIFIED', 'DISPUTED', 'REJECTED'];
      if (!validFilters.includes(filter)) {
        throw new Error(`Invalid statusFilter "${statusFilter}". Allowed: ${validFilters.join(', ')}`);
      }

      const items = evidences
        .filter((ev) => filter === 'ALL' || ev.status === filter)
        .map((ev) => ({
          id: ev.id,
          lane: cleanLane,
          issueKeyAtSeal: ev.issueKeyAtSeal,
          controlPillar: ev.controlPillar,
          verdict: ev.verdict,
          status: ev.status,
          recordOrigin: ev.recordOrigin,
          confidenceBps: ev.confidenceBps,
          frozenDeltaBps: ev.frozenDeltaBps,
          approvals: ev.approvals.length,
          rejections: ev.rejections.length,
          challenges: ev.challenges.length,
          hasSimulatedVotes:
            ev.approvals.some((v) => v.isSimulated) ||
            ev.rejections.some((v) => v.isSimulated) ||
            ev.challenges.some((v) => v.isSimulated),
          seal: ev.seal,
          issuedAt: ev.issuedAt,
          claim: ev.claim,
          sources: ev.sources
        }));

      return {
        lane: cleanLane,
        authoritative: cleanLane === 'LIVE',
        issueId: jiraIssue.issueId,
        issueKey: jiraIssue.issueKey,
        statusFilter: filter,
        totalMatching: items.length,
        counts: meta.counts,
        items
      };
    },

    async evaluatePolicy({ issueIdOrKey, lane = 'LIVE', policyProfile = null }) {
      const cleanLane = normalizeLane(lane);
      const jiraIssue = await jiraClient.authorizeIssueAccess(issueIdOrKey);
      const { meta, evidences } = await loadAuthoritativeIssueBundle(cleanLane, jiraIssue);

      const targetProfile = resolvePolicyProfile(policyProfile || meta.policyProfile);
      const readiness = replayComplianceReadiness(evidences, targetProfile.key);

      const checklist = targetProfile.requiredPillars.map((pillarKey) => {
        const pillar = readiness.pillars.find((p) => p.key === pillarKey);
        const passed = Boolean(pillar && pillar.confirmedCount > 0);
        return {
          pillar: pillarKey,
          label: pillar?.label || pillarKey,
          passed,
          scorePercent: pillar?.scorePercent || '50.0%',
          verifiedConfirmedCount: pillar?.confirmedCount || 0,
          remediation: passed
            ? 'Satisfied by independently dual-reviewed CONFIRMED evidence.'
            : `Submit and independently dual-verify at least one CONFIRMED evidence packet for ${pillarKey}.`
        };
      });

      const remediationSteps = [];
      for (const blocker of readiness.activeBlockers) {
        remediationSteps.push(`Resolve active verified BLOCKER ${blocker.evidenceId} (${blocker.controlPillar}).`);
      }
      for (const item of checklist) {
        if (!item.passed) remediationSteps.push(item.remediation);
      }
      if (readiness.overallScoreBps < targetProfile.minScoreBps) {
        remediationSteps.push(
          `Raise weighted readiness score from ${readiness.overallScoreDisplay} to at least ${(targetProfile.minScoreBps / 100).toFixed(1)} / 100.`
        );
      }
      if (meta.counts.pending > 0) {
        remediationSteps.push(
          `Complete independent dual-review on ${meta.counts.pending} PENDING evidence packet(s).`
        );
      }
      if (remediationSteps.length === 0) {
        remediationSteps.push(
          cleanLane === 'LIVE'
            ? 'All regulatory gate controls satisfied; change request is CLEARED under LIVE governance.'
            : 'DEMO sandbox gate controls satisfied (NON-AUTHORITATIVE DEMO SANDBOX).'
        );
      }

      const issueRoot = computeFrontierRoot(meta.merkleFrontier);
      return {
        lane: cleanLane,
        authoritative: cleanLane === 'LIVE',
        issueId: jiraIssue.issueId,
        issueKey: jiraIssue.issueKey,
        jiraSummary: jiraIssue.summary,
        jiraStatus: jiraIssue.statusName,
        evaluatedPolicy: targetProfile.key,
        policyName: targetProfile.name,
        gateStatus: readiness.gateStatus,
        overallScoreBps: readiness.overallScoreBps,
        overallScoreDisplay: readiness.overallScoreDisplay,
        minThresholdBps: targetProfile.minScoreBps,
        gateReasons: readiness.gateReasons,
        checklist,
        activeBlockers: readiness.activeBlockers,
        remediationSteps,
        counts: meta.counts,
        merkleCommitment: formatCommitment(meta.merkleFrontier.leafCount, issueRoot)
      };
    },

    /**
     * Reconstructs project-wide governance summary exhaustively from per-issue meta entities,
     * verifying BOTH caller Jira visibility AND current Jira projectId membership (excluding moved issues).
     * Never fabricates a "complete" project Merkle root if query pagination hit safety bounds.
     */
    async getProjectLedger({ projectIdOrKey, lane = 'LIVE' }) {
      const cleanLane = normalizeLane(lane);
      const jiraProj = await jiraClient.authorizeProjectAccess(projectIdOrKey);

      const { items: metaRows, complete } = await loadAllPartitionEntitiesExhaustive(
        ENTITY_ISSUE_META,
        'by-project-lane',
        [cleanLane, jiraProj.projectId]
      );

      const candidateIds = metaRows.map((row) => row.issueId);
      const visibleMap = await jiraClient.filterVisibleIssueIds(candidateIds);

      const visibleIssues = [];
      const allVisibleSeals = [];
      const recentEvents = [];

      const sortedRows = [...metaRows].sort((a, b) =>
        a.issueId < b.issueId ? -1 : a.issueId > b.issueId ? 1 : 0
      );

      for (const row of sortedRows) {
        const liveJira = visibleMap.get(row.issueId);
        // Strictly strip hidden issues AND issues whose current Jira projectId no longer matches!
        if (!liveJira || liveJira.currentProjectId !== jiraProj.projectId) {
          continue;
        }

        const state = row.state;
        const issueRoot = computeFrontierRoot(state.merkleFrontier);
        const issueCommitment = formatCommitment(state.merkleFrontier.leafCount, issueRoot);
        for (const s of state.sealsOrdered || []) {
          allVisibleSeals.push(s);
        }

        visibleIssues.push({
          issueId: row.issueId,
          issueKey: liveJira.issueKey || row.lastIssueKey,
          summary: liveJira.summary,
          jiraStatus: liveJira.statusName,
          policyProfile: state.policyProfile,
          gateStatus: state.readinessSummary.gateStatus,
          overallScoreBps: state.readinessSummary.overallScoreBps,
          overallScoreDisplay: state.readinessSummary.overallScoreDisplay,
          verifiedCount: state.counts.verified,
          pendingCount: state.counts.pending,
          disputedCount: state.counts.disputed,
          evidenceTotal: state.counts.total,
          merkleCommitment: issueCommitment,
          updatedAt: state.updatedAt
        });

        const evts = await loadRecentAuditEvents(cleanLane, row.issueId, state.nextAuditSeq, 5);
        for (const e of evts) {
          recentEvents.push({ ...e, issueKey: liveJira.issueKey || e.issueKey });
        }
      }

      const projectRoot = complete ? computeReferenceMerkleRoot(allVisibleSeals) : null;
      const projectCommitment = complete ? formatCommitment(allVisibleSeals.length, projectRoot) : null;

      recentEvents.sort((a, b) => (b.timestamp || '').localeCompare(a.timestamp || ''));

      return {
        lane: cleanLane,
        authoritative: cleanLane === 'LIVE',
        consistencyMode: 'EVENTUALLY_CONSISTENT_INDEX',
        consistencyNote:
          'Portfolio summary queries Forge KVS secondary index (eventually consistent); authoritative release-gate clearance is strongly consistent per issue.',
        complete,
        truncationWarning: complete
          ? null
          : `Project query exceeded max pagination bound (${maxProjectPages} pages); partial results shown and complete project Merkle commitment withheld.`,
        projectId: jiraProj.projectId,
        projectKey: jiraProj.projectKey,
        projectName: jiraProj.projectName,
        filteredByCallerPermissions: true,
        merkleCommitment: projectCommitment,
        merkleLeafCount: complete ? allVisibleSeals.length : null,
        merkleRoot: projectRoot,
        summary: {
          totalVisibleTrackedIssues: visibleIssues.length,
          clearedCount: visibleIssues.filter((i) => i.gateStatus === 'CLEARED').length,
          conditionalCount: visibleIssues.filter((i) => i.gateStatus === 'CONDITIONAL').length,
          blockedCount: visibleIssues.filter((i) => i.gateStatus === 'BLOCKED').length,
          totalVerifiedEvidence: visibleIssues.reduce((acc, i) => acc + i.verifiedCount, 0),
          totalPendingEvidence: visibleIssues.reduce((acc, i) => acc + i.pendingCount, 0),
          totalDisputedEvidence: visibleIssues.reduce((acc, i) => acc + i.disputedCount, 0)
        },
        issues: visibleIssues.sort((a, b) => (b.updatedAt || '').localeCompare(a.updatedAt || '')),
        recentEvents: recentEvents.slice(0, 20)
      };
    },

    /**
     * Posts a strictly deduplicated Verifiable Governance Digest comment to Jira via api.asUser().
     * Uses atomic CAS IN_FLIGHT claim BEFORE calling Jira POST, paired with fail-closed paginated
     * Jira comment reconciliation (marker + digestSha256), preventing concurrent duplicate posts.
     */
    async publishGovernanceDigestComment({ issueIdOrKey, lane = 'LIVE', actorLabel }) {
      const cleanLane = normalizeLane(lane);
      const jiraIssue = await jiraClient.authorizeIssueAccess(issueIdOrKey, {
        requireComment: true
      });

      const claimId = randomUUID();
      let digest = null;
      let readiness = null;
      let metaSnapshot = null;

      // Step 1: Atomically check existing POSTED receipt OR acquire exclusive IN_FLIGHT lease via CAS
      const claimRes = await runAtomicIssueMutation(cleanLane, jiraIssue, async ({ meta, evidences }) => {
        const curReadiness = replayComplianceReadiness(evidences, meta.policyProfile);
        const curDigest = computeGovernanceReceiptDigest(meta, curReadiness);
        digest = curDigest;
        readiness = curReadiness;
        metaSnapshot = { counts: { ...meta.counts }, version: meta.version };

        const existing = meta.publishedReceipts?.[curDigest.operationId];
        if (existing?.status === 'POSTED') {
          return { noOp: true, claimOutcome: 'ALREADY_POSTED', existing };
        }
        if (existing?.status === 'IN_FLIGHT') {
          const ageMs = Date.now() - Date.parse(existing.claimedAt || '1970-01-01T00:00:00Z');
          if (Number.isFinite(ageMs) && ageMs < RECEIPT_LEASE_TTL_MS) {
            return { noOp: true, claimOutcome: 'IN_FLIGHT_ACTIVE', existing };
          }
        }

        const ts = nowIsoUtc();
        meta.publishedReceipts = pruneOldReceipts(meta.publishedReceipts);
        meta.publishedReceipts[curDigest.operationId] = {
          status: 'IN_FLIGHT',
          claimId,
          claimedAt: ts,
          digestSha256: curDigest.digestSha256
        };
        meta.updatedAt = ts;
        return { claimOutcome: 'CLAIMED', modifiedEvidences: [], newEvents: [] };
      });

      if (claimRes.claimOutcome === 'ALREADY_POSTED') {
        return {
          commentRes: {
            commentId: claimRes.existing.commentId,
            created: claimRes.existing.created,
            deduplicated: true
          },
          digest,
          readiness
        };
      }

      if (claimRes.claimOutcome === 'IN_FLIGHT_ACTIVE') {
        // Reconcile Jira comments first in case the original poster succeeded but died before finalize
        const found = await jiraClient.findExistingReceiptComment(
          jiraIssue.issueId,
          digest.operationId,
          digest.digestSha256
        );
        if (found) {
          await runAtomicIssueMutation(cleanLane, jiraIssue, async ({ meta: freshMeta }) => {
            if (freshMeta.publishedReceipts?.[digest.operationId]?.status === 'POSTED') {
              return { noOp: true };
            }
            const ts = nowIsoUtc();
            freshMeta.publishedReceipts = pruneOldReceipts(freshMeta.publishedReceipts);
            freshMeta.publishedReceipts[digest.operationId] = {
              status: 'POSTED',
              commentId: found.commentId,
              created: found.created || ts,
              digestSha256: digest.digestSha256
            };
            freshMeta.updatedAt = ts;

            const auditSeq = freshMeta.nextAuditSeq++;
            const event = {
              id: `au-${String(auditSeq).padStart(6, '0')}`,
              seq: auditSeq,
              type: 'DIGEST_COMMENT_PUBLISHED',
              lane: cleanLane,
              issueId: jiraIssue.issueId,
              issueKey: jiraIssue.issueKey,
              commentId: found.commentId,
              operationId: digest.operationId,
              digestSha256: digest.digestSha256,
              deduplicated: true,
              timestamp: ts
            };
            return { modifiedEvidences: [], newEvents: [event] };
          });
          return { commentRes: found, digest, readiness };
        }
        throw new DigestPostInFlightError(
          `Governance digest comment ${digest.operationId} is already being posted by another request; retry shortly.`
        );
      }

      // Step 2: Reconcile ALL Jira comments (fail-closed) before posting
      let commentRes = await jiraClient.findExistingReceiptComment(
        jiraIssue.issueId,
        digest.operationId,
        digest.digestSha256
      );

      // Step 3: Post at most once
      if (!commentRes) {
        const ts = nowIsoUtc();
        const laneTag = cleanLane === 'LIVE' ? 'LIVE GOVERNANCE' : 'DEMO SANDBOX (NON-AUTHORITATIVE)';
        const lines = [
          `[AegisSeal Verifiable Governance Digest · ${laneTag} · ${ts}]`,
          `Issue: ${jiraIssue.issueKey} (ID: ${jiraIssue.issueId}) | Policy: ${readiness.policyProfile} | Gate: ${readiness.gateStatus} | Score: ${readiness.overallScoreDisplay}`,
          `Verified: ${metaSnapshot.counts.verified} | Pending: ${metaSnapshot.counts.pending} | Disputed: ${metaSnapshot.counts.disputed} | State Version: v${metaSnapshot.version}`,
          `RFC 6962 Issue Merkle Commitment: ${digest.merkleCommitment}`,
          `Governance Snapshot SHA-256 Digest (content hash, not asymmetric signature): ${digest.digestSha256}`,
          `Published By: ${actorLabel || 'Jira User'} | [aegisseal-op:${digest.operationId}]`
        ];
        commentRes = await jiraClient.postComplianceComment(jiraIssue.issueId, lines);
      }

      // Step 4: Finalize IN_FLIGHT -> POSTED atomically in KVS
      await runAtomicIssueMutation(cleanLane, jiraIssue, async ({ meta: freshMeta }) => {
        if (freshMeta.publishedReceipts?.[digest.operationId]?.status === 'POSTED') {
          return { noOp: true };
        }
        const ts = nowIsoUtc();
        freshMeta.publishedReceipts = pruneOldReceipts(freshMeta.publishedReceipts);
        freshMeta.publishedReceipts[digest.operationId] = {
          status: 'POSTED',
          commentId: commentRes.commentId,
          created: commentRes.created || ts,
          digestSha256: digest.digestSha256
        };
        freshMeta.updatedAt = ts;

        const auditSeq = freshMeta.nextAuditSeq++;
        const event = {
          id: `au-${String(auditSeq).padStart(6, '0')}`,
          seq: auditSeq,
          type: 'DIGEST_COMMENT_PUBLISHED',
          lane: cleanLane,
          issueId: jiraIssue.issueId,
          issueKey: jiraIssue.issueKey,
          commentId: commentRes.commentId,
          operationId: digest.operationId,
          digestSha256: digest.digestSha256,
          deduplicated: Boolean(commentRes.deduplicated),
          timestamp: ts
        };
        return { modifiedEvidences: [], newEvents: [event] };
      });

      return { commentRes, digest, readiness };
    }
  };
}
