/**
 * Deterministic Integer-BPS Compliance Readiness & Ship Confidence Scoring Engine (M1.1)
 *
 * Frozen Rounding Policy (v1.1 — Conservative Mathematical Floor Toward -Infinity):
 *   Every signed delta and weighted aggregate applies exact mathematical floorDiv(num, 10000):
 *     - CONFIRMED: floorDiv(+confidenceBps * 3800, 10000)   -> +1900 .. +3800 bps
 *     - CAUTION:   floorDiv(-confidenceBps * 1200, 10000)   -> -600  .. -1200 bps
 *     - BLOCKED:   floorDiv(-confidenceBps * 3500, 10000)   -> -1750 .. -3500 bps
 *   Non-divisible negative penalties conservatively round down by 1 bps toward -Infinity
 *   (strictly safer for regulated financial release gating).
 */

import { CONTROL_PILLARS } from './crypto.js';

export const BASE_PILLAR_SCORE_BPS = 5000;
export const MAX_SCORE_BPS = 10000;
export const MIN_SCORE_BPS = 0;
export const HARD_SAFETY_FLOOR_BPS = 6000;

export const PILLAR_METADATA = Object.freeze({
  CONTROL_ATTESTATION: {
    key: 'CONTROL_ATTESTATION',
    label: 'Control & Regulatory Mapping',
    weightBps: 2500
  },
  SECURITY_AUDIT: {
    key: 'SECURITY_AUDIT',
    label: 'Security & Audit Verification',
    weightBps: 2500
  },
  RISK_LIMIT_IMPACT: {
    key: 'RISK_LIMIT_IMPACT',
    label: 'Risk, Liquidity & Limit Bounds',
    weightBps: 2000
  },
  OPERATIONAL_ROLLBACK: {
    key: 'OPERATIONAL_ROLLBACK',
    label: 'Operational & Rollback Readiness',
    weightBps: 1500
  },
  LEGAL_DISCLOSURE: {
    key: 'LEGAL_DISCLOSURE',
    label: 'Legal Sign-Off & Recordkeeping',
    weightBps: 1500
  }
});

export const REGULATORY_PROFILES = Object.freeze({
  FINANCIAL_TREASURY: {
    key: 'FINANCIAL_TREASURY',
    name: 'Treasury & Custody Limit Change (FSA / SOC2 / DORA)',
    minScoreBps: 8000,
    requiredPillars: ['CONTROL_ATTESTATION', 'SECURITY_AUDIT', 'RISK_LIMIT_IMPACT']
  },
  PROTOCOL_SMART_CONTRACT: {
    key: 'PROTOCOL_SMART_CONTRACT',
    name: 'Institutional Digital-Asset / Smart-Contract Release',
    minScoreBps: 8500,
    requiredPillars: ['SECURITY_AUDIT', 'OPERATIONAL_ROLLBACK', 'CONTROL_ATTESTATION']
  },
  MODEL_RISK_TRADING: {
    key: 'MODEL_RISK_TRADING',
    name: 'Quantitative Pricing & Risk Model Deployment (SR 11-7)',
    minScoreBps: 8000,
    requiredPillars: ['RISK_LIMIT_IMPACT', 'CONTROL_ATTESTATION', 'OPERATIONAL_ROLLBACK']
  },
  REGULATORY_REPORTING: {
    key: 'REGULATORY_REPORTING',
    name: 'Regulatory Reporting & KYC/AML Control Update',
    minScoreBps: 7500,
    requiredPillars: ['CONTROL_ATTESTATION', 'LEGAL_DISCLOSURE']
  }
});

export const DEFAULT_POLICY_PROFILE = 'FINANCIAL_TREASURY';

/**
 * Exact mathematical floor division toward -Infinity for safe integers.
 */
export function floorDiv(num, den) {
  if (!Number.isSafeInteger(num) || !Number.isSafeInteger(den) || den <= 0) {
    throw new Error(`floorDiv requires safe integer numerator and positive denominator, got ${num}/${den}`);
  }
  const q = Math.trunc(num / den);
  const r = num % den;
  if (r !== 0 && num < 0) {
    return q - 1;
  }
  return q;
}

export function clampInt(val, min, max) {
  if (val < min) return min;
  if (val > max) return max;
  return val;
}

/**
 * Computes the frozen basis-point delta at approval time using conservative signed floorDiv.
 */
export function computeFrozenDeltaBps(verdict, confidenceBps) {
  if (!Number.isSafeInteger(confidenceBps) || confidenceBps < 5000 || confidenceBps > 10000) {
    throw new Error(`Invalid confidenceBps: ${confidenceBps}`);
  }
  if (verdict === 'CONFIRMED') {
    return floorDiv(confidenceBps * 3800, 10000);
  }
  if (verdict === 'CAUTION') {
    return floorDiv(-confidenceBps * 1200, 10000);
  }
  if (verdict === 'BLOCKED') {
    return floorDiv(-confidenceBps * 3500, 10000);
  }
  throw new Error(`Unknown verdict: ${verdict}`);
}

export function resolvePolicyProfile(profileKey) {
  const key = String(profileKey || DEFAULT_POLICY_PROFILE).trim().toUpperCase();
  const profile = REGULATORY_PROFILES[key];
  if (!profile) {
    throw new Error(`Unsupported policyProfile "${profileKey}". Valid: ${Object.keys(REGULATORY_PROFILES).join(', ')}`);
  }
  return profile;
}

/**
 * Deterministically replays all currently VERIFIED evidence packets in strict approval order.
 */
export function replayComplianceReadiness(evidenceList, policyProfileKey = DEFAULT_POLICY_PROFILE) {
  const profile = resolvePolicyProfile(policyProfileKey);

  const pillarScores = {};
  const pillarVerifiedConfirmed = {};
  const pillarVerifiedCount = {};
  for (const p of CONTROL_PILLARS) {
    pillarScores[p] = BASE_PILLAR_SCORE_BPS;
    pillarVerifiedConfirmed[p] = 0;
    pillarVerifiedCount[p] = 0;
  }

  const activeVerified = (Array.isArray(evidenceList) ? evidenceList : [])
    .filter((ev) => ev && ev.status === 'VERIFIED')
    .sort((a, b) => (a.approvedOrder ?? 0) - (b.approvedOrder ?? 0));

  const activeBlockers = [];

  for (const ev of activeVerified) {
    const pillar = ev.controlPillar;
    if (!(pillar in pillarScores)) continue;

    const delta = Number.isSafeInteger(ev.frozenDeltaBps)
      ? ev.frozenDeltaBps
      : computeFrozenDeltaBps(ev.verdict, ev.confidenceBps);

    pillarScores[pillar] = clampInt(pillarScores[pillar] + delta, MIN_SCORE_BPS, MAX_SCORE_BPS);
    pillarVerifiedCount[pillar] += 1;

    if (ev.verdict === 'CONFIRMED') {
      pillarVerifiedConfirmed[pillar] += 1;
    } else if (ev.verdict === 'BLOCKED') {
      activeBlockers.push({
        evidenceId: ev.id,
        controlPillar: pillar,
        claim: ev.claim,
        seal: ev.seal
      });
    }
  }

  let weightedSum = 0;
  const pillars = CONTROL_PILLARS.map((key) => {
    const meta = PILLAR_METADATA[key];
    const scoreBps = pillarScores[key];
    weightedSum += scoreBps * meta.weightBps;
    return {
      key,
      label: meta.label,
      weightBps: meta.weightBps,
      scoreBps,
      scorePercent: formatBpsAsPercent(scoreBps),
      requiredByProfile: profile.requiredPillars.includes(key),
      verifiedCount: pillarVerifiedCount[key],
      confirmedCount: pillarVerifiedConfirmed[key]
    };
  });

  const overallScoreBps = floorDiv(weightedSum, 10000);
  const missingRequiredPillars = profile.requiredPillars.filter((p) => pillarVerifiedConfirmed[p] === 0);

  let gateStatus = 'CONDITIONAL';
  const gateReasons = [];

  if (activeBlockers.length > 0) {
    gateStatus = 'BLOCKED';
    gateReasons.push(`${activeBlockers.length} active VERIFIED BLOCKER evidence packet(s) prevent release.`);
  }
  if (overallScoreBps < HARD_SAFETY_FLOOR_BPS) {
    gateStatus = 'BLOCKED';
    gateReasons.push(`Readiness score (${formatBpsAsPercent(overallScoreBps)}) is below hard safety floor (60.0%).`);
  }
  if (missingRequiredPillars.length > 0) {
    gateReasons.push(`Missing verified CONFIRMED evidence for required pillar(s): ${missingRequiredPillars.join(', ')}.`);
  }
  if (overallScoreBps < profile.minScoreBps) {
    gateReasons.push(
      `Readiness score (${formatBpsAsPercent(overallScoreBps)}) is below ${profile.key} threshold (${formatBpsAsPercent(profile.minScoreBps)}).`
    );
  }
  if (activeBlockers.length === 0 && missingRequiredPillars.length === 0 && overallScoreBps >= profile.minScoreBps) {
    gateStatus = 'CLEARED';
    gateReasons.push(`All ${profile.requiredPillars.length} mandatory control pillars verified and readiness exceeds ${formatBpsAsPercent(profile.minScoreBps)}.`);
  }

  return {
    policyProfile: profile.key,
    policyName: profile.name,
    minThresholdBps: profile.minScoreBps,
    overallScoreBps,
    overallScoreDisplay: `${(overallScoreBps / 100).toFixed(1)} / 100`,
    gateStatus,
    gateReasons,
    missingRequiredPillars,
    activeBlockers,
    activeVerifiedCount: activeVerified.length,
    pillars
  };
}

export function formatBpsAsPercent(bps) {
  return `${(bps / 100).toFixed(1)}%`;
}
