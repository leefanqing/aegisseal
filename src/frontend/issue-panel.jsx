import React, { useCallback, useEffect, useRef, useState } from 'react';
import ForgeReconciler, {
  Badge,
  Box,
  Button,
  Code,
  CodeBlock,
  DynamicTable,
  Heading,
  Inline,
  Label,
  Link,
  Lozenge,
  ProgressBar,
  SectionMessage,
  Select,
  Spinner,
  Stack,
  Tab,
  TabList,
  TabPanel,
  Tabs,
  Text,
  TextArea,
  Textfield,
  Toggle,
  useProductContext,
  xcss
} from '@forge/react';
import { invoke } from '@forge/bridge';

const boundedProofBox = xcss({
  width: '100%',
  maxWidth: '100%',
  minWidth: '0',
  overflowX: 'auto'
});

/**
 * @typedef {{ key: string, label: string, scoreBps: number, scorePercent: string, requiredByProfile: boolean, confirmedCount: number }} PillarRow
 * @typedef {{ id: string, controlPillar: string, status: string, verdict: string, recordOrigin: string, claim: string, seal: string, issueKeyAtSeal: string, approvals: Array<object>, rejections: Array<object>, challenges: Array<object>, sources: Array<{ title: string, url: string }> }} EvidenceItem
 * @typedef {{ id: string, type: string, beforeScoreBps?: number, afterScoreBps?: number, evidenceId?: string, operationId?: string, timestamp: string }} AuditEventItem
 * @typedef {{ key: string, name: string }} PolicyProfileOption
 * @typedef {{ lane: string, issueId: string, issueKey: string, stateVersion: number, readiness: { policyProfile: string, gateStatus: string, overallScoreBps: number, minThresholdBps: number, overallScoreDisplay: string, gateReasons: string[], pillars: PillarRow[] }, counts: { verified: number, pending: number, disputed: number, rejected: number }, merkle: { issueCommitment: string }, evidences: EvidenceItem[], auditLog: AuditEventItem[], profiles: PolicyProfileOption[] }} IssueDashboardPayload
 * @typedef {{ dashboard?: IssueDashboardPayload, record?: EvidenceItem, message?: string, commentRes?: { deduplicated?: boolean }, digest?: { operationId?: string, digestSha256?: string } }} ActionResponsePayload
 * @typedef {{ sealMatch: boolean, merkleAnchored: boolean, sealStatus: string, merkleStatus: string, anchoredSeal: string, recomputedSeal: string | null, merkleCommitment: string, leafIndex: number, treeSize: number, auditPath?: string[], canonicalBytesLen?: number, canonicalText: string }} VerifyLabResult
 */

const LANE_OPTIONS = [
  { label: 'LIVE Governance (Authoritative)', value: 'LIVE' },
  { label: 'DEMO Sandbox (Non-Authoritative Evaluation)', value: 'DEMO' }
];

const PILLAR_OPTIONS = [
  { label: 'Control & Regulatory Mapping', value: 'CONTROL_ATTESTATION' },
  { label: 'Security & Audit Verification', value: 'SECURITY_AUDIT' },
  { label: 'Risk, Liquidity & Limit Bounds', value: 'RISK_LIMIT_IMPACT' },
  { label: 'Operational & Rollback Readiness', value: 'OPERATIONAL_ROLLBACK' },
  { label: 'Legal Sign-Off & Recordkeeping', value: 'LEGAL_DISCLOSURE' }
];

const VERDICT_OPTIONS = [
  { label: 'CONFIRMED (Supports Release)', value: 'CONFIRMED' },
  { label: 'CAUTION (Partial / Conditional Risk)', value: 'CAUTION' },
  { label: 'BLOCKED (Hard Compliance Blocker)', value: 'BLOCKED' }
];

const CONFIDENCE_OPTIONS = [
  { label: '95% (High Institutional Evidence)', value: '9500' },
  { label: '90% (Strong Verification)', value: '9000' },
  { label: '85% (Verified Baseline)', value: '8500' },
  { label: '75% (Moderate Evidence)', value: '7500' },
  { label: '60% (Preliminary Evidence)', value: '6000' }
];

const SANDBOX_PERSONA_OPTIONS = [
  { label: 'Compliance Reviewer 1 (Demo Sandbox)', value: 'sandbox-compliance-1' },
  { label: 'Compliance Reviewer 2 (Demo Sandbox)', value: 'sandbox-compliance-2' },
  { label: 'Independent Risk Challenger 3 (Demo Sandbox)', value: 'sandbox-challenger-3' },
  { label: 'Independent Audit Challenger 4 (Demo Sandbox)', value: 'sandbox-challenger-4' }
];

function gateAppearance(status) {
  if (status === 'CLEARED') return 'success';
  if (status === 'BLOCKED') return 'removed';
  return 'moved';
}

function evidenceAppearance(status) {
  if (status === 'VERIFIED') return 'success';
  if (status === 'DISPUTED' || status === 'REJECTED') return 'removed';
  return 'inprogress';
}

function verdictAppearance(verdict) {
  if (verdict === 'CONFIRMED') return 'success';
  if (verdict === 'BLOCKED') return 'removed';
  return 'moved';
}

const App = () => {
  const productContext = useProductContext();
  const issueRef =
    productContext?.extension?.issue?.id || productContext?.extension?.issue?.key || null;
  const hasIssueContext = Boolean(issueRef);

  const [contextTimedOut, setContextTimedOut] = useState(false);
  const [lane, setLane] = useState('LIVE');
  /** @type {[IssueDashboardPayload | null, Function]} */
  const [dashboard, setDashboard] = useState(null);
  const [loadState, setLoadState] = useState('loading');
  const [loadError, setLoadError] = useState(null);
  const [inFlightCount, setInFlightCount] = useState(0);
  const [banner, setBanner] = useState(null);

  // Submit form state
  const [pillarOpt, setPillarOpt] = useState(PILLAR_OPTIONS[0]);
  const [verdictOpt, setVerdictOpt] = useState(VERDICT_OPTIONS[0]);
  const [confOpt, setConfOpt] = useState(CONFIDENCE_OPTIONS[0]);
  const [claimText, setClaimText] = useState('');
  const [src1Title, setSrc1Title] = useState('');
  const [src1Url, setSrc1Url] = useState('');
  const [src2Title, setSrc2Title] = useState('');
  const [src2Url, setSrc2Url] = useState('');

  // Solo-judge sandbox persona toggle (ONLY permitted and rendered in DEMO lane)
  const [useSandboxPersona, setUseSandboxPersona] = useState(false);
  const [sandboxPersonaOpt, setSandboxPersonaOpt] = useState(SANDBOX_PERSONA_OPTIONS[0]);
  const [reviewNote, setReviewNote] = useState('');

  // Interactive Tamper Lab state with monotonic sequence guard
  const [labEvidenceId, setLabEvidenceId] = useState('');
  const [labClaim, setLabClaim] = useState('');
  /** @type {[VerifyLabResult | null, Function]} */
  const [labResult, setLabResult] = useState(null);

  const viewEpochRef = useRef(0);
  const labReqSeqRef = useRef(0);
  const loadReqSeqRef = useRef(0);
  const prevIssueRef = useRef(issueRef);
  const skipNextAutoLoadRef = useRef(false);

  const advanceViewEpoch = useCallback(() => {
    viewEpochRef.current += 1;
    labReqSeqRef.current += 1;
    return viewEpochRef.current;
  }, []);

  const busy = inFlightCount > 0;

  useEffect(() => {
    if (productContext !== undefined) {
      setContextTimedOut(false);
      return undefined;
    }
    const timer = setTimeout(() => setContextTimedOut(true), 5000);
    return () => clearTimeout(timer);
  }, [productContext]);

  useEffect(() => {
    if (prevIssueRef.current !== issueRef) {
      prevIssueRef.current = issueRef;
      advanceViewEpoch();
      setLabResult(null);
      setBanner(null);
    }
  }, [issueRef, advanceViewEpoch]);

  const loadDashboard = useCallback(
    async (targetLane = lane) => {
      if (!hasIssueContext) {
        if (productContext !== undefined || contextTimedOut) {
          setLoadState('missing_context');
        }
        return;
      }
      const capturedEpoch = viewEpochRef.current;
      const seq = ++loadReqSeqRef.current;
      setLoadState('loading');
      setLoadError(null);
      try {
        const data = /** @type {IssueDashboardPayload} */ (
          await invoke('getIssueDashboard', { lane: targetLane })
        );
        if (seq !== loadReqSeqRef.current || capturedEpoch !== viewEpochRef.current) return;
        if (data?.lane && data.lane !== targetLane) return;

        setDashboard(data);
        setLoadState('ready');
        const list = Array.isArray(data?.evidences) ? data.evidences : [];
        if (list.length > 0) {
          setLabEvidenceId((prev) => {
            const exists = list.some((e) => e.id === prev);
            return exists ? prev : list[0].id;
          });
          setLabClaim((prev) => (prev ? prev : list[0].claim));
        } else {
          setLabEvidenceId('');
          setLabClaim('');
          setLabResult(null);
        }
      } catch (err) {
        if (seq !== loadReqSeqRef.current || capturedEpoch !== viewEpochRef.current) return;
        setDashboard(null);
        setLoadError(err?.message || 'Unable to load AegisSeal compliance ledger.');
        setLoadState('error');
      }
    },
    [hasIssueContext, productContext, contextTimedOut, lane]
  );

  useEffect(() => {
    if (skipNextAutoLoadRef.current) {
      skipNextAutoLoadRef.current = false;
      return;
    }
    loadDashboard(lane);
  }, [loadDashboard, lane]);

  const handleLaneSwitch = (opt) => {
    const nextLane = opt?.value === 'DEMO' ? 'DEMO' : 'LIVE';
    if (nextLane === lane) return;
    skipNextAutoLoadRef.current = false;
    advanceViewEpoch();
    setLabResult(null);
    setLabEvidenceId('');
    setLabClaim('');
    setBanner(null);
    if (nextLane === 'LIVE') {
      setUseSandboxPersona(false);
    }
    setLane(nextLane);
  };

  const runAction = async (fn, successTitle, targetLane = lane, explicitEpoch = null) => {
    const capturedEpoch = explicitEpoch !== null ? explicitEpoch : viewEpochRef.current;
    setInFlightCount((c) => c + 1);
    setBanner(null);
    try {
      const res = /** @type {ActionResponsePayload} */ (await fn());
      if (capturedEpoch !== viewEpochRef.current) {
        return null;
      }
      if (res?.dashboard) {
        if (res.dashboard.lane === targetLane) {
          setDashboard(res.dashboard);
          setLoadState('ready');
        }
      } else {
        await loadDashboard(targetLane);
      }
      if (capturedEpoch !== viewEpochRef.current) {
        return null;
      }
      if (successTitle) {
        setBanner({
          type: 'success',
          title: successTitle,
          message: res?.message || 'Atomic KVS transaction committed and RFC 6962 Merkle root updated.'
        });
      }
      return res;
    } catch (err) {
      if (capturedEpoch === viewEpochRef.current) {
        setBanner({
          type: 'error',
          title: 'Action Rejected',
          message: err?.message || 'Operation failed.'
        });
      }
      return null;
    } finally {
      setInFlightCount((c) => Math.max(0, c - 1));
    }
  };

  const handleSeedDemo = async () => {
    let seedEpoch = viewEpochRef.current;
    if (lane !== 'DEMO') {
      seedEpoch = advanceViewEpoch();
      loadReqSeqRef.current += 1;
      skipNextAutoLoadRef.current = true;
      setLane('DEMO');
    } else {
      labReqSeqRef.current += 1;
    }
    setLabResult(null);

    const res = await runAction(
      () => invoke('seedDemoCase', {}),
      'DEMO Sandbox Seeded (Isolated from LIVE Governance)',
      'DEMO',
      seedEpoch
    );
    const list = Array.isArray(res?.dashboard?.evidences) ? res.dashboard.evidences : [];
    if (list.length > 0 && viewEpochRef.current === seedEpoch) {
      setLabEvidenceId(list[0].id);
      setLabClaim(list[0].claim);
      setLabResult(null);
    }
  };

  const handlePolicyChange = async (option) => {
    if (!option?.value) return;
    await runAction(
      () => invoke('setPolicyProfile', { lane, policyProfile: option.value }),
      `Policy switched to ${option.value} (${lane} lane)`,
      lane
    );
  };

  const handleSubmitEvidence = async () => {
    const sources = [];
    if (src1Title.trim() && src1Url.trim()) {
      sources.push({ title: src1Title.trim(), url: src1Url.trim() });
    }
    if (src2Title.trim() && src2Url.trim()) {
      sources.push({ title: src2Title.trim(), url: src2Url.trim() });
    }
    const res = await runAction(
      () =>
        invoke('submitEvidence', {
          lane,
          controlPillar: pillarOpt.value,
          verdict: verdictOpt.value,
          confidenceBps: Number(confOpt.value),
          claim: claimText,
          sources
        }),
      `Evidence Cryptographically Sealed in ${lane} Lane (PENDING 0/2)`,
      lane
    );
    if (res?.record) {
      setClaimText('');
      setSrc1Title('');
      setSrc1Url('');
      setSrc2Title('');
      setSrc2Url('');
      labReqSeqRef.current += 1;
      setLabEvidenceId(res.record.id);
      setLabClaim(res.record.claim);
      setLabResult(null);
    }
  };

  const handleReview = async (evidenceId, decision) => {
    const simPersona = lane === 'DEMO' && useSandboxPersona ? sandboxPersonaOpt.value : null;
    await runAction(
      () =>
        invoke('reviewEvidence', {
          lane,
          evidenceId,
          decision,
          rationale: reviewNote.trim() || `${decision} via AegisSeal Compliance Gate`,
          simulatedPersona: simPersona
        }),
      `Review ${decision} recorded for ${evidenceId}`,
      lane
    );
  };

  const handleChallenge = async (evidenceId) => {
    const simPersona = lane === 'DEMO' && useSandboxPersona ? sandboxPersonaOpt.value : null;
    await runAction(
      () =>
        invoke('challengeEvidence', {
          lane,
          evidenceId,
          rationale: reviewNote.trim() || 'Independent compliance challenge filed for score rollback audit.',
          simulatedPersona: simPersona
        }),
      `Independent challenge recorded for ${evidenceId}`,
      lane
    );
  };

  const handleLabVerify = async (overrideClaim = undefined) => {
    if (!labEvidenceId) return;
    const capturedEpoch = viewEpochRef.current;
    const reqSeq = ++labReqSeqRef.current;
    const claimToCheck = overrideClaim !== undefined ? overrideClaim : labClaim;
    setInFlightCount((c) => c + 1);
    setBanner(null);
    try {
      const result = /** @type {VerifyLabResult} */ (
        await invoke('verifyEvidence', {
          lane,
          evidenceId: labEvidenceId,
          candidateClaim: claimToCheck
        })
      );
      if (reqSeq !== labReqSeqRef.current || capturedEpoch !== viewEpochRef.current) return;
      setLabResult(result);
    } catch (err) {
      if (reqSeq !== labReqSeqRef.current || capturedEpoch !== viewEpochRef.current) return;
      setLabResult(null);
      setBanner({
        type: 'error',
        title: 'Verification Error',
        message: err?.message || 'Failed to verify evidence.'
      });
    } finally {
      setInFlightCount((c) => Math.max(0, c - 1));
    }
  };

  const handleLabTamper = async () => {
    if (!labEvidenceId) return;
    const base = labClaim || 'tampered';
    const lastChar = base.slice(-1);
    const flipped = lastChar === '!' ? `${base.slice(0, -1)}.` : `${base}!`;
    labReqSeqRef.current += 1;
    setLabClaim(flipped);
    setLabResult(null);
    await handleLabVerify(flipped);
  };

  const handleLabRestore = async () => {
    const found = dashboard?.evidences?.find((e) => e.id === labEvidenceId);
    if (!found) return;
    labReqSeqRef.current += 1;
    setLabClaim(found.claim);
    setLabResult(null);
    await handleLabVerify(found.claim);
  };

  const handlePublishReceipt = async () => {
    const capturedEpoch = viewEpochRef.current;
    const res = await runAction(() => invoke('publishReceiptComment', { lane }), null, lane, capturedEpoch);
    if (res?.commentRes && capturedEpoch === viewEpochRef.current) {
      setBanner({
        type: 'success',
        title: res.commentRes.deduplicated
          ? 'Verifiable Governance Digest Already Posted (Deduplicated)'
          : 'Verifiable Governance Digest Posted to Jira Comments',
        message: `Operation ID: ${res.digest?.operationId || '-'} | SHA-256 Digest: ${(res.digest?.digestSha256 || '').slice(0, 20)}...`
      });
    }
  };

  if (loadState === 'missing_context' || (productContext !== undefined && !hasIssueContext)) {
    return (
      <SectionMessage appearance="warning" title="Jira Issue Context Unavailable">
        <Stack space="space.100">
          <Text>
            AegisSeal binds strictly to the trusted Jira issue context provided by Forge. Open this panel inside a
            Jira issue view and retry.
          </Text>
          <Button appearance="default" onClick={() => loadDashboard(lane)}>
            Retry
          </Button>
        </Stack>
      </SectionMessage>
    );
  }

  if (loadState === 'loading') {
    return (
      <Stack space="space.150" alignInline="center">
        <Spinner size="medium" />
        <Text>Loading AegisSeal Cryptographic Compliance Gate ({lane} lane)...</Text>
      </Stack>
    );
  }

  if (loadState === 'error' || !dashboard) {
    return (
      <SectionMessage appearance="error" title="Unable to Load AegisSeal Compliance Gate">
        <Stack space="space.100">
          <Text>{loadError || 'Authorization check failed or Jira issue metadata could not be verified.'}</Text>
          <Button appearance="primary" onClick={() => loadDashboard(lane)}>
            Retry Load
          </Button>
        </Stack>
      </SectionMessage>
    );
  }

  const { readiness, counts, merkle, evidences, auditLog, profiles } = dashboard;
  const currentLaneOpt = LANE_OPTIONS.find((o) => o.value === lane) || LANE_OPTIONS[0];
  const profileOptions = (profiles || []).map((p) => ({ label: p.name, value: p.key }));
  const currentProfileOpt = profileOptions.find((o) => o.value === readiness.policyProfile) || profileOptions[0];
  const readinessRatio = Math.max(0, Math.min(1, (readiness.overallScoreBps || 0) / 10000));
  const minThresholdDisplay = `${((readiness.minThresholdBps || 8000) / 100).toFixed(1)}%`;

  const evidenceSelectOptions = evidences.map((e) => ({
    label: `${e.id} · ${e.controlPillar} (${e.status})`,
    value: e.id
  }));
  const currentLabOpt = evidenceSelectOptions.find((o) => o.value === labEvidenceId) || null;

  const pillarRows = readiness.pillars.map((p) => ({
    key: p.key,
    cells: [
      { key: 'pillar', content: <Text>{p.label}</Text> },
      {
        key: 'req',
        content: p.requiredByProfile ? (
          <Lozenge appearance="inprogress">Required</Lozenge>
        ) : (
          <Lozenge>Optional</Lozenge>
        )
      },
      { key: 'score', content: <Text as="strong">{p.scorePercent}</Text> },
      { key: 'count', content: <Badge>{p.confirmedCount}</Badge> }
    ]
  }));

  const auditRows = (auditLog || []).slice(0, 12).map((item) => ({
    key: item.id,
    cells: [
      { key: 'id', content: <Code>{item.id}</Code> },
      {
        key: 'type',
        content: (
          <Lozenge
            appearance={
              item.type === 'DISPUTED_ROLLBACK'
                ? 'removed'
                : item.type === 'EVIDENCE_VERIFIED'
                  ? 'success'
                  : 'default'
            }
          >
            {item.type}
          </Lozenge>
        )
      },
      {
        key: 'delta',
        content:
          typeof item.beforeScoreBps === 'number' && typeof item.afterScoreBps === 'number' ? (
            <Text>{`${(item.beforeScoreBps / 100).toFixed(1)}% -> ${(item.afterScoreBps / 100).toFixed(1)}%`}</Text>
          ) : (
            <Text>{item.evidenceId || item.operationId || '-'}</Text>
          )
      },
      { key: 'ts', content: <Text>{item.timestamp}</Text> }
    ]
  }));

  const offlineProofSummary = labResult
    ? [
        `# Independent Offline Verification (${labResult.canonicalBytesLen ?? 0} UTF-8 bytes)`,
        `anchored_seal=${labResult.anchoredSeal}`,
        `recomputed_seal=${labResult.recomputedSeal || 'REJECTED_EMPTY_CANDIDATE'}`,
        `merkle_commitment=${labResult.merkleCommitment}`,
        `leaf_index=${labResult.leafIndex} tree_size=${labResult.treeSize}`,
        `audit_path=${(labResult.auditPath || []).join(',') || '(single-leaf)'}`
      ].join('\n')
    : '';

  return (
    <Stack space="space.200">
      <Stack space="space.100">
        <Inline spread="space-between" alignBlock="center" shouldWrap={true} space="space.100" rowSpace="space.075">
          <Heading as="h3">
            AegisSeal Compliance Gate · {dashboard.issueKey}
          </Heading>
          <Inline space="space.075" rowSpace="space.075" alignBlock="center" shouldWrap={true}>
            <Lozenge appearance={lane === 'LIVE' ? 'inprogress' : 'moved'}>
              {lane === 'LIVE' ? 'LIVE GOVERNANCE' : 'DEMO SANDBOX'}
            </Lozenge>
            <Lozenge appearance={gateAppearance(readiness.gateStatus)}>{readiness.gateStatus}</Lozenge>
            <Text as="strong">{readiness.overallScoreDisplay}</Text>
          </Inline>
        </Inline>
        <Text>
          Issue ID: <Code>{dashboard.issueId}</Code> · Strongly-Consistent Atomic KVS · Jira + Rovo + MCP
        </Text>
      </Stack>

      <Box padding="space.150" backgroundColor="elevation.surface.sunken">
        <Stack space="space.100">
          <Inline spread="space-between" alignBlock="center" shouldWrap={true} space="space.100" rowSpace="space.050">
            <Text as="strong">Release Readiness Progress ({readiness.overallScoreDisplay})</Text>
            <Text>
              Policy Threshold: <Text as="strong">{minThresholdDisplay}</Text>
            </Text>
          </Inline>
          <ProgressBar
            value={readinessRatio}
            appearance={readiness.gateStatus === 'CLEARED' ? 'success' : 'default'}
            ariaLabel={`Compliance readiness ${readiness.overallScoreDisplay}`}
          />
        </Stack>
      </Box>

      <Stack space="space.050">
        <Label labelFor="lane-select">Governance Storage Lane (Hard-Isolated LIVE vs DEMO)</Label>
        <Select id="lane-select" options={LANE_OPTIONS} value={currentLaneOpt} onChange={handleLaneSwitch} />
      </Stack>

      {lane === 'LIVE' && evidences.length === 0 && (
        <SectionMessage appearance="discovery" title="Judge Quick-Start · 60-Second Cryptographic Tour">
          <Stack space="space.050">
            <Text>
              1. Click <Text as="strong">Open &amp; Seed DEMO Sandbox</Text> below to populate 6 institutional financial
              controls (<Code>78.7 · CONDITIONAL</Code>) without polluting LIVE governance.
            </Text>
            <Text>
              2. Open <Text as="strong">Tamper Lab</Text> and flip 1 byte to trigger instant SHA-256 &amp; RFC 6962
              rejection.
            </Text>
            <Text>
              3. Open <Text as="strong">Evidence Vault</Text>, enable the DEMO reviewer persona, and cast the 2nd
              independent approval on <Code>ev-000004</Code> to flip the gate to <Code>85.9 · CLEARED</Code>.
            </Text>
            <Text>
              4. Ask Rovo <Text as="strong">AegisSeal Compliance Auditor</Text> to cross-verify this issue&apos;s
              6-leaf Merkle root!
            </Text>
          </Stack>
        </SectionMessage>
      )}

      {lane === 'DEMO' && (
        <SectionMessage appearance="warning" title="Non-Authoritative DEMO Sandbox Lane">
          <Text>
            Records, simulated solo-judge personas, and scores in DEMO are stored in completely disjoint KVS keys and
            NEVER affect authoritative LIVE governance clearance.
          </Text>
        </SectionMessage>
      )}

      {banner && (
        <SectionMessage appearance={banner.type} title={banner.title}>
          <Text>{banner.message}</Text>
        </SectionMessage>
      )}

      <SectionMessage appearance="information" title="RFC 6962 Cryptographic Commitment & Lane Counts">
        <Stack space="space.050">
          <Text>
            Merkle Commitment: <Code>{merkle.issueCommitment}</Code> (v{dashboard.stateVersion})
          </Text>
          <Text>
            Lane: <Text as="strong">{dashboard.lane}</Text> | Verified: <Text as="strong">{counts.verified}</Text> |
            Pending: <Text as="strong">{counts.pending}</Text> | Disputed:{' '}
            <Text as="strong">{counts.disputed}</Text> | Rejected: <Text as="strong">{counts.rejected}</Text>
          </Text>
        </Stack>
      </SectionMessage>

      <Inline space="space.100" rowSpace="space.100" shouldWrap={true}>
        <Button appearance="primary" isDisabled={busy} onClick={handleSeedDemo}>
          {lane === 'DEMO' ? 'Seed Regulated Financial Demo' : 'Open & Seed DEMO Sandbox'}
        </Button>
        <Button appearance="default" isDisabled={busy} onClick={handlePublishReceipt}>
          Post Verifiable Governance Digest Comment
        </Button>
        <Button appearance="subtle" isDisabled={busy} onClick={() => loadDashboard(lane)}>
          Refresh
        </Button>
      </Inline>

      <Tabs id="aegisseal-issue-tabs">
        <TabList>
          <Tab>Gate Overview</Tab>
          <Tab>Evidence Vault ({evidences.length})</Tab>
          <Tab>Tamper Lab</Tab>
          <Tab>Audit Trail ({auditLog.length})</Tab>
        </TabList>

        <TabPanel>
          <Stack space="space.150">
            <Stack space="space.050">
              <Label labelFor="policy-profile-select">Regulatory Policy Profile</Label>
              <Select
                id="policy-profile-select"
                options={profileOptions}
                value={currentProfileOpt}
                onChange={handlePolicyChange}
              />
            </Stack>

            {readiness.gateReasons.map((reason, idx) => (
              <Text key={`reason-${idx}`}>• {reason}</Text>
            ))}

            <DynamicTable
              head={{
                cells: [
                  { key: 'pillar', content: 'Control Pillar' },
                  { key: 'req', content: 'Policy Rule' },
                  { key: 'score', content: 'Score' },
                  { key: 'count', content: 'Verified' }
                ]
              }}
              rows={pillarRows}
            />
          </Stack>
        </TabPanel>

        <TabPanel>
          <Stack space="space.200">
            <Box padding="space.150" backgroundColor="elevation.surface.sunken">
              <Stack space="space.100">
                <Heading as="h4">Seal New Compliance Evidence ({lane} Lane · 0 Initial Votes)</Heading>
                <Inline space="space.100" rowSpace="space.100" shouldWrap={true}>
                  <Select options={PILLAR_OPTIONS} value={pillarOpt} onChange={(o) => o && setPillarOpt(o)} />
                  <Select options={VERDICT_OPTIONS} value={verdictOpt} onChange={(o) => o && setVerdictOpt(o)} />
                  <Select options={CONFIDENCE_OPTIONS} value={confOpt} onChange={(o) => o && setConfOpt(o)} />
                </Inline>
                <TextArea
                  placeholder="Enter verifiable compliance claim (e.g., audit findings, limit bounds, rollback drill SLA)..."
                  value={claimText}
                  onChange={(e) => setClaimText(e.target.value)}
                />
                <Inline space="space.100" rowSpace="space.100" shouldWrap={true}>
                  <Textfield
                    placeholder="Source 1 title (required)"
                    value={src1Title}
                    onChange={(e) => setSrc1Title(e.target.value)}
                  />
                  <Textfield
                    placeholder="https://... (strict HTTPS/HTTP URL)"
                    value={src1Url}
                    onChange={(e) => setSrc1Url(e.target.value)}
                  />
                </Inline>
                <Inline space="space.100" rowSpace="space.100" shouldWrap={true}>
                  <Textfield
                    placeholder="Source 2 title (optional)"
                    value={src2Title}
                    onChange={(e) => setSrc2Title(e.target.value)}
                  />
                  <Textfield
                    placeholder="https://... (optional second source)"
                    value={src2Url}
                    onChange={(e) => setSrc2Url(e.target.value)}
                  />
                </Inline>
                <Button
                  appearance="primary"
                  shouldFitContainer={true}
                  isDisabled={busy}
                  onClick={handleSubmitEvidence}
                >
                  Seal &amp; Anchor Evidence
                </Button>
              </Stack>
            </Box>

            <Box padding="space.150" backgroundColor="elevation.surface.sunken">
              <Stack space="space.100">
                {lane === 'DEMO' ? (
                  <>
                    <Inline space="space.100" rowSpace="space.075" alignBlock="center" shouldWrap={true}>
                      <Label labelFor="sandbox-toggle">Single-Account Judge Sandbox Reviewer Persona (DEMO Only)</Label>
                      <Toggle
                        id="sandbox-toggle"
                        isChecked={useSandboxPersona}
                        onChange={(e) => setUseSandboxPersona(Boolean(e.target.checked))}
                      />
                    </Inline>
                    {useSandboxPersona && (
                      <SectionMessage appearance="warning" title="Simulated Reviewer Active in DEMO Sandbox">
                        <Stack space="space.100">
                          <Text>
                            Enabled ONLY inside the isolated DEMO lane for single-account judges to test 2-of-2
                            Separation of Duties and non-overlapping challenges. Strictly blocked by the server in LIVE.
                          </Text>
                          <Select
                            options={SANDBOX_PERSONA_OPTIONS}
                            value={sandboxPersonaOpt}
                            onChange={(o) => o && setSandboxPersonaOpt(o)}
                          />
                        </Stack>
                      </SectionMessage>
                    )}
                  </>
                ) : (
                  <Text>
                    LIVE lane enforces authentic Jira <Code>accountId</Code> Separation of Duties (simulated personas
                    are disabled by server policy). Switch to DEMO Sandbox above to test multi-reviewer flows with one
                    account.
                  </Text>
                )}
                <Textfield
                  placeholder="Review or challenge rationale (recorded in sharded audit log)..."
                  value={reviewNote}
                  onChange={(e) => setReviewNote(e.target.value)}
                />
              </Stack>
            </Box>

            {evidences.length === 0 ? (
              <Text>
                No evidence sealed in {lane} lane yet. Submit evidence above or switch to DEMO Sandbox to seed sample
                financial controls.
              </Text>
            ) : (
              evidences.map((ev) => (
                <Box key={ev.id} padding="space.150" backgroundColor="elevation.surface.sunken">
                  <Stack space="space.100">
                    <Inline space="space.075" rowSpace="space.075" alignBlock="center" shouldWrap={true}>
                      <Text as="strong">{ev.id}</Text>
                      <Lozenge appearance={evidenceAppearance(ev.status)}>{ev.status}</Lozenge>
                      <Lozenge appearance={verdictAppearance(ev.verdict)}>{ev.verdict}</Lozenge>
                      <Lozenge>{ev.recordOrigin}</Lozenge>
                      <Lozenge appearance="default">{ev.controlPillar}</Lozenge>
                    </Inline>

                    <Text>{ev.claim}</Text>

                    <Stack space="space.050">
                      <Text>
                        SHA-256 Seal: <Code>{`${ev.seal.slice(0, 18)}...${ev.seal.slice(-10)}`}</Code> · Key:{' '}
                        <Code>{ev.issueKeyAtSeal}</Code>
                      </Text>
                      <Text>
                        Approvals: <Text as="strong">{ev.approvals.length}/2</Text> · Rejections:{' '}
                        <Text as="strong">{ev.rejections.length}/2</Text> · Challenges:{' '}
                        <Text as="strong">{ev.challenges.length}/2</Text>
                      </Text>
                    </Stack>

                    <Inline space="space.100" rowSpace="space.075" shouldWrap={true}>
                      {ev.sources.map((s, i) => (
                        <Link key={`${ev.id}-src-${i}`} href={s.url} openNewTab={true}>
                          {s.title}
                        </Link>
                      ))}
                    </Inline>

                    <Inline space="space.100" rowSpace="space.075" shouldWrap={true}>
                      {ev.status === 'PENDING' && (
                        <>
                          <Button appearance="primary" isDisabled={busy} onClick={() => handleReview(ev.id, 'APPROVE')}>
                            Approve ({ev.approvals.length}/2)
                          </Button>
                          <Button appearance="danger" isDisabled={busy} onClick={() => handleReview(ev.id, 'REJECT')}>
                            Reject ({ev.rejections.length}/2)
                          </Button>
                        </>
                      )}
                      {ev.status === 'VERIFIED' && (
                        <Button appearance="warning" isDisabled={busy} onClick={() => handleChallenge(ev.id)}>
                          Challenge &amp; Rollback ({ev.challenges.length}/2)
                        </Button>
                      )}
                    </Inline>
                  </Stack>
                </Box>
              ))
            )}
          </Stack>
        </TabPanel>

        <TabPanel>
          <Stack space="space.150">
            <Heading as="h4">Interactive 1-Byte Tamper &amp; RFC 6962 Inclusion Proof Lab</Heading>
            <Text>
              Select any anchored evidence record, modify even a single character (or clear it completely), and verify
              deterministic rejection against both the SHA-256 seal and the RFC 6962 Merkle root. Editing the text
              immediately invalidates prior verification banners without blocking re-verification.
            </Text>

            {evidenceSelectOptions.length === 0 ? (
              <Text>Seal an evidence packet (or open DEMO Sandbox) to run live tamper verification.</Text>
            ) : (
              <Stack space="space.100">
                <Select
                  options={evidenceSelectOptions}
                  value={currentLabOpt}
                  onChange={(opt) => {
                    if (!opt?.value) return;
                    labReqSeqRef.current += 1;
                    setLabEvidenceId(opt.value);
                    const found = evidences.find((e) => e.id === opt.value);
                    setLabClaim(found ? found.claim : '');
                    setLabResult(null);
                  }}
                />
                <TextArea
                  value={labClaim}
                  onChange={(e) => {
                    labReqSeqRef.current += 1;
                    setLabClaim(e.target.value);
                    setLabResult(null);
                  }}
                />
                <Inline space="space.100" rowSpace="space.100" shouldWrap={true}>
                  <Button appearance="primary" isDisabled={busy} onClick={() => handleLabVerify()}>
                    Verify Seal &amp; Merkle Proof
                  </Button>
                  <Button appearance="danger" isDisabled={busy} onClick={handleLabTamper}>
                    Simulate 1-Byte Tamper
                  </Button>
                  <Button appearance="default" isDisabled={busy} onClick={handleLabRestore}>
                    Restore Authentic Payload
                  </Button>
                </Inline>

                {labResult && (
                  <Stack space="space.100">
                    <SectionMessage
                      appearance={labResult.sealMatch && labResult.merkleAnchored ? 'success' : 'error'}
                      title={`${labResult.sealStatus} · ${labResult.merkleStatus}`}
                    >
                      <Stack space="space.050">
                        <Text>
                          Anchored: <Code>{`${labResult.anchoredSeal.slice(0, 16)}...${labResult.anchoredSeal.slice(-8)}`}</Code>
                        </Text>
                        <Text>
                          Recomputed:{' '}
                          <Code>
                            {labResult.recomputedSeal
                              ? `${labResult.recomputedSeal.slice(0, 16)}...${labResult.recomputedSeal.slice(-8)}`
                              : 'REJECTED (EMPTY)'}
                          </Code>
                        </Text>
                        <Text>
                          RFC 6962 Leaf #{labResult.leafIndex} / {labResult.treeSize} · Full seal, canonical payload &amp;
                          audit path below
                        </Text>
                      </Stack>
                    </SectionMessage>

                    {labResult.canonicalText ? (
                      <Stack space="space.100">
                        <Text as="strong">Canonical Sealed Payload (aegisseal-evidence-v1)</Text>
                        <Box xcss={boundedProofBox}>
                          <CodeBlock
                            language="text"
                            text={labResult.canonicalText}
                            showLineNumbers={false}
                            shouldWrapLongLines={true}
                          />
                        </Box>
                        <Text as="strong">Offline Proof Metadata (verify-seal-offline.mjs)</Text>
                        <Box xcss={boundedProofBox}>
                          <CodeBlock
                            language="text"
                            text={offlineProofSummary}
                            showLineNumbers={false}
                            shouldWrapLongLines={true}
                          />
                        </Box>
                      </Stack>
                    ) : null}
                  </Stack>
                )}
              </Stack>
            )}
          </Stack>
        </TabPanel>

        <TabPanel>
          <Stack space="space.150">
            <Heading as="h4">Recent Governance &amp; Score Transition Log (Sharded Audit Chunks)</Heading>
            {auditRows.length === 0 ? (
              <Text>No governance transitions recorded in {lane} lane yet.</Text>
            ) : (
              <DynamicTable
                head={{
                  cells: [
                    { key: 'id', content: 'Event ID' },
                    { key: 'type', content: 'Transition' },
                    { key: 'delta', content: 'Score / Target' },
                    { key: 'ts', content: 'UTC Timestamp' }
                  ]
                }}
                rows={auditRows}
              />
            )}
          </Stack>
        </TabPanel>
      </Tabs>
    </Stack>
  );
};

ForgeReconciler.render(
  <React.StrictMode>
    <App />
  </React.StrictMode>
);
