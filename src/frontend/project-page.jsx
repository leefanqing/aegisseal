import React, { useCallback, useEffect, useRef, useState } from 'react';
import ForgeReconciler, {
  Badge,
  Box,
  Button,
  Code,
  DynamicTable,
  Heading,
  Inline,
  Label,
  Lozenge,
  SectionMessage,
  Select,
  Spinner,
  Stack,
  Text,
  useProductContext
} from '@forge/react';
import { invoke } from '@forge/bridge';

/**
 * @typedef {{ issueId: string, issueKey: string, policyProfile: string, gateStatus: string, overallScoreDisplay: string, verifiedCount: number, pendingCount: number, disputedCount: number }} ProjectIssueRow
 * @typedef {{ id: string, issueId?: string, issueKey: string, type: string, recordOrigin?: string, lane?: string, timestamp: string }} ProjectAuditEvent
 * @typedef {{ lane: string, complete: boolean, truncationWarning: string | null, projectId: string, projectKey: string, merkleCommitment: string | null, merkleLeafCount: number | null, summary: { totalVisibleTrackedIssues: number, clearedCount: number, conditionalCount: number, blockedCount: number, totalVerifiedEvidence: number, totalPendingEvidence: number, totalDisputedEvidence: number }, issues: ProjectIssueRow[], recentEvents: ProjectAuditEvent[] }} ProjectLedgerPayload
 */

const LANE_OPTIONS = [
  { label: 'LIVE Governance (Authoritative)', value: 'LIVE' },
  { label: 'DEMO Sandbox (Non-Authoritative Evaluation)', value: 'DEMO' }
];

function gateAppearance(status) {
  if (status === 'CLEARED') return 'success';
  if (status === 'BLOCKED') return 'removed';
  return 'moved';
}

const ProjectLedgerApp = () => {
  const productContext = useProductContext();
  const projectRef =
    productContext?.extension?.project?.id || productContext?.extension?.project?.key || null;
  const hasProjectContext = Boolean(projectRef);

  const [contextTimedOut, setContextTimedOut] = useState(false);
  const [lane, setLane] = useState('LIVE');
  /** @type {[ProjectLedgerPayload | null, Function]} */
  const [ledger, setLedger] = useState(null);
  const [loadState, setLoadState] = useState('loading');
  const [error, setError] = useState(null);
  const viewEpochRef = useRef(0);
  const loadSeqRef = useRef(0);

  useEffect(() => {
    if (productContext !== undefined) {
      setContextTimedOut(false);
      return undefined;
    }
    const timer = setTimeout(() => setContextTimedOut(true), 5000);
    return () => clearTimeout(timer);
  }, [productContext]);

  useEffect(() => {
    viewEpochRef.current += 1;
  }, [projectRef, lane]);

  const loadLedger = useCallback(
    async (targetLane = lane) => {
      if (!hasProjectContext) {
        if (productContext !== undefined || contextTimedOut) {
          setLoadState('missing_context');
        }
        return;
      }
      const capturedEpoch = viewEpochRef.current;
      const seq = ++loadSeqRef.current;
      setLoadState('loading');
      setError(null);
      try {
        const data = /** @type {ProjectLedgerPayload} */ (
          await invoke('getProjectLedger', { lane: targetLane })
        );
        if (seq !== loadSeqRef.current || capturedEpoch !== viewEpochRef.current) return;
        if (data?.lane && data.lane !== targetLane) return;
        setLedger(data);
        setLoadState('ready');
      } catch (err) {
        if (seq !== loadSeqRef.current || capturedEpoch !== viewEpochRef.current) return;
        setLedger(null);
        setError(err?.message || 'Unable to load project governance ledger.');
        setLoadState('error');
      }
    },
    [hasProjectContext, productContext, contextTimedOut, lane]
  );

  useEffect(() => {
    loadLedger(lane);
  }, [loadLedger, lane]);

  if (loadState === 'missing_context' || (productContext !== undefined && !hasProjectContext)) {
    return (
      <SectionMessage appearance="warning" title="Jira Project Context Unavailable">
        <Stack space="space.100">
          <Text>
            AegisSeal binds strictly to the trusted Jira project context provided by Forge. Open this page from a Jira
            project sidebar and retry.
          </Text>
          <Button appearance="default" onClick={() => loadLedger(lane)}>
            Retry
          </Button>
        </Stack>
      </SectionMessage>
    );
  }

  if (loadState === 'loading') {
    return (
      <Stack space="space.150" alignInline="center">
        <Spinner size="large" />
        <Text>Loading AegisSeal Project Governance Ledger ({lane} lane)...</Text>
      </Stack>
    );
  }

  if (loadState === 'error' || !ledger) {
    return (
      <SectionMessage appearance="error" title="Governance Ledger Error">
        <Stack space="space.100">
          <Text>{error || 'Project governance ledger could not be loaded.'}</Text>
          <Button appearance="primary" onClick={() => loadLedger(lane)}>
            Retry Load
          </Button>
        </Stack>
      </SectionMessage>
    );
  }

  const { summary, issues, recentEvents } = ledger;
  const currentLaneOpt = LANE_OPTIONS.find((o) => o.value === lane) || LANE_OPTIONS[0];

  const issueRows = issues.map((item) => ({
    key: item.issueId,
    cells: [
      { key: 'issue', content: <Text as="strong">{item.issueKey}</Text> },
      { key: 'policy', content: <Text>{item.policyProfile}</Text> },
      { key: 'gate', content: <Lozenge appearance={gateAppearance(item.gateStatus)}>{item.gateStatus}</Lozenge> },
      { key: 'score', content: <Text as="strong">{item.overallScoreDisplay}</Text> },
      { key: 'verified', content: <Badge>{item.verifiedCount}</Badge> },
      { key: 'pending', content: <Badge>{item.pendingCount}</Badge> },
      { key: 'disputed', content: <Badge>{item.disputedCount}</Badge> }
    ]
  }));

  const eventRows = recentEvents.slice(0, 15).map((ev) => ({
    key: `${ev.issueId || ev.issueKey}-${ev.id}`,
    cells: [
      { key: 'issue', content: <Text as="strong">{ev.issueKey}</Text> },
      {
        key: 'type',
        content: (
          <Lozenge
            appearance={
              ev.type === 'DISPUTED_ROLLBACK'
                ? 'removed'
                : ev.type === 'EVIDENCE_VERIFIED'
                  ? 'success'
                  : 'default'
            }
          >
            {ev.type}
          </Lozenge>
        )
      },
      { key: 'origin', content: <Text>{ev.recordOrigin || ev.lane || '-'}</Text> },
      { key: 'ts', content: <Text>{ev.timestamp}</Text> }
    ]
  }));

  return (
    <Stack space="space.250">
      <Inline spread="space-between" alignBlock="center" shouldWrap={true} space="space.150" rowSpace="space.100">
        <Stack space="space.050">
          <Heading as="h1">
            AegisSeal Governance Ledger · Project {ledger.projectKey} (ID: {ledger.projectId})
          </Heading>
          <Text>
            Reconstructible portfolio-wide compliance oversight, RFC 6962 Merkle anchoring, and Separation-of-Duties
            visibility — filtered strictly by caller Jira permissions, Issue Security Levels, and current project
            membership (portfolio index is eventually consistent per Forge KVS; single-issue release gates are strongly
            consistent).
          </Text>
        </Stack>
        <Button appearance="default" onClick={() => loadLedger(lane)}>
          Refresh Ledger
        </Button>
      </Inline>

      <Stack space="space.050">
        <Label labelFor="project-lane-select">Governance Storage Lane</Label>
        <Select
          id="project-lane-select"
          options={LANE_OPTIONS}
          value={currentLaneOpt}
          onChange={(opt) => setLane(opt?.value === 'DEMO' ? 'DEMO' : 'LIVE')}
        />
      </Stack>

      {lane === 'DEMO' && (
        <SectionMessage appearance="warning" title="Non-Authoritative DEMO Sandbox View">
          <Text>
            Showing isolated DEMO sandbox records only. Switch to LIVE Governance for authoritative release clearance.
          </Text>
        </SectionMessage>
      )}

      {ledger.complete === false && (
        <SectionMessage appearance="warning" title="Incomplete Project Snapshot (Pagination Safety Limit)">
          <Text>{ledger.truncationWarning}</Text>
        </SectionMessage>
      )}

      <SectionMessage appearance="information" title={`Caller-Visible Project RFC 6962 Merkle Commitment (${lane})`}>
        <Stack space="space.075">
          <Text>
            Commitment:{' '}
            <Code>{ledger.merkleCommitment || 'WITHHELD (INCOMPLETE PROJECT SNAPSHOT)'}</Code> (
            {ledger.merkleLeafCount !== null ? `${ledger.merkleLeafCount} caller-visible anchored seals` : 'partial'})
          </Text>
          <Box padding="space.100" backgroundColor="elevation.surface.sunken">
            <Inline space="space.150" rowSpace="space.075" shouldWrap={true}>
              <Text>
                Visible Issues: <Text as="strong">{summary.totalVisibleTrackedIssues}</Text>
              </Text>
              <Text>
                Cleared: <Text as="strong">{summary.clearedCount}</Text>
              </Text>
              <Text>
                Conditional: <Text as="strong">{summary.conditionalCount}</Text>
              </Text>
              <Text>
                Blocked: <Text as="strong">{summary.blockedCount}</Text>
              </Text>
              <Text>
                Verified: <Text as="strong">{summary.totalVerifiedEvidence}</Text>
              </Text>
              <Text>
                Pending: <Text as="strong">{summary.totalPendingEvidence}</Text>
              </Text>
              <Text>
                Disputed: <Text as="strong">{summary.totalDisputedEvidence}</Text>
              </Text>
            </Inline>
          </Box>
        </Stack>
      </SectionMessage>

      <Stack space="space.100">
        <Heading as="h3">Tracked Change-Control Issues ({lane} Lane)</Heading>
        {issueRows.length === 0 ? (
          <SectionMessage appearance="discovery" title={`No ${lane} Regulated Changes Tracked Yet`}>
            <Text>
              Open any Jira issue in project {ledger.projectKey}, open the AegisSeal Compliance Gate panel, and seal{' '}
              {lane} compliance evidence (or seed DEMO sandbox data in the DEMO lane) to populate this ledger.
            </Text>
          </SectionMessage>
        ) : (
          <DynamicTable
            head={{
              cells: [
                { key: 'issue', content: 'Issue' },
                { key: 'policy', content: 'Regulatory Profile' },
                { key: 'gate', content: 'Gate' },
                { key: 'score', content: 'Readiness' },
                { key: 'verified', content: 'Verified' },
                { key: 'pending', content: 'Pending' },
                { key: 'disputed', content: 'Disputed' }
              ]
            }}
            rows={issueRows}
          />
        )}
      </Stack>

      <Stack space="space.100">
        <Heading as="h3">Recent Governance Audit Events</Heading>
        {eventRows.length === 0 ? (
          <Text>No events recorded in {lane} lane yet.</Text>
        ) : (
          <DynamicTable
            head={{
              cells: [
                { key: 'issue', content: 'Issue' },
                { key: 'type', content: 'Event' },
                { key: 'origin', content: 'Origin' },
                { key: 'ts', content: 'UTC Timestamp' }
              ]
            }}
            rows={eventRows}
          />
        )}
      </Stack>
    </Stack>
  );
};

ForgeReconciler.render(
  <React.StrictMode>
    <ProjectLedgerApp />
  </React.StrictMode>
);
