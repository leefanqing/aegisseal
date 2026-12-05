import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import {
  computeEvidenceSeal,
  encodeSourcesSpec,
  normalizeIssueKey,
  normalizeLane,
  normalizeStableId,
  parseSourcesSpec,
  validateHttpUrl,
  validateIsoUtcTimestamp,
  validateSafeText,
  verifyEvidenceSeal
} from '../src/core/crypto.js';
import {
  appendToFrontier,
  computeFrontierRoot,
  computeReferenceMerkleRoot,
  createEmptyFrontier,
  EMPTY_MERKLE_ROOT,
  generateInclusionProof,
  hashLeaf,
  hashNode,
  MAX_MERKLE_LEAVES,
  verifyInclusionProof
} from '../src/core/merkle.js';
import { verifyOfflineBundle } from '../scripts/verify-seal-offline.mjs';

describe('AegisSeal M1.1 Canonicalization, Validation & SHA-256 Sealing', () => {
  const sampleEnvelope = {
    issueKey: 'fin-1042',
    controlPillar: 'SECURITY_AUDIT',
    verdict: 'CONFIRMED',
    confidenceBps: 9500,
    claim: 'HSM signing quorum audit passed with 0 critical findings and deterministic failover verified.',
    issuedAt: '2026-12-04T12:00:00Z',
    sources: [
      { title: 'NIST CSF 2.0\tSpec | Section 4', url: 'https://www.nist.gov/cyberframework' },
      { title: 'RFC 6962 Merkle\nTree Specification', url: 'https://www.rfc-editor.org/rfc/rfc6962' }
    ]
  };

  it('produces deterministic SHA-256 seals and detects 1-byte tampering', () => {
    const first = computeEvidenceSeal(sampleEnvelope);
    const second = computeEvidenceSeal({ ...sampleEnvelope, issueKey: '  FIN-1042 ' });
    assert.equal(first.seal, second.seal);
    assert.match(first.seal, /^[0-9a-f]{64}$/);
    assert.equal(verifyEvidenceSeal(sampleEnvelope, first.seal).status, 'SEAL_MATCH');

    const tampered = { ...sampleEnvelope, claim: `${sampleEnvelope.claim}!` };
    const check = verifyEvidenceSeal(tampered, first.seal);
    assert.equal(check.match, false);
    assert.equal(check.status, 'REJECTED:SEAL_MISMATCH');
  });

  it('round-trips multi-byte UTF-8 and delimiter characters in aegis-sources-v1 codec', () => {
    const complexSources = [
      { title: '日本語監査レポート | Pipe & \tTab\nLine2', url: 'https://example.com/audit?a=1&b=2#sec' },
      { title: 'Emoji 🔒 & Colons: 10:20:30', url: 'http://192.0.2.10:8080/evidence' }
    ];
    const encoded = encodeSourcesSpec(complexSources);
    const decoded = parseSourcesSpec(encoded);
    assert.deepEqual(decoded, complexSources);
    assert.throws(() => parseSourcesSpec(`${encoded}x`), /trailing|length|Malformed/i);
  });

  it('validates lane, stable IDs, URLs, IPv4, RFC-3339 timestamps, and lone surrogates', () => {
    assert.equal(normalizeLane('live'), 'LIVE');
    assert.equal(normalizeLane('DEMO'), 'DEMO');
    assert.throws(() => normalizeLane('SANDBOX'), /Invalid governance lane/i);

    assert.equal(normalizeStableId('10042', 'issueId'), '10042');
    assert.throws(() => normalizeStableId('../etc', 'issueId'), /Invalid stable/i);

    assert.equal(normalizeIssueKey('treasury_1-99'), 'TREASURY_1-99');
    assert.throws(() => normalizeIssueKey('INVALID'), /Invalid Jira issueKey/i);

    assert.equal(validateIsoUtcTimestamp('2024-02-29T23:59:59Z'), '2024-02-29T23:59:59Z');
    assert.throws(() => validateIsoUtcTimestamp('2025-02-29T00:00:00Z'), /invalid calendar date/i);
    assert.throws(() => validateIsoUtcTimestamp('2026-12-04T12:00:00+09:00'), /strict RFC-3339 UTC/i);

    assert.equal(validateHttpUrl('https://203.0.113.5/report'), 'https://203.0.113.5/report');
    assert.throws(() => validateHttpUrl('javascript:alert(1)'), /http or https/i);
    assert.throws(() => validateHttpUrl('https://user:pass@example.com/x'), /userinfo/i);
    assert.throws(() => validateHttpUrl('https://01.02.03.04/x'), /leading zero|invalid/i);
    assert.throws(() => validateHttpUrl('https://0.0.0.0/x'), /0\.0\.0\.0/i);
    assert.throws(() => validateHttpUrl('https://3232235777/x'), /4-octet IPv4/i);

    assert.throws(() => validateSafeText('bad\uD800text', 'claim', { maxBytes: 100 }), /unpaired high surrogate/i);
    assert.throws(() => validateSafeText('bad\x00null', 'claim', { maxBytes: 100 }), /disallowed control/i);
  });
});

describe('AegisSeal M1.1 RFC 6962 Binary Merkle Frontier & Safe-Integer Proofs', () => {
  it('matches recursive RFC 6962 root for all N = 0..65 and rejects odd-tail duplication', () => {
    let frontier = createEmptyFrontier();
    assert.equal(computeFrontierRoot(frontier), EMPTY_MERKLE_ROOT);
    assert.equal(computeReferenceMerkleRoot([]), EMPTY_MERKLE_ROOT);

    const seals = [];
    for (let i = 1; i <= 65; i += 1) {
      const seal = computeEvidenceSeal({
        issueKey: 'FIN-1',
        controlPillar: 'CONTROL_ATTESTATION',
        verdict: 'CONFIRMED',
        confidenceBps: 9000,
        claim: `Evidence leaf #${i}`,
        issuedAt: `2026-12-01T00:00:${String(i % 60).padStart(2, '0')}Z`,
        sources: [{ title: `Source ${i}`, url: `https://example.com/ev/${i}` }]
      }).seal;
      seals.push(seal);
      const step = appendToFrontier(frontier, seal);
      frontier = step.frontier;
      const refRoot = computeReferenceMerkleRoot(seals);
      assert.equal(step.root, refRoot, `Root mismatch at N=${i}`);
    }

    // Explicitly verify N=3 does NOT duplicate leaf 2 (Bitcoin-style bug)
    const s3 = seals.slice(0, 3);
    const l0 = hashLeaf(s3[0]);
    const l1 = hashLeaf(s3[1]);
    const l2 = hashLeaf(s3[2]);
    const rfc6962Root3 = hashNode(hashNode(l0, l1), l2).toString('hex');
    const badDupRoot3 = hashNode(hashNode(l0, l1), hashNode(l2, l2)).toString('hex');
    assert.equal(computeReferenceMerkleRoot(s3), rfc6962Root3);
    assert.notEqual(rfc6962Root3, badDupRoot3);
  });

  it('verifies inclusion proofs across N = 1..20 and enforces safe bounds', () => {
    const seals = Array.from({ length: 20 }, (_, i) =>
      computeEvidenceSeal({
        issueKey: 'FIN-20',
        controlPillar: 'RISK_LIMIT_IMPACT',
        verdict: 'CONFIRMED',
        confidenceBps: 8500,
        claim: `Leaf claim ${i}`,
        issuedAt: '2026-12-04T01:02:03Z',
        sources: [{ title: `Doc ${i}`, url: `https://example.com/${i}` }]
      }).seal
    );

    for (let n = 1; n <= 20; n += 1) {
      const sub = seals.slice(0, n);
      const root = computeReferenceMerkleRoot(sub);
      for (let idx = 0; idx < n; idx += 1) {
        const proof = generateInclusionProof(sub, idx);
        assert.equal(proof.root, root);
        const ok = verifyInclusionProof(sub[idx], idx, n, proof.auditPath, root);
        assert.equal(ok.valid, true);
        assert.equal(ok.status, 'MERKLE_ANCHORED');

        // Corrupt 1 nibble of seal -> must fail
        const badSeal = `${sub[idx][0] === 'a' ? 'b' : 'a'}${sub[idx].slice(1)}`;
        const bad = verifyInclusionProof(badSeal, idx, n, proof.auditPath, root);
        assert.equal(bad.valid, false);
        assert.equal(bad.status, 'REJECTED:MERKLE_MISMATCH');
      }
    }

    // Safe integer & MAX_MERKLE_LEAVES upper-bound guard
    const root1 = computeReferenceMerkleRoot([seals[0]]);
    const overMax = verifyInclusionProof(seals[0], 0, MAX_MERKLE_LEAVES + 1, [], root1);
    assert.equal(overMax.valid, false);
    assert.equal(overMax.status, 'REJECTED:INVALID_TREE_SIZE');

    const extraPath = verifyInclusionProof(seals[0], 0, 1, [seals[1]], root1);
    assert.equal(extraPath.valid, false);
    assert.equal(extraPath.status, 'REJECTED:EXTRA_PATH_ELEMENTS');

    const root5 = computeReferenceMerkleRoot(seals.slice(0, 5));
    const incomplete = verifyInclusionProof(seals[0], 0, 5, [], root5);
    assert.equal(incomplete.valid, false);
    assert.equal(incomplete.status, 'REJECTED:INCOMPLETE_AUDIT_PATH');

    // Standalone zero-dependency offline verifier matches exact canonical seal + RFC 6962 proof
    const sealed = computeEvidenceSeal({
      issueKey: 'TD-1',
      controlPillar: 'SECURITY_AUDIT',
      verdict: 'CONFIRMED',
      confidenceBps: 9600,
      claim: 'Offline verifier round-trip test claim.',
      issuedAt: '2026-12-05T00:00:00Z',
      sources: [{ title: 'RFC 6962', url: 'https://www.rfc-editor.org/rfc/rfc6962' }]
    });
    const proof = generateInclusionProof([sealed.seal, seals[0], seals[1]], 0);
    const offlineOk = verifyOfflineBundle({
      canonicalText: sealed.canonicalText,
      expectedSeal: sealed.seal,
      leafIndex: 0,
      treeSize: 3,
      expectedRoot: proof.root,
      auditPath: proof.auditPath
    });
    assert.equal(offlineOk.sealMatch, true);
    assert.equal(offlineOk.merkleAnchored, true);
    assert.equal(offlineOk.merkleStatus, 'MERKLE_ANCHORED');

    const offlineTampered = verifyOfflineBundle({
      canonicalText: sealed.canonicalText.replace('Offline verifier', 'Tampered verifier'),
      expectedSeal: sealed.seal,
      leafIndex: 0,
      treeSize: 3,
      expectedRoot: proof.root,
      auditPath: proof.auditPath
    });
    assert.equal(offlineTampered.sealMatch, false);
    assert.equal(offlineTampered.merkleAnchored, false);
  });
});
