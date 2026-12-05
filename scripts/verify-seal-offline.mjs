/**
 * AegisSeal Standalone Zero-Dependency Offline Cryptographic Verifier (M2)
 *
 * Allows any institutional auditor or hackathon judge to independently verify:
 *   1. An anchored SHA-256 evidence seal (`aegisseal-evidence-v1`) directly from its canonical bytes, AND
 *   2. Its RFC 6962 §2.1.1 binary Merkle inclusion proof against the published commitment
 *      — completely offline outside Jira, using only Node.js 22 native node:crypto.
 *
 * Usage:
 *   node scripts/verify-seal-offline.mjs --self-test
 *   node scripts/verify-seal-offline.mjs --canonical-file payload.txt --expected-seal <64hex> \
 *     [--leaf-index 1 --tree-size 6 --root <64hex> --audit-path <hex1>,<hex2>,...]
 */

import fs from 'node:fs';
import path from 'node:path';
import { createHash } from 'node:crypto';
import { fileURLToPath } from 'node:url';
import { verifyInclusionProof } from '../src/core/merkle.js';

export function verifyOfflineBundle({
  canonicalText,
  expectedSeal,
  leafIndex = null,
  treeSize = null,
  expectedRoot = null,
  auditPath = null
}) {
  if (typeof canonicalText !== 'string' || canonicalText.length === 0) {
    throw new Error('canonicalText must be a non-empty UTF-8 string');
  }
  const normalizedExpected = String(expectedSeal ?? '').trim().toLowerCase();
  if (!/^[0-9a-f]{64}$/.test(normalizedExpected)) {
    throw new Error('expectedSeal must be 64-char lowercase hex');
  }

  const normalizedCanonical = canonicalText.endsWith('\n') ? canonicalText : `${canonicalText}\n`;
  const buf = Buffer.from(normalizedCanonical, 'utf8');
  const recomputedSeal = createHash('sha256').update(buf).digest('hex');
  const sealMatch = recomputedSeal === normalizedExpected;

  const result = {
    sealMatch,
    sealStatus: sealMatch ? 'SEAL_MATCH' : 'REJECTED:SEAL_MISMATCH',
    expectedSeal: normalizedExpected,
    recomputedSeal,
    canonicalBytesLen: buf.length,
    merkleChecked: false,
    merkleAnchored: null,
    merkleStatus: 'NOT_REQUESTED'
  };

  if (expectedRoot !== null && expectedRoot !== undefined && expectedRoot !== '') {
    const idx = Number(leafIndex);
    const size = Number(treeSize);
    const pathArr = Array.isArray(auditPath)
      ? auditPath
      : typeof auditPath === 'string' && auditPath.trim().length > 0
        ? auditPath.split(',').map((s) => s.trim()).filter(Boolean)
        : [];
    const merkleCheck = verifyInclusionProof(recomputedSeal, idx, size, pathArr, String(expectedRoot).trim().toLowerCase());
    result.merkleChecked = true;
    result.merkleAnchored = merkleCheck.valid;
    result.merkleStatus = merkleCheck.status;
    result.computedRoot = merkleCheck.computedRoot || null;
  }

  return result;
}

function parseCliArgs(argv) {
  const out = {};
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === '--self-test') {
      out.selfTest = true;
    } else if (arg.startsWith('--') && i + 1 < argv.length) {
      out[arg.slice(2)] = argv[i + 1];
      i += 1;
    }
  }
  return out;
}

function runCli() {
  const args = parseCliArgs(process.argv.slice(2));
  if (args.selfTest) {
    const sampleCanonical = [
      'domain=aegisseal-evidence-v1',
      'issue_key=4:TD-1',
      'control_pillar=14:SECURITY_AUDIT',
      'verdict=9:CONFIRMED',
      'confidence_bps=9600',
      'claim=153:HSM multisig quorum policy and signing circuit breakers passed independent penetration and cryptographic key-ceremony audit with 0 critical or high findings.',
      'issued_at=20:2026-12-01T10:00:00Z',
      'source_count=3',
      'source.0.title=38:NIST Cybersecurity Framework 2.0 Reference',
      'source.0.url=35:https://www.nist.gov/cyberframework',
      'source.1.title=44:RFC 6962 Certificate Transparency Merkle Spec',
      'source.1.url=37:https://www.rfc-editor.org/rfc/rfc6962',
      'source.2.title=41:BIS Principles for Operational Resilience',
      'source.2.url=37:https://www.bis.org/bcbs/publ/d515.htm'
    ].join('\n');
    const expected = createHash('sha256').update(`${sampleCanonical}\n`, 'utf8').digest('hex');
    const check = verifyOfflineBundle({ canonicalText: sampleCanonical, expectedSeal: expected });
    console.log(JSON.stringify({ mode: 'self-test', ...check }, null, 2));
    process.exit(check.sealMatch ? 0 : 1);
  }

  if (!args['canonical-file'] || !args['expected-seal']) {
    console.error(
      'Usage: node scripts/verify-seal-offline.mjs --self-test | --canonical-file <path> --expected-seal <64hex> [--leaf-index <n> --tree-size <n> --root <64hex> --audit-path <hex1,hex2>]'
    );
    process.exit(2);
  }

  const canonicalText = fs.readFileSync(path.resolve(args['canonical-file']), 'utf8');
  const res = verifyOfflineBundle({
    canonicalText,
    expectedSeal: args['expected-seal'],
    leafIndex: args['leaf-index'] ?? null,
    treeSize: args['tree-size'] ?? null,
    expectedRoot: args.root ?? null,
    auditPath: args['audit-path'] ?? null
  });
  console.log(JSON.stringify(res, null, 2));
  const ok = res.sealMatch && (!res.merkleChecked || Boolean(res.merkleAnchored));
  process.exit(ok ? 0 : 1);
}

const isMain = process.argv[1] && path.resolve(process.argv[1]) === path.resolve(fileURLToPath(import.meta.url));
if (isMain) {
  runCli();
}
