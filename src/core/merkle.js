/**
 * Strict RFC 6962 §2.1 Binary Merkle Tree + O(log N) Incremental Frontier
 * + Safe-Integer Inclusion Proof Generator & Verifier (M1.1)
 *
 * Domain separation:
 *   - Empty tree:  SHA-256("")
 *   - Leaf hash:   SHA-256(0x00 || 32-byte seal)
 *   - Node hash:   SHA-256(0x01 || left32 || right32)
 *   - Non-full trees split at k = largest power of 2 strictly less than n
 *   - Uses exact JS safe-integer arithmetic (no 32-bit signed bitwise shifts)
 */

import { createHash } from 'node:crypto';
import { assertHex64 } from './crypto.js';

export const MERKLE_VERSION = 'rfc6962-v1';
export const MAX_MERKLE_LEAVES = 1_000_000;
export const EMPTY_MERKLE_ROOT = createHash('sha256').update(Buffer.alloc(0)).digest('hex');

const LEAF_PREFIX = Buffer.from([0x00]);
const NODE_PREFIX = Buffer.from([0x01]);

export function hashLeaf(sealHex) {
  const clean = assertHex64(sealHex, 'sealHex');
  const sealBytes = Buffer.from(clean, 'hex');
  return createHash('sha256').update(LEAF_PREFIX).update(sealBytes).digest();
}

export function hashNode(left, right) {
  return createHash('sha256').update(NODE_PREFIX).update(left).update(right).digest();
}

export function largestPowerOfTwoLessThan(n) {
  if (!Number.isSafeInteger(n) || n < 2 || n > MAX_MERKLE_LEAVES) {
    throw new Error(`largestPowerOfTwoLessThan requires integer n in [2, ${MAX_MERKLE_LEAVES}], got ${n}`);
  }
  let k = 1;
  while (k * 2 < n) {
    k *= 2;
  }
  return k;
}

export function computeReferenceMerkleRoot(seals) {
  if (!Array.isArray(seals)) {
    throw new Error('seals must be an array');
  }
  if (seals.length > MAX_MERKLE_LEAVES) {
    throw new Error(`seals length exceeds MAX_MERKLE_LEAVES (${MAX_MERKLE_LEAVES})`);
  }
  if (seals.length === 0) {
    return EMPTY_MERKLE_ROOT;
  }
  const leaves = seals.map((s) => hashLeaf(s));
  const recurse = (start, len) => {
    if (len === 1) return leaves[start];
    const k = largestPowerOfTwoLessThan(len);
    const left = recurse(start, k);
    const right = recurse(start + k, len - k);
    return hashNode(left, right);
  };
  return recurse(0, leaves.length).toString('hex');
}

export function createEmptyFrontier() {
  return {
    version: MERKLE_VERSION,
    leafCount: 0,
    peaks: []
  };
}

export function appendToFrontier(frontier, sealHex) {
  const prevCount = Number.isSafeInteger(frontier?.leafCount) ? frontier.leafCount : 0;
  if (prevCount >= MAX_MERKLE_LEAVES) {
    throw new Error(`Merkle frontier reached MAX_MERKLE_LEAVES (${MAX_MERKLE_LEAVES})`);
  }
  const nextPeaks = Array.isArray(frontier?.peaks) ? [...frontier.peaks] : [];

  let carry = hashLeaf(sealHex);
  let level = 0;

  while (level < nextPeaks.length && nextPeaks[level] !== null) {
    const left = Buffer.from(nextPeaks[level], 'hex');
    carry = hashNode(left, carry);
    nextPeaks[level] = null;
    level += 1;
  }
  nextPeaks[level] = carry.toString('hex');

  const updated = {
    version: MERKLE_VERSION,
    leafCount: prevCount + 1,
    peaks: nextPeaks
  };
  const root = computeFrontierRoot(updated);
  return {
    frontier: updated,
    root,
    commitment: formatCommitment(updated.leafCount, root)
  };
}

export function computeFrontierRoot(frontier) {
  if (!frontier || frontier.leafCount === 0) {
    return EMPTY_MERKLE_ROOT;
  }
  let acc = null;
  for (let i = 0; i < frontier.peaks.length; i += 1) {
    const peakHex = frontier.peaks[i];
    if (!peakHex) continue;
    const peakBuf = Buffer.from(assertHex64(peakHex, `peaks[${i}]`), 'hex');
    if (acc === null) {
      acc = peakBuf;
    } else {
      acc = hashNode(peakBuf, acc);
    }
  }
  return acc ? acc.toString('hex') : EMPTY_MERKLE_ROOT;
}

export function formatCommitment(leafCount, rootHex) {
  if (!Number.isSafeInteger(leafCount) || leafCount < 0 || leafCount > MAX_MERKLE_LEAVES) {
    throw new Error(`Invalid leafCount: ${leafCount}`);
  }
  return `${MERKLE_VERSION}:${leafCount}:${assertHex64(rootHex, 'rootHex')}`;
}

export function generateInclusionProof(seals, leafIndex) {
  if (!Array.isArray(seals) || seals.length === 0) {
    throw new Error('Cannot generate inclusion proof for an empty tree');
  }
  if (seals.length > MAX_MERKLE_LEAVES) {
    throw new Error(`treeSize exceeds MAX_MERKLE_LEAVES (${MAX_MERKLE_LEAVES})`);
  }
  if (!Number.isSafeInteger(leafIndex) || leafIndex < 0 || leafIndex >= seals.length) {
    throw new Error(`leafIndex ${leafIndex} out of bounds for treeSize ${seals.length}`);
  }
  const leaves = seals.map((s) => hashLeaf(s));
  const subHash = (start, len) => {
    if (len === 1) return leaves[start];
    const k = largestPowerOfTwoLessThan(len);
    return hashNode(subHash(start, k), subHash(start + k, len - k));
  };

  const buildPath = (m, start, len) => {
    if (len === 1) return [];
    const k = largestPowerOfTwoLessThan(len);
    if (m < k) {
      const path = buildPath(m, start, k);
      path.push(subHash(start + k, len - k).toString('hex'));
      return path;
    }
    const path = buildPath(m - k, start + k, len - k);
    path.push(subHash(start, k).toString('hex'));
    return path;
  };

  const auditPath = buildPath(leafIndex, 0, seals.length);
  const root = subHash(0, seals.length).toString('hex');

  return {
    leafIndex,
    treeSize: seals.length,
    leafHash: leaves[leafIndex].toString('hex'),
    auditPath,
    root,
    commitment: formatCommitment(seals.length, root)
  };
}

/**
 * Verifies an RFC 6962 §2.1.1 audit inclusion proof using safe integer arithmetic
 * (no 32-bit signed bitwise shifts; explicit MAX_MERKLE_LEAVES bound).
 */
export function verifyInclusionProof(sealHex, leafIndex, treeSize, auditPath, expectedRootHex) {
  const cleanRoot = assertHex64(expectedRootHex, 'expectedRootHex');
  if (!Number.isSafeInteger(treeSize) || treeSize < 1 || treeSize > MAX_MERKLE_LEAVES) {
    return { valid: false, status: 'REJECTED:INVALID_TREE_SIZE', reason: 'INVALID_TREE_SIZE' };
  }
  if (!Number.isSafeInteger(leafIndex) || leafIndex < 0 || leafIndex >= treeSize) {
    return { valid: false, status: 'REJECTED:LEAF_INDEX_OUT_OF_BOUNDS', reason: 'LEAF_INDEX_OUT_OF_BOUNDS' };
  }
  if (!Array.isArray(auditPath)) {
    return { valid: false, status: 'REJECTED:INVALID_AUDIT_PATH', reason: 'INVALID_AUDIT_PATH' };
  }

  let fn = leafIndex;
  let sn = treeSize - 1;
  let r = hashLeaf(sealHex);

  for (const siblingHex of auditPath) {
    if (sn === 0) {
      return { valid: false, status: 'REJECTED:EXTRA_PATH_ELEMENTS', reason: 'EXTRA_PATH_ELEMENTS' };
    }
    const p = Buffer.from(assertHex64(siblingHex, 'auditPath element'), 'hex');
    if (fn % 2 === 1 || fn === sn) {
      r = hashNode(p, r);
      while (fn !== 0 && fn % 2 === 0) {
        fn = Math.floor(fn / 2);
        sn = Math.floor(sn / 2);
      }
    } else {
      r = hashNode(r, p);
    }
    fn = Math.floor(fn / 2);
    sn = Math.floor(sn / 2);
  }

  if (sn !== 0) {
    return { valid: false, status: 'REJECTED:INCOMPLETE_AUDIT_PATH', reason: 'INCOMPLETE_AUDIT_PATH' };
  }
  const computedRoot = r.toString('hex');
  const valid = computedRoot === cleanRoot;
  return {
    valid,
    computedRoot,
    expectedRoot: cleanRoot,
    status: valid ? 'MERKLE_ANCHORED' : 'REJECTED:MERKLE_MISMATCH'
  };
}
