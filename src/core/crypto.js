/**
 * AegisSeal Cryptographic Canonicalization, Validation & SHA-256 Sealing Engine (M1.1)
 *
 * Zero external dependencies — built purely on Node.js 22 native node:crypto.
 * Enforces deterministic length-prefixed serialization, WHATWG URL/IPv4 checks,
 * strict RFC-3339 UTC timestamp verification, and UTF-8/surrogate safety.
 *
 * URL Spelling Convention (v1):
 *   URLs are validated via WHATWG new URL() plus strict http(s)/userinfo/IPv4 checks,
 *   and sealed using their trimmed original spelling so cross-language verifiers
 *   reproduce byte-identical canonical payloads without URL-serializer drift.
 */

import { createHash } from 'node:crypto';

export const SEAL_DOMAIN = 'aegisseal-evidence-v1';
export const SOURCES_SPEC_PREFIX = 'aegis-sources-v1';

export const CONTROL_PILLARS = Object.freeze([
  'CONTROL_ATTESTATION',
  'SECURITY_AUDIT',
  'RISK_LIMIT_IMPACT',
  'OPERATIONAL_ROLLBACK',
  'LEGAL_DISCLOSURE'
]);

export const EVIDENCE_VERDICTS = Object.freeze([
  'CONFIRMED',
  'CAUTION',
  'BLOCKED'
]);

export const GOVERNANCE_LANES = Object.freeze(['LIVE', 'DEMO']);

export const MAX_CLAIM_BYTES = 2000;
export const MAX_TITLE_BYTES = 200;
export const MAX_URL_BYTES = 512;
export const MAX_SOURCES = 8;
export const MIN_SOURCES = 1;

const HEX64_RE = /^[0-9a-f]{64}$/;
const ISSUE_KEY_RE = /^[A-Z][A-Z0-9_]{0,19}-[1-9][0-9]{0,9}$/;
const STABLE_ID_RE = /^[A-Za-z0-9_-]{1,64}$/;
const RFC3339_UTC_RE = /^([2][0-9]{3})-(0[1-9]|1[0-2])-(0[1-9]|[12][0-9]|3[01])T([01][0-9]|2[0-3]):([0-5][0-9]):([0-5][0-9])Z$/;

/**
 * Normalizes governance lane ('LIVE' authoritative default, or 'DEMO' isolated sandbox).
 * @param {string} [rawLane]
 * @returns {'LIVE'|'DEMO'}
 */
export function normalizeLane(rawLane = 'LIVE') {
  const clean = String(rawLane ?? 'LIVE').trim().toUpperCase();
  if (!GOVERNANCE_LANES.includes(clean)) {
    throw new Error(`Invalid governance lane "${rawLane}". Expected LIVE or DEMO.`);
  }
  return clean;
}

/**
 * Validates stable Jira numeric/opaque ID used as immutable storage primary key.
 * @param {string|number} rawId
 * @param {string} [label]
 * @returns {string}
 */
export function normalizeStableId(rawId, label = 'id') {
  const str = String(rawId ?? '').trim();
  if (!STABLE_ID_RE.test(str)) {
    throw new Error(`Invalid stable ${label}: "${rawId}"`);
  }
  return str;
}

/**
 * Rejects unpaired UTF-16 surrogates and disallowed C0 control bytes.
 * @param {string} value
 * @param {string} fieldName
 * @param {{ maxBytes: number, allowNewlines?: boolean }} opts
 * @returns {string}
 */
export function validateSafeText(value, fieldName, { maxBytes, allowNewlines = false } = {}) {
  if (typeof value !== 'string') {
    throw new Error(`${fieldName} must be a string`);
  }
  const trimmed = value.trim();
  if (trimmed.length === 0) {
    throw new Error(`${fieldName} must not be empty`);
  }
  for (let i = 0; i < trimmed.length; i += 1) {
    const code = trimmed.charCodeAt(i);
    if (code >= 0xd800 && code <= 0xdbff) {
      const next = trimmed.charCodeAt(i + 1);
      if (!(next >= 0xdc00 && next <= 0xdfff)) {
        throw new Error(`${fieldName} contains an unpaired high surrogate`);
      }
      i += 1;
      continue;
    }
    if (code >= 0xdc00 && code <= 0xdfff) {
      throw new Error(`${fieldName} contains an unpaired low surrogate`);
    }
    if (code < 0x20 || code === 0x7f) {
      if (allowNewlines && (code === 0x0a || code === 0x09)) {
        continue;
      }
      throw new Error(`${fieldName} contains disallowed control character (0x${code.toString(16)})`);
    }
  }
  const byteLen = Buffer.byteLength(trimmed, 'utf8');
  if (typeof maxBytes === 'number' && byteLen > maxBytes) {
    throw new Error(`${fieldName} exceeds max ${maxBytes} UTF-8 bytes (got ${byteLen})`);
  }
  return trimmed;
}

/**
 * Normalizes and validates a Jira issue key (e.g., FIN-1042).
 * @param {string} rawKey
 * @returns {string}
 */
export function normalizeIssueKey(rawKey) {
  if (typeof rawKey !== 'string') {
    throw new Error('issueKey must be a string');
  }
  const normalized = rawKey.trim().toUpperCase();
  if (!ISSUE_KEY_RE.test(normalized)) {
    throw new Error(`Invalid Jira issueKey format: "${rawKey}"`);
  }
  return normalized;
}

/**
 * Validates strict RFC-3339 UTC timestamp (2000-2999, whole seconds, trailing Z)
 * with exact calendar/leap-year checking.
 * @param {string} ts
 * @returns {string}
 */
export function validateIsoUtcTimestamp(ts) {
  if (typeof ts !== 'string') {
    throw new Error('issuedAt must be a string');
  }
  const trimmed = ts.trim();
  const match = RFC3339_UTC_RE.exec(trimmed);
  if (!match) {
    throw new Error(`issuedAt must be strict RFC-3339 UTC (YYYY-MM-DDTHH:MM:SSZ), got "${ts}"`);
  }
  const year = Number(match[1]);
  const month = Number(match[2]);
  const day = Number(match[3]);
  const isLeap = (year % 4 === 0 && year % 100 !== 0) || year % 400 === 0;
  const daysInMonth = [31, isLeap ? 29 : 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31];
  if (day > daysInMonth[month - 1]) {
    throw new Error(`issuedAt has invalid calendar date: "${trimmed}"`);
  }
  return trimmed;
}

/**
 * Validates strict http(s) URL aligned with WHATWG URL parser + strict IPv4/host guards.
 * Preserves the trimmed raw spelling per AegisSeal v1 canonicalization contract.
 * @param {string} rawUrl
 * @returns {string}
 */
export function validateHttpUrl(rawUrl) {
  const cleaned = validateSafeText(rawUrl, 'source.url', { maxBytes: MAX_URL_BYTES, allowNewlines: false });
  if (/\s/.test(cleaned)) {
    throw new Error('source.url must not contain whitespace');
  }
  let parsed;
  try {
    parsed = new URL(cleaned);
  } catch {
    throw new Error(`source.url is not a valid URL: "${cleaned}"`);
  }
  if (parsed.protocol !== 'https:' && parsed.protocol !== 'http:') {
    throw new Error(`source.url must use http or https scheme, got "${parsed.protocol}"`);
  }
  if (parsed.username !== '' || parsed.password !== '') {
    throw new Error('source.url must not contain embedded userinfo credentials');
  }
  const host = parsed.hostname;
  if (!host || host.length === 0) {
    throw new Error('source.url must have a non-empty hostname');
  }

  const afterScheme = cleaned.slice(cleaned.indexOf('://') + 3);
  const rawAuthority = afterScheme.split(/[/?#]/)[0];
  const rawHost = rawAuthority.startsWith('[')
    ? rawAuthority.slice(0, rawAuthority.indexOf(']') + 1)
    : rawAuthority.split(':')[0];

  if (!rawHost || rawHost.endsWith('.') || rawHost.startsWith('.')) {
    throw new Error(`source.url has malformed host: "${rawHost}"`);
  }

  const labels = rawHost.split('.');
  const lastLabel = labels[labels.length - 1];
  const looksNumericLast = /^(0x[0-9a-f]+|[0-9]+)$/i.test(lastLabel);
  if (looksNumericLast) {
    if (labels.length !== 4) {
      throw new Error(`source.url numeric host must be canonical 4-octet IPv4: "${rawHost}"`);
    }
    const octets = labels.map((part) => {
      if (!/^(0|[1-9][0-9]{0,2})$/.test(part)) {
        throw new Error(`source.url IPv4 octet invalid or has leading zero: "${rawHost}"`);
      }
      const num = Number(part);
      if (num < 0 || num > 255) {
        throw new Error(`source.url IPv4 octet out of range: "${rawHost}"`);
      }
      return num;
    });
    if (octets.every((n) => n === 0)) {
      throw new Error('source.url must not use unspecified 0.0.0.0 host');
    }
  } else if (!rawHost.startsWith('[')) {
    for (const label of labels) {
      if (label.length === 0 || label.length > 63 || !/^[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?$/.test(label)) {
        throw new Error(`source.url contains invalid DNS label "${label}"`);
      }
    }
  }
  return cleaned;
}

/**
 * Validates and normalizes an array of 1..8 evidence sources.
 * @param {Array<{ title: string, url: string }>} sources
 * @returns {Array<{ title: string, url: string }>}
 */
export function normalizeSources(sources) {
  if (!Array.isArray(sources)) {
    throw new Error('sources must be an array');
  }
  if (sources.length < MIN_SOURCES || sources.length > MAX_SOURCES) {
    throw new Error(`sources must contain between ${MIN_SOURCES} and ${MAX_SOURCES} entries`);
  }
  return sources.map((src, idx) => {
    if (!src || typeof src !== 'object') {
      throw new Error(`sources[${idx}] must be an object`);
    }
    const title = validateSafeText(src.title, `sources[${idx}].title`, {
      maxBytes: MAX_TITLE_BYTES,
      allowNewlines: true
    });
    const url = validateHttpUrl(src.url);
    return { title, url };
  });
}

/**
 * Lossless length-prefixed UTF-8 byte encoding for 1..8 sources (handles embedded \t, \n, |).
 */
export function encodeSourcesSpec(sources) {
  const clean = normalizeSources(sources);
  const parts = [`${SOURCES_SPEC_PREFIX}|${clean.length}`];
  for (const s of clean) {
    const tBytes = Buffer.byteLength(s.title, 'utf8');
    const uBytes = Buffer.byteLength(s.url, 'utf8');
    parts.push(`|${tBytes}:${s.title}|${uBytes}:${s.url}`);
  }
  return parts.join('');
}

/**
 * Decodes lossless aegis-sources-v1 length-prefixed specification back into normalized sources.
 */
export function parseSourcesSpec(spec) {
  if (typeof spec !== 'string' || !spec.startsWith(`${SOURCES_SPEC_PREFIX}|`)) {
    throw new Error(`Invalid sources spec prefix (expected ${SOURCES_SPEC_PREFIX}|)`);
  }
  const buf = Buffer.from(spec, 'utf8');
  let cursor = Buffer.byteLength(`${SOURCES_SPEC_PREFIX}|`, 'utf8');

  const readTokenUntil = (delimByte) => {
    const idx = buf.indexOf(delimByte, cursor);
    if (idx === -1) {
      throw new Error('Malformed sources spec: unexpected end of buffer');
    }
    const str = buf.subarray(cursor, idx).toString('utf8');
    cursor = idx + 1;
    return str;
  };

  const countStr = readTokenUntil(0x7c);
  if (!/^[1-8]$/.test(countStr)) {
    throw new Error(`Invalid sources count in spec: "${countStr}"`);
  }
  const count = Number(countStr);
  const result = [];

  for (let i = 0; i < count; i += 1) {
    const tLenStr = readTokenUntil(0x3a);
    if (!/^[0-9]+$/.test(tLenStr)) {
      throw new Error(`Invalid title byte length in sources spec: "${tLenStr}"`);
    }
    const tLen = Number(tLenStr);
    if (cursor + tLen >= buf.length || buf[cursor + tLen] !== 0x7c) {
      throw new Error('Malformed sources spec: title length mismatch');
    }
    const title = buf.subarray(cursor, cursor + tLen).toString('utf8');
    cursor += tLen + 1;

    const uLenStr = readTokenUntil(0x3a);
    if (!/^[0-9]+$/.test(uLenStr)) {
      throw new Error(`Invalid url byte length in sources spec: "${uLenStr}"`);
    }
    const uLen = Number(uLenStr);
    if (cursor + uLen > buf.length) {
      throw new Error('Malformed sources spec: url length exceeds buffer');
    }
    const url = buf.subarray(cursor, cursor + uLen).toString('utf8');
    cursor += uLen;
    if (i < count - 1) {
      if (buf[cursor] !== 0x7c) {
        throw new Error('Malformed sources spec: missing record delimiter');
      }
      cursor += 1;
    }
    result.push({ title, url });
  }

  if (cursor !== buf.length) {
    throw new Error('Malformed sources spec: trailing unexpected bytes');
  }
  return normalizeSources(result);
}

/**
 * Validates and normalizes an evidence envelope before canonical serialization.
 * Note: issueKey is the issue key at sealing time (immutable part of sealed payload).
 */
export function normalizeEvidenceEnvelope(input) {
  if (!input || typeof input !== 'object') {
    throw new Error('Evidence envelope must be an object');
  }
  const issueKey = normalizeIssueKey(input.issueKey);
  const controlPillar = String(input.controlPillar ?? '').trim().toUpperCase();
  if (!CONTROL_PILLARS.includes(controlPillar)) {
    throw new Error(`Invalid controlPillar: "${input.controlPillar}"`);
  }
  const verdict = String(input.verdict ?? '').trim().toUpperCase();
  if (!EVIDENCE_VERDICTS.includes(verdict)) {
    throw new Error(`Invalid verdict: "${input.verdict}"`);
  }
  const confidenceBps = Number(input.confidenceBps);
  if (!Number.isInteger(confidenceBps) || confidenceBps < 5000 || confidenceBps > 10000) {
    throw new Error(`confidenceBps must be an integer between 5000 and 10000, got ${input.confidenceBps}`);
  }
  const claim = validateSafeText(input.claim, 'claim', {
    maxBytes: MAX_CLAIM_BYTES,
    allowNewlines: true
  });
  const issuedAt = validateIsoUtcTimestamp(input.issuedAt);
  const sources = normalizeSources(input.sources);

  return {
    issueKey,
    controlPillar,
    verdict,
    confidenceBps,
    claim,
    issuedAt,
    sources
  };
}

function lenField(name, value) {
  const bytes = Buffer.byteLength(value, 'utf8');
  return `${name}=${bytes}:${value}`;
}

/**
 * Serializes a normalized evidence envelope into unambiguous length-prefixed canonical bytes
 * and computes its SHA-256 content seal.
 */
export function computeEvidenceSeal(rawEnvelope) {
  const envelope = normalizeEvidenceEnvelope(rawEnvelope);
  const lines = [
    `domain=${SEAL_DOMAIN}`,
    lenField('issue_key', envelope.issueKey),
    lenField('control_pillar', envelope.controlPillar),
    lenField('verdict', envelope.verdict),
    `confidence_bps=${envelope.confidenceBps}`,
    lenField('claim', envelope.claim),
    lenField('issued_at', envelope.issuedAt),
    `source_count=${envelope.sources.length}`
  ];

  envelope.sources.forEach((src, i) => {
    lines.push(lenField(`source.${i}.title`, src.title));
    lines.push(lenField(`source.${i}.url`, src.url));
  });

  const canonicalText = `${lines.join('\n')}\n`;
  const canonicalBuf = Buffer.from(canonicalText, 'utf8');
  const seal = createHash('sha256').update(canonicalBuf).digest('hex');

  return {
    envelope,
    canonicalText,
    canonicalBytesLen: canonicalBuf.length,
    seal
  };
}

export function assertHex64(seal, label = 'seal') {
  if (typeof seal !== 'string' || !HEX64_RE.test(seal)) {
    throw new Error(`${label} must be 64-char lowercase hex`);
  }
  return seal;
}

export function verifyEvidenceSeal(rawEnvelope, expectedSeal) {
  const normalizedExpected = assertHex64(String(expectedSeal ?? '').trim().toLowerCase(), 'expectedSeal');
  const { seal: computedSeal, canonicalText, canonicalBytesLen } = computeEvidenceSeal(rawEnvelope);
  const match = computedSeal === normalizedExpected;
  return {
    match,
    status: match ? 'SEAL_MATCH' : 'REJECTED:SEAL_MISMATCH',
    expectedSeal: normalizedExpected,
    computedSeal,
    canonicalBytesLen,
    canonicalText
  };
}

/**
 * Computes deterministic SHA-256 digest over arbitrary UTF-8 string (e.g., operationId / governance digest).
 * @param {string} text
 * @returns {string}
 */
export function sha256Hex(text) {
  return createHash('sha256').update(String(text), 'utf8').digest('hex');
}

export function nowIsoUtc(date = new Date()) {
  return date.toISOString().replace(/\.\d{3}Z$/, 'Z');
}
