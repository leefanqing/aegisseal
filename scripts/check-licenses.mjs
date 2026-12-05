/**
 * Strict Fail-Closed SPDX 2.3.1 & Multi-File License-Text Compliance Gate (M1.2)
 *
 * Enforces Atlassian Codegeist 2026 zero-copyleft policy:
 *   1. Reconciles package-lock.json 1:1 against physical node_modules (unless --allow-no-lockfile is explicitly passed).
 *   2. Validates COMPLETE SPDX 2.3.1 syntax tree + approved WITH exception allowlist BEFORE branch selection
 *      (never short-circuits malformed OR expressions or unregistered WITH exceptions).
 *   3. Inspects ALL package-root legal files (LICENSE*, LICENCE*, COPYING*, NOTICE*, OFL*, UNLICENSE*,
 *      including component files like LICENSE-component); flags any unresolved additional legal file or OFL
 *      for manual review instead of picking one permissive file.
 *   4. Recognizes genuine dual-license choice texts (e.g. MIT OR GPL) and explicit SPDX-License-Identifier headers,
 *      while strictly distinguishing Atlassian Developer Terms governance from casual mentions.
 *   5. FAILS CLOSED (exit 1) on any forbidden copyleft, missing/unknown license, unresolved sibling legal file,
 *      or lockfile/disk mismatch.
 */

import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

export const ALLOWED_PERMISSIVE_SPDX = new Set([
  'MIT',
  'MIT-0',
  'ISC',
  'APACHE-2.0',
  'APACHE 2.0',
  'BSD-1-CLAUSE',
  'BSD-2-CLAUSE',
  'BSD-3-CLAUSE',
  'BSD-3-CLAUSE-CLEAR',
  'BSD',
  '0BSD',
  'BLUEOAK-1.0.0',
  'CC0-1.0',
  'CC-BY-4.0',
  'CC-BY-3.0',
  'UNLICENSE',
  'WTFPL',
  'ZLIB',
  'PYTHON-2.0',
  'PSF-2.0',
  'ARTISTIC-2.0',
  'AFL-2.1',
  'BSL-1.0',
  'JSON',
  'UPL-1.0',
  'X11',
  'POSTGRESQL',
  'NCSA',
  'RSA-MD'
]);

export const ALLOWED_SPDX_EXCEPTIONS = new Set([
  'LLVM-EXCEPTION',
  'APACHE-2.0-EXCEPTION',
  'AUTOCONF-EXCEPTION-2.0',
  'BISON-EXCEPTION-2.2',
  'CLASSPATH-EXCEPTION-2.0',
  'FONT-EXCEPTION-2.0',
  'LIBTOOL-EXCEPTION',
  'LINUX-SYSCALL-NOTE',
  'MIT-ENNA',
  'MIT-FEH',
  'SWIFT-EXCEPTION',
  'UNIVERSAL-FOSS-EXCEPTION-1.0',
  'WXWINDOWS-EXCEPTION-3.1'
]);

const FORBIDDEN_SPDX_PATTERNS = [
  /^GPL($|[-+.\s0-9])/i,
  /^AGPL($|[-+.\s0-9])/i,
  /^LGPL($|[-+.\s0-9])/i,
  /^SSPL($|[-+.\s0-9])/i,
  /^MPL($|[-+.\s0-9])/i,
  /^EPL($|[-+.\s0-9])/i,
  /^CPAL($|[-+.\s0-9])/i,
  /^EUPL($|[-+.\s0-9])/i,
  /^CDDL($|[-+.\s0-9])/i,
  /^OSL($|[-+.\s0-9])/i,
  /^CC-BY-SA($|[-+.\s0-9])/i,
  /^BUSL($|[-+.\s0-9])/i,
  /^ELASTIC-2\.0/i,
  /^COMMONS-CLAUSE/i,
  /^SLEEPYCAT/i,
  /^APSL($|[-+.\s0-9])/i,
  /^RPL($|[-+.\s0-9])/i,
  /^QPL($|[-+.\s0-9])/i,
  /^CECILL/i,
  /^CPL($|[-+.\s0-9])/i,
  /^IPL($|[-+.\s0-9])/i
];

// Matches LICENSE, LICENSE.md, LICENSE-component, COPYING, NOTICE, OFL.txt, UNLICENSE, etc.
const LEGAL_FILE_RE = /^(licen[cs]e|copying|notice|unlicense|ofl)([._-].+)?$/i;
const NOTICE_ONLY_NAME_RE = /^notice([._-].+)?$/i;
const SPDX_ID_TOKEN_RE = /^[A-Za-z0-9.+-]+$/;

function tokenizeSpdx(expr) {
  const tokens = [];
  let i = 0;
  while (i < expr.length) {
    const ch = expr[i];
    if (/\s/.test(ch)) {
      i += 1;
      continue;
    }
    if (ch === '(' || ch === ')') {
      tokens.push({ type: ch, value: ch });
      i += 1;
      continue;
    }
    let j = i;
    while (j < expr.length && !/[\s()]/.test(expr[j])) {
      j += 1;
    }
    const word = expr.slice(i, j);
    if (word === 'AND' || word === 'OR' || word === 'WITH') {
      tokens.push({ type: word, value: word });
    } else if (word.toUpperCase() === 'AND' || word.toUpperCase() === 'OR' || word.toUpperCase() === 'WITH') {
      // Lowercase/mixed-case operator is invalid in strict SPDX 2.3.1
      tokens.push({ type: 'INVALID', value: word });
    } else if (!SPDX_ID_TOKEN_RE.test(word)) {
      tokens.push({ type: 'INVALID', value: word });
    } else {
      tokens.push({ type: 'ID', value: word });
    }
    i = j;
  }
  return tokens;
}

function classifySingleLicenseId(rawId) {
  const cleaned = String(rawId || '').trim();
  if (!cleaned) return { status: 'UNKNOWN', id: '' };
  if (/^OFL($|[-.\s0-9])/i.test(cleaned)) {
    return { status: 'UNKNOWN', id: cleaned, reason: 'SIL Open Font License requires manual asset review' };
  }
  if (FORBIDDEN_SPDX_PATTERNS.some((re) => re.test(cleaned))) {
    return { status: 'FORBIDDEN_COPYLEFT', id: cleaned };
  }
  const upper = cleaned.toUpperCase();
  if (ALLOWED_PERMISSIVE_SPDX.has(upper)) {
    return { status: 'PERMISSIVE', id: cleaned };
  }
  return { status: 'UNKNOWN', id: cleaned };
}

/**
 * Two-phase SPDX 2.3.1 parser & evaluator:
 *   Phase 1: Parse and validate the COMPLETE grammar AST (rejects incomplete OR/AND/WITH,
 *            empty parens, unmatched parens, trailing tokens, or invalid tokens BEFORE evaluation).
 *   Phase 2: Evaluate AST with strict exception allowlist and exact AND/OR semantics.
 */
export function evaluateSpdxExpression(rawExpr) {
  const trimmed = String(rawExpr || '').trim();
  if (!trimmed) return { status: 'MISSING', details: 'Empty license expression' };

  const seeMatch = /^SEE\s+LICENSE\s+IN\s+(.+)$/i.exec(trimmed);
  if (seeMatch) {
    return { status: 'SEE_FILE', fileRef: seeMatch[1].trim(), details: trimmed };
  }

  // Legacy informal permissive string like "Apache 2.0"
  if (trimmed.toUpperCase() === 'APACHE 2.0') {
    return { status: 'PERMISSIVE', elected: 'Apache-2.0', details: trimmed };
  }

  const tokens = tokenizeSpdx(trimmed);
  if (tokens.length === 0) {
    return { status: 'UNKNOWN', details: 'Empty SPDX token stream' };
  }
  for (const t of tokens) {
    if (t.type === 'INVALID') {
      return { status: 'UNKNOWN', details: `Invalid SPDX token "${t.value}"` };
    }
  }

  let pos = 0;

  function parsePrimaryAst() {
    const tok = tokens[pos];
    if (!tok) return { ok: false, error: 'Unexpected end of SPDX expression' };
    if (tok.type === '(') {
      pos += 1;
      if (tokens[pos]?.type === ')') {
        return { ok: false, error: 'Empty parentheses in SPDX expression' };
      }
      const inner = parseOrAst();
      if (!inner.ok) return inner;
      if (tokens[pos]?.type !== ')') {
        return { ok: false, error: 'Unmatched opening parenthesis in SPDX expression' };
      }
      pos += 1;
      return inner;
    }
    if (tok.type === 'ID') {
      pos += 1;
      const baseId = tok.value;
      if (tokens[pos]?.type === 'WITH') {
        pos += 1;
        const exc = tokens[pos];
        if (!exc || exc.type !== 'ID') {
          return { ok: false, error: 'Missing valid exception identifier after WITH' };
        }
        pos += 1;
        return { ok: true, node: { kind: 'LEAF', id: baseId, exception: exc.value } };
      }
      return { ok: true, node: { kind: 'LEAF', id: baseId, exception: null } };
    }
    return { ok: false, error: `Unexpected SPDX token "${tok.value}"` };
  }

  function parseAndAst() {
    const first = parsePrimaryAst();
    if (!first.ok) return first;
    let node = first.node;
    while (tokens[pos]?.type === 'AND') {
      pos += 1;
      const right = parsePrimaryAst();
      if (!right.ok) return right;
      node = { kind: 'AND', left: node, right: right.node };
    }
    return { ok: true, node };
  }

  function parseOrAst() {
    const first = parseAndAst();
    if (!first.ok) return first;
    let node = first.node;
    while (tokens[pos]?.type === 'OR') {
      pos += 1;
      const right = parseAndAst();
      if (!right.ok) return right;
      node = { kind: 'OR', left: node, right: right.node };
    }
    return { ok: true, node };
  }

  const parsed = parseOrAst();
  if (!parsed.ok) {
    return { status: 'UNKNOWN', details: `Malformed SPDX expression "${trimmed}": ${parsed.error}` };
  }
  if (pos !== tokens.length) {
    return {
      status: 'UNKNOWN',
      details: `Malformed SPDX expression "${trimmed}": unexpected trailing token "${tokens[pos].value}"`
    };
  }

  function evalAst(node) {
    if (node.kind === 'LEAF') {
      const base = classifySingleLicenseId(node.id);
      if (node.exception) {
        const excUpper = node.exception.toUpperCase();
        if (!ALLOWED_SPDX_EXCEPTIONS.has(excUpper)) {
          return {
            status: base.status === 'FORBIDDEN_COPYLEFT' ? 'FORBIDDEN_COPYLEFT' : 'UNKNOWN',
            details: `${node.id} WITH ${node.exception} (unregistered SPDX exception)`
          };
        }
        return {
          status: base.status,
          elected: base.status === 'PERMISSIVE' ? `${node.id} WITH ${node.exception}` : null,
          details: `${node.id} WITH ${node.exception}`
        };
      }
      return {
        status: base.status,
        elected: base.status === 'PERMISSIVE' ? node.id : null,
        details: base.reason ? `${node.id} (${base.reason})` : node.id
      };
    }

    const left = evalAst(node.left);
    const right = evalAst(node.right);

    if (node.kind === 'AND') {
      if (left.status === 'FORBIDDEN_COPYLEFT' || right.status === 'FORBIDDEN_COPYLEFT') {
        return { status: 'FORBIDDEN_COPYLEFT', details: `${left.details} AND ${right.details}` };
      }
      if (left.status === 'PERMISSIVE' && right.status === 'PERMISSIVE') {
        return {
          status: 'PERMISSIVE',
          elected: `${left.elected} AND ${right.elected}`,
          details: `${left.details} AND ${right.details}`
        };
      }
      return { status: 'UNKNOWN', details: `${left.details} AND ${right.details}` };
    }

    // OR: both branches are already syntactically validated! Elect permissive branch if either is permissive.
    if (left.status === 'PERMISSIVE') {
      return {
        status: 'PERMISSIVE',
        elected: left.elected,
        details: `${left.details} OR ${right.details} (elected ${left.elected})`
      };
    }
    if (right.status === 'PERMISSIVE') {
      return {
        status: 'PERMISSIVE',
        elected: right.elected,
        details: `${left.details} OR ${right.details} (elected ${right.elected})`
      };
    }
    if (left.status === 'FORBIDDEN_COPYLEFT' || right.status === 'FORBIDDEN_COPYLEFT') {
      return { status: 'FORBIDDEN_COPYLEFT', details: `${left.details} OR ${right.details}` };
    }
    return { status: 'UNKNOWN', details: `${left.details} OR ${right.details}` };
  }

  return evalAst(parsed.node);
}

/**
 * Inspects a legal file's text carefully:
 * - Supports explicit SPDX-License-Identifier headers (e.g., ISC, MIT, Apache-2.0)
 * - Supports genuine dual-license choice texts (e.g., "dual-licensed under MIT or GPL")
 * - Flags SIL Open Font License (OFL) and custom/unknown licenses for manual review
 * - Distinguishes genuine Atlassian Developer Terms governance from casual mentions
 */
export function classifyLicenseFileText(text, { fileName = 'LICENSE', referencedBySeeLicense = false } = {}) {
  const fullText = String(text || '');
  const trimmed = fullText.trim();
  const sample = trimmed.slice(0, 20000);
  const head = trimmed.slice(0, 1600);

  if (!trimmed) {
    return { status: 'UNKNOWN', detected: 'Empty license file' };
  }

  // 1. Detect SIL Open Font License anywhere in legal file -> requires manual review
  if (/SIL\s+OPEN\s+FONT\s+LICENSE|OFL-1\.[01]/i.test(sample)) {
    return { status: 'UNKNOWN', detected: 'SIL Open Font License (OFL) requires manual review' };
  }

  // 2. Explicit SPDX-License-Identifier headers (evaluate ALL of them strictly)
  const spdxMatches = [...sample.matchAll(/SPDX-License-Identifier:\s*([^\r\n]+)/gi)].map((m) =>
    m[1].trim().replace(/\*\/$/, '').trim()
  );
  if (spdxMatches.length > 0) {
    const evals = spdxMatches.map((expr) => ({ expr, res: evaluateSpdxExpression(expr) }));
    const copyleft = evals.find((e) => e.res.status === 'FORBIDDEN_COPYLEFT');
    if (copyleft) {
      return { status: 'FORBIDDEN_COPYLEFT', detected: `SPDX-License-Identifier: ${copyleft.expr}` };
    }
    const unknown = evals.find((e) => e.res.status !== 'PERMISSIVE');
    if (unknown) {
      return { status: 'UNKNOWN', detected: `SPDX-License-Identifier: ${unknown.expr} (${unknown.res.details})` };
    }
    return {
      status: 'PERMISSIVE',
      detected: `SPDX-License-Identifier: ${evals.map((e) => e.res.elected || e.expr).join(' & ')}`
    };
  }

  // 3. Genuine dual-license choice detection (e.g. "dual licensed under the MIT and GPL" or "either the MIT License or GPL")
  const hasDualChoiceWording =
    /\bdual[-\s]?licen[cs]ed\b/i.test(head) ||
    /\beither\s+(?:the\s+)?(?:MIT|Apache|BSD|ISC)[\s\S]{0,80}\bor\b[\s\S]{0,80}\b(?:GPL|GNU|LGPL|MPL)\b/i.test(head) ||
    /\beither\s+(?:the\s+)?(?:GPL|GNU|LGPL|MPL)[\s\S]{0,80}\bor\b[\s\S]{0,80}\b(?:MIT|Apache|BSD|ISC)\b/i.test(head) ||
    /\b(?:MIT|Apache[-\s]2\.0|BSD|ISC)\s+or\s+(?:GPL|GNU\s+General\s+Public\s+License)/i.test(head) ||
    /\b(?:at\s+your\s+option|choose\s+either|under\s+either\s+license)\b/i.test(head);

  const hasPermissiveText =
    /Permission\s+is\s+hereby\s+granted,\s+free\s+of\s+charge/i.test(sample) ||
    /\bThe\s+MIT\s+License\b/i.test(head) ||
    /\bMIT\s+License\b/i.test(head) ||
    /Apache\s+License[\s\S]{0,80}Version\s+2\.0/i.test(sample) ||
    /Permission\s+to\s+use,\s+copy,\s+modify,\s+and\/or\s+distribute\s+this\s+software/i.test(sample) ||
    /Redistribution\s+and\s+use(?:\s+of\s+this\s+software)?\s+in\s+source\s+and\s+binary\s+forms/i.test(sample);

  if (hasDualChoiceWording && hasPermissiveText) {
    return { status: 'PERMISSIVE', detected: 'Dual-licensed (permissive branch elected)' };
  }

  // 4. Primary copyleft headers (strictly reject unless PSF-2.0 historical GPL compatibility table)
  const primaryCopyleftHeaderPatterns = [
    /GNU\s+GENERAL\s+PUBLIC\s+LICENSE/i,
    /GNU\s+LESSER\s+GENERAL\s+PUBLIC\s+LICENSE/i,
    /GNU\s+AFFERO\s+GENERAL\s+PUBLIC\s+LICENSE/i,
    /MOZILLA\s+PUBLIC\s+LICENSE/i,
    /ECLIPSE\s+PUBLIC\s+LICENSE/i,
    /SERVER\s+SIDE\s+PUBLIC\s+LICENSE/i,
    /COMMON\s+DEVELOPMENT\s+AND\s+DISTRIBUTION\s+LICENSE/i,
    /EUROPEAN\s+UNION\s+PUBLIC\s+LICENCE/i,
    /OPEN\s+SOFTWARE\s+LICENSE\s+V/i,
    /BUSINESS\s+SOURCE\s+LICENSE/i,
    /CREATIVE\s+COMMONS\s+ATTRIBUTION-SHAREALIKE/i
  ];

  // PSF-2.0 files (e.g. argparse@2.0.1) often lead with Python license history before PSF header at offset ~2.8k
  const isPsfLicense =
    /PYTHON\s+SOFTWARE\s+FOUNDATION\s+LICENSE\s+VERSION\s+2/i.test(sample) ||
    /PYTHON\s+SOFTWARE\s+FOUNDATION\s+LICENSE/i.test(head);
  if (!isPsfLicense) {
    for (const re of primaryCopyleftHeaderPatterns) {
      if (re.test(sample)) {
        return { status: 'FORBIDDEN_COPYLEFT', detected: re.source };
      }
    }
  }

  // 5. Strict Atlassian Developer Terms check (must explicitly govern THIS software/package/SDK;
  //    never auto-approve short files or notices saying Atlassian Terms apply to another product!)
  const hasAtlassianTermsUrlOrName =
    /Atlassian\s+Developer\s+Terms/i.test(sample) ||
    /developer\.atlassian\.com\/platform\/marketplace\/atlassian-developer-terms/i.test(sample);
  const hasConflictingScope =
    /applies?\s+(?:only\s+)?to\s+(?:another|other|separate|external)\s+(?:product|software|package|service)/i.test(
      sample
    ) ||
    /\binternal\s+(?:proprietary\s+)?licen[cs]e\b/i.test(sample) ||
    /\bnot\s+(?:governed|licensed)\s+(?:by|under)\s+(?:the\s+)?atlassian\s+developer\s+terms\b/i.test(sample);
  const hasAtlassianGovernanceDirective =
    /(?:permission\s+is\s+hereby\s+granted\s+to\s+use\s+this\s+(?:software|package|sdk|product)\s+in\s+accordance\s+with[\s\S]{0,100}atlassian\s+developer\s+terms|(?:use\s+of\s+this\s+(?:software|package|sdk|product|code)|this\s+(?:software|package|sdk|product|code)\s+is)[\s\S]{0,120}(?:governed\s+by|subject\s+to|licensed\s+under)[\s\S]{0,50}atlassian\s+developer\s+terms)/i.test(
      sample
    ) ||
    (referencedBySeeLicense &&
      /^(?:copyright[^\r\n]*\r?\n)?\s*use\s+is\s+(?:governed\s+by|subject\s+to|licensed\s+under)\s+(?:the\s+)?atlassian\s+developer\s+terms\.?\s*$/i.test(
        trimmed
      ));

  if (hasAtlassianTermsUrlOrName && hasAtlassianGovernanceDirective && !hasConflictingScope) {
    return { status: 'ATLASSIAN_TERMS', detected: 'Atlassian Developer Terms (governing license)' };
  }

  // 6. Standard permissive license texts
  if (
    /Apache\s+License[\s\S]{0,80}Version\s+2\.0/i.test(head) ||
    /http:\/\/www\.apache\.org\/licenses\/LICENSE-2\.0/i.test(sample)
  ) {
    return { status: 'PERMISSIVE', detected: 'Apache-2.0 (license text)' };
  }
  if (/Permission\s+is\s+hereby\s+granted,\s+free\s+of\s+charge/i.test(sample) || /\bThe\s+MIT\s+License\b/i.test(head)) {
    return { status: 'PERMISSIVE', detected: 'MIT (license text)' };
  }
  if (
    /Permission\s+to\s+use,\s+copy,\s+modify,\s+and\/or\s+distribute\s+this\s+software/i.test(sample) ||
    /\bISC\s+License\b/i.test(head)
  ) {
    return { status: 'PERMISSIVE', detected: 'ISC (license text)' };
  }
  if (/Redistribution\s+and\s+use(?:\s+of\s+this\s+software)?\s+in\s+source\s+and\s+binary\s+forms/i.test(sample)) {
    return { status: 'PERMISSIVE', detected: 'BSD (license text)' };
  }
  if (/Blue\s+Oak\s+Model\s+License/i.test(head)) {
    return { status: 'PERMISSIVE', detected: 'BlueOak-1.0.0 (license text)' };
  }
  if (isPsfLicense) {
    return { status: 'PERMISSIVE', detected: 'PSF-2.0 (license text)' };
  }
  if (
    /CC0\s+1\.0\s+Universal/i.test(head) ||
    /This\s+is\s+free\s+and\s+unencumbered\s+software\s+released\s+into\s+the\s+public\s+domain/i.test(sample)
  ) {
    return { status: 'PERMISSIVE', detected: 'CC0/Unlicense (license text)' };
  }

  // 7. Benign NOTICE files containing only copyright attributions (no license terms / no copyleft / no OFL)
  if (
    NOTICE_ONLY_NAME_RE.test(fileName) &&
    !/\blicen[cs]e\s+(?:under|terms|restrictions|grant)\b/i.test(sample) &&
    /copyright|includes\s+software\s+developed|apache\s+software\s+foundation/i.test(sample)
  ) {
    return { status: 'NOTICE_ONLY', detected: 'Attribution notice only' };
  }

  return { status: 'UNKNOWN', detected: `Unrecognized legal text in ${fileName}` };
}

function findPackageLegalFiles(pkgDir) {
  if (!fs.existsSync(pkgDir)) return [];
  return fs
    .readdirSync(pkgDir, { withFileTypes: true })
    .filter((entry) => entry.isFile() && LEGAL_FILE_RE.test(entry.name))
    .map((entry) => path.join(pkgDir, entry.name))
    .sort();
}

function extractRawLicenseField(pkgJson) {
  if (typeof pkgJson.license === 'string') return pkgJson.license.trim();
  if (pkgJson.license && typeof pkgJson.license === 'object' && typeof pkgJson.license.type === 'string') {
    return pkgJson.license.type.trim();
  }
  if (Array.isArray(pkgJson.licenses) && pkgJson.licenses.length > 0) {
    const types = pkgJson.licenses
      .map((item) => (typeof item === 'string' ? item.trim() : String(item?.type || '').trim()))
      .filter(Boolean);
    if (types.length > 0) {
      return types.length === 1 ? types[0] : `(${types.join(' OR ')})`;
    }
  }
  return '';
}

function walkInstalledPackages(nodeModulesDir, rootDir, outMap) {
  if (!fs.existsSync(nodeModulesDir)) return;
  const entries = fs.readdirSync(nodeModulesDir, { withFileTypes: true });
  for (const entry of entries) {
    if (!entry.isDirectory() || entry.name === '.bin' || entry.name === '.cache') continue;
    const full = path.join(nodeModulesDir, entry.name);
    if (entry.name.startsWith('@')) {
      const scoped = fs.readdirSync(full, { withFileTypes: true });
      for (const s of scoped) {
        if (!s.isDirectory()) continue;
        const pkgDir = path.join(full, s.name);
        const pkgFile = path.join(pkgDir, 'package.json');
        if (fs.existsSync(pkgFile)) {
          const rel = path.relative(rootDir, pkgDir).replace(/\\/g, '/');
          outMap.set(rel, pkgDir);
        }
        walkInstalledPackages(path.join(pkgDir, 'node_modules'), rootDir, outMap);
      }
    } else {
      const pkgFile = path.join(full, 'package.json');
      if (fs.existsSync(pkgFile)) {
        const rel = path.relative(rootDir, full).replace(/\\/g, '/');
        outMap.set(rel, full);
      }
      walkInstalledPackages(path.join(full, 'node_modules'), rootDir, outMap);
    }
  }
}

function auditSinglePackageDir(pkgDir, relPath) {
  const pkgJsonPath = path.join(pkgDir, 'package.json');
  const pkg = JSON.parse(fs.readFileSync(pkgJsonPath, 'utf8'));
  const name = pkg.name || relPath;
  const version = pkg.version || 'unknown';
  const rawField = extractRawLicenseField(pkg);
  const legalFiles = findPackageLegalFiles(pkgDir);

  // Inspect ALL legal files in package root so sibling component licenses / OFL / copyleft are NEVER missed!
  const fileAudits = legalFiles.map((lf) => {
    const base = path.basename(lf);
    const res = classifyLicenseFileText(fs.readFileSync(lf, 'utf8'), {
      fileName: base,
      referencedBySeeLicense: false
    });
    return { path: lf, fileName: base, ...res };
  });

  // Check if any non-referenced legal file explicitly has copyleft or unknown/additional conditions
  const inspectSiblingLegalFiles = (excludeAbsPath = null) => {
    const relevant = fileAudits.filter((fa) => !excludeAbsPath || path.resolve(fa.path) !== path.resolve(excludeAbsPath));
    const copyleftFile = relevant.find((fa) => fa.status === 'FORBIDDEN_COPYLEFT');
    if (copyleftFile) {
      return {
        status: 'FORBIDDEN_COPYLEFT',
        reason: `${copyleftFile.fileName} contains copyleft terms (${copyleftFile.detected})`
      };
    }
    const unknownFile = relevant.find((fa) => fa.status === 'UNKNOWN');
    if (unknownFile) {
      return {
        status: 'MISSING_OR_UNKNOWN',
        reason: `Additional legal file ${unknownFile.fileName} requires manual review (${unknownFile.detected})`
      };
    }
    return null;
  };

  let status = 'MISSING_OR_UNKNOWN';
  let reason = '';

  if (rawField) {
    const evalRes = evaluateSpdxExpression(rawField);
    if (evalRes.status === 'SEE_FILE') {
      const targetPath = path.resolve(pkgDir, evalRes.fileRef);
      if (!targetPath.startsWith(path.resolve(pkgDir)) || !fs.existsSync(targetPath)) {
        status = 'MISSING_OR_UNKNOWN';
        reason = `Referenced license file not found: ${evalRes.fileRef}`;
      } else {
        const fileRes = classifyLicenseFileText(fs.readFileSync(targetPath, 'utf8'), {
          fileName: path.basename(targetPath),
          referencedBySeeLicense: true
        });
        if (fileRes.status === 'FORBIDDEN_COPYLEFT') {
          status = 'FORBIDDEN_COPYLEFT';
          reason = `${rawField} -> ${fileRes.detected}`;
        } else if (fileRes.status === 'PERMISSIVE' || fileRes.status === 'ATLASSIAN_TERMS') {
          const siblingIssue = inspectSiblingLegalFiles(targetPath);
          if (siblingIssue) {
            status = siblingIssue.status;
            reason = siblingIssue.reason;
          } else {
            status = fileRes.status;
            reason = `${rawField} -> ${fileRes.detected}`;
          }
        } else {
          status = 'MISSING_OR_UNKNOWN';
          reason = `${rawField} -> ${fileRes.detected}`;
        }
      }
    } else if (evalRes.status === 'FORBIDDEN_COPYLEFT') {
      status = 'FORBIDDEN_COPYLEFT';
      reason = `Forbidden copyleft SPDX: ${rawField} (${evalRes.details})`;
    } else if (evalRes.status === 'PERMISSIVE') {
      const siblingIssue = inspectSiblingLegalFiles(null);
      if (siblingIssue) {
        status = siblingIssue.status;
        reason = `Metadata declared "${rawField}" but ${siblingIssue.reason}`;
      } else {
        status = 'PERMISSIVE';
        reason = evalRes.elected ? `${rawField} (elected ${evalRes.elected})` : rawField;
      }
    } else {
      status = 'MISSING_OR_UNKNOWN';
      reason = `Unapproved or malformed SPDX expression: "${rawField}" (${evalRes.details})`;
    }
  } else {
    // Missing package.json license field -> EVERY substantive legal file must pass!
    const substantive = fileAudits.filter((fa) => fa.status !== 'NOTICE_ONLY');
    if (substantive.length === 0) {
      status = 'MISSING_OR_UNKNOWN';
      reason = 'Missing package.json license field AND no package-level LICENSE/COPYING file (MANUAL_REVIEW_REQUIRED)';
    } else {
      const copyleftFile = substantive.find((fa) => fa.status === 'FORBIDDEN_COPYLEFT');
      const unknownFile = substantive.find((fa) => fa.status === 'UNKNOWN');
      if (copyleftFile) {
        status = 'FORBIDDEN_COPYLEFT';
        reason = `${copyleftFile.fileName}: ${copyleftFile.detected}`;
      } else if (unknownFile) {
        status = 'MISSING_OR_UNKNOWN';
        reason = `${unknownFile.fileName}: ${unknownFile.detected} (MANUAL_REVIEW_REQUIRED)`;
      } else {
        const hasAtlassian = substantive.some((fa) => fa.status === 'ATLASSIAN_TERMS');
        status = hasAtlassian ? 'ATLASSIAN_TERMS' : 'PERMISSIVE';
        reason = substantive.map((fa) => `${fa.fileName}:${fa.detected}`).join('; ');
      }
    }
  }

  return { relPath, name, version, rawField: rawField || null, status, reason };
}

/**
 * Audits root package.json + (when lockfile required or present) full reconciled node_modules tree.
 */
export function auditPackageTree(rootDir, { requireLockfile = true } = {}) {
  const absRoot = path.resolve(rootDir);
  const rootPkgPath = path.join(absRoot, 'package.json');
  if (!fs.existsSync(rootPkgPath)) {
    throw new Error(`package.json not found in ${absRoot}`);
  }

  const findings = {
    permissive: [],
    atlassianTerms: [],
    forbiddenCopyleft: [],
    missingOrUnknown: [],
    lockfileMismatches: []
  };

  const recordFinding = (entry) => {
    if (entry.status === 'PERMISSIVE') findings.permissive.push(entry);
    else if (entry.status === 'ATLASSIAN_TERMS') findings.atlassianTerms.push(entry);
    else if (entry.status === 'FORBIDDEN_COPYLEFT') findings.forbiddenCopyleft.push(entry);
    else findings.missingOrUnknown.push(entry);
  };

  recordFinding(auditSinglePackageDir(absRoot, '.'));

  const installedMap = new Map();
  walkInstalledPackages(path.join(absRoot, 'node_modules'), absRoot, installedMap);

  const lockPath = path.join(absRoot, 'package-lock.json');
  let lockEntryCount = 0;

  if (!fs.existsSync(lockPath)) {
    if (requireLockfile) {
      findings.lockfileMismatches.push({
        type: 'MISSING_LOCKFILE',
        message:
          'package-lock.json is required for release license verification (pass --allow-no-lockfile only for pre-install source checks).'
      });
    }
  } else {
    const lock = JSON.parse(fs.readFileSync(lockPath, 'utf8'));
    if (!lock.packages || typeof lock.packages !== 'object') {
      findings.lockfileMismatches.push({
        type: 'INVALID_LOCKFILE',
        message: 'package-lock.json must be lockfileVersion >= 2 with a packages map.'
      });
    } else {
      const lockKeys = Object.keys(lock.packages).filter((k) => k.startsWith('node_modules/'));
      lockEntryCount = lockKeys.length;
      const lockSet = new Set(lockKeys);

      for (const rel of lockKeys) {
        const meta = lock.packages[rel];
        const diskDir = installedMap.get(rel);
        if (!diskDir) {
          if (meta?.optional) continue;
          findings.lockfileMismatches.push({
            type: 'MISSING_ON_DISK',
            relPath: rel,
            expectedVersion: meta?.version || 'unknown',
            message: `Lockfile entry ${rel}@${meta?.version} is missing from node_modules.`
          });
          continue;
        }
        const diskPkg = JSON.parse(fs.readFileSync(path.join(diskDir, 'package.json'), 'utf8'));
        if (meta?.version && diskPkg.version !== meta.version) {
          findings.lockfileMismatches.push({
            type: 'VERSION_MISMATCH',
            relPath: rel,
            expectedVersion: meta.version,
            actualVersion: diskPkg.version,
            message: `Version mismatch at ${rel}: lockfile=${meta.version}, disk=${diskPkg.version}`
          });
        }
      }

      for (const rel of installedMap.keys()) {
        if (!lockSet.has(rel)) {
          findings.lockfileMismatches.push({
            type: 'UNTRACKED_ON_DISK',
            relPath: rel,
            message: `Installed package ${rel} is absent from package-lock.json.`
          });
        }
      }
    }
  }

  for (const [rel, pkgDir] of [...installedMap.entries()].sort((a, b) => (a[0] < b[0] ? -1 : 1))) {
    recordFinding(auditSinglePackageDir(pkgDir, rel));
  }

  const passed =
    findings.forbiddenCopyleft.length === 0 &&
    findings.missingOrUnknown.length === 0 &&
    findings.lockfileMismatches.length === 0;

  return {
    passed,
    scannedCount: 1 + installedMap.size,
    installedCount: installedMap.size,
    lockEntryCount,
    findings
  };
}

function runCli() {
  const args = process.argv.slice(2);
  const allowNoLockfile = args.includes('--allow-no-lockfile');
  const rootArg = args.find((a) => !a.startsWith('--'));
  const targetDir = rootArg ? path.resolve(rootArg) : path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');

  const result = auditPackageTree(targetDir, { requireLockfile: !allowNoLockfile });

  if (!result.passed) {
    console.error(
      `LICENSE_AUDIT_FAILED: scanned=${result.scannedCount}, forbiddenCopyleft=${result.findings.forbiddenCopyleft.length}, missingOrUnknown=${result.findings.missingOrUnknown.length}, lockfileMismatches=${result.findings.lockfileMismatches.length}`
    );
    for (const m of result.findings.lockfileMismatches) {
      console.error(`  [LOCKFILE_MISMATCH] ${m.message}`);
    }
    for (const f of result.findings.forbiddenCopyleft) {
      console.error(`  [FORBIDDEN_COPYLEFT] ${f.name}@${f.version} (${f.relPath}) -> ${f.reason}`);
    }
    for (const u of result.findings.missingOrUnknown) {
      console.error(`  [MANUAL_REVIEW_REQUIRED] ${u.name}@${u.version} (${u.relPath}) -> ${u.reason}`);
    }
    process.exit(1);
  }

  console.log(
    `LICENSE_AUDIT_PASS: scanned=${result.scannedCount} (permissive=${result.findings.permissive.length}, atlassianTerms=${result.findings.atlassianTerms.length}, copyleft=0, unknown=0, lockMismatches=0)`
  );
}

const isMain = process.argv[1] && path.resolve(process.argv[1]) === path.resolve(fileURLToPath(import.meta.url));
if (isMain) {
  runCli();
}
