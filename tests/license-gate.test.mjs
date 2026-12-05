import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {
  auditPackageTree,
  classifyLicenseFileText,
  evaluateSpdxExpression
} from '../scripts/check-licenses.mjs';

function makeTempFixture(setupFn) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'aegisseal-lic12-'));
  try {
    setupFn(dir);
    return dir;
  } catch (err) {
    fs.rmSync(dir, { recursive: true, force: true });
    throw err;
  }
}

function writeJson(filePath, obj) {
  fs.mkdirSync(path.dirname(filePath), { recursive: true });
  fs.writeFileSync(filePath, JSON.stringify(obj, null, 2), 'utf8');
}

describe('AegisSeal M1.2 Strict SPDX 2.3.1 Grammar, Exceptions & Multi-File Legal Gate', () => {
  it('validates complete SPDX grammar BEFORE OR branch election and rejects unregistered WITH exceptions', () => {
    assert.equal(evaluateSpdxExpression('MIT').status, 'PERMISSIVE');
    assert.equal(evaluateSpdxExpression('(MIT AND Apache-2.0)').status, 'PERMISSIVE');
    assert.equal(evaluateSpdxExpression('(MIT OR GPL-2.0-only)').status, 'PERMISSIVE');
    assert.equal(evaluateSpdxExpression('(MIT AND GPL-2.0-only)').status, 'FORBIDDEN_COPYLEFT');
    assert.equal(evaluateSpdxExpression('MPL-2.0').status, 'FORBIDDEN_COPYLEFT');
    assert.equal(evaluateSpdxExpression('EPL-2.0').status, 'FORBIDDEN_COPYLEFT');
    assert.equal(evaluateSpdxExpression('Apache-2.0 WITH LLVM-exception').status, 'PERMISSIVE');
    assert.equal(evaluateSpdxExpression('GPL-2.0-only WITH Classpath-exception-2.0').status, 'FORBIDDEN_COPYLEFT');

    // Malformed / incomplete OR expressions MUST fail closed (never short-circuit!)
    assert.equal(evaluateSpdxExpression('MIT OR').status, 'UNKNOWN');
    assert.equal(evaluateSpdxExpression('(MIT OR Apache-2.0').status, 'UNKNOWN');
    assert.equal(evaluateSpdxExpression('MIT OR ()').status, 'UNKNOWN');
    assert.equal(evaluateSpdxExpression('MIT or Apache-2.0').status, 'UNKNOWN');

    // Unregistered WITH exceptions MUST fail closed!
    assert.equal(evaluateSpdxExpression('MIT WITH Custom-Restriction-1.0').status, 'UNKNOWN');
    assert.equal(evaluateSpdxExpression('Apache-2.0 WITH NonCommercial-Only').status, 'UNKNOWN');

    // OFL requires manual review
    assert.equal(evaluateSpdxExpression('OFL-1.1').status, 'UNKNOWN');
  });

  it('handles dual-licensed MIT/GPL text, SPDX-License-Identifier headers, OFL, and casual Atlassian mentions accurately', () => {
    // Dual-licensed choice (false-block fix #1) -> PERMISSIVE
    const dualText =
      'This library is dual-licensed under either the MIT License or the GNU General Public License v2.\nPermission is hereby granted, free of charge...';
    assert.equal(classifyLicenseFileText(dualText).status, 'PERMISSIVE');

    // Explicit SPDX-License-Identifier: ISC header (false-block fix #2) -> PERMISSIVE
    assert.equal(classifyLicenseFileText('SPDX-License-Identifier: ISC\nCopyright (c) 2026').status, 'PERMISSIVE');

    // PSF-2.0 with long license history prefix (> 2,871 chars before PSF-2.0 header, matching argparse@2.0.1!)
    const longPsfHistory = `${'Python license history table (GPL compatibility note)\n'.repeat(65)}PYTHON SOFTWARE FOUNDATION LICENSE VERSION 2\n1. This LICENSE AGREEMENT is between the Python Software Foundation...`;
    assert.ok(longPsfHistory.length > 3000);
    assert.equal(classifyLicenseFileText(longPsfHistory).status, 'PERMISSIVE');

    // BSD-3-Clause variant phrasing "Redistribution and use of this software in source and binary forms"
    const bsdVariant =
      'New BSD License\nRedistribution and use of this software in source and binary forms, with or without modification, are permitted provided that the following conditions are met...';
    assert.equal(classifyLicenseFileText(bsdVariant).status, 'PERMISSIVE');

    // Real Atlassian Forge SDK LICENSE.txt phrasing -> ATLASSIAN_TERMS
    const forgeSdkLicense =
      'Copyright (c) 2026 Atlassian\nPermission is hereby granted to use this software in accordance with the terms and conditions outlined in the Atlassian Developer Terms, which can be found at the following URL:\nhttps://developer.atlassian.com/platform/marketplace/atlassian-developer-terms/';
    assert.equal(classifyLicenseFileText(forgeSdkLicense).status, 'ATLASSIAN_TERMS');

    // Fixture #7: concise referenced terms via SEE LICENSE IN LICENSE.txt -> ATLASSIAN_TERMS (only when referenced)
    const conciseRefTerms = 'Use is governed by the Atlassian Developer Terms.';
    assert.equal(
      classifyLicenseFileText(conciseRefTerms, { referencedBySeeLicense: true }).status,
      'ATLASSIAN_TERMS'
    );

    // Fixture #17: internal license stating Atlassian Developer Terms applies only to another product -> UNKNOWN!
    const otherProductTerms =
      'This package is released under our Internal License. Atlassian Developer Terms applies only to another product (https://developer.atlassian.com/platform/marketplace/atlassian-developer-terms/).';
    assert.equal(
      classifyLicenseFileText(otherProductTerms, { referencedBySeeLicense: true }).status,
      'UNKNOWN'
    );

    // Actual GPL without dual-license choice -> FORBIDDEN_COPYLEFT
    assert.equal(
      classifyLicenseFileText('GNU GENERAL PUBLIC LICENSE\nVersion 3, 29 June 2007\n').status,
      'FORBIDDEN_COPYLEFT'
    );

    // OFL font license -> UNKNOWN (manual review)
    assert.equal(
      classifyLicenseFileText('SIL OPEN FONT LICENSE Version 1.1 - 26 February 2007').status,
      'UNKNOWN'
    );

    // Governing Atlassian Developer Terms -> ATLASSIAN_TERMS
    assert.equal(
      classifyLicenseFileText(
        'Use of this SDK is governed by the Atlassian Developer Terms (https://developer.atlassian.com/platform/marketplace/atlassian-developer-terms/).',
        { referencedBySeeLicense: true }
      ).status,
      'ATLASSIAN_TERMS'
    );

    // Casual mention of Atlassian Developer Terms inside an unrelated custom license -> UNKNOWN (NOT auto-approved!)
    assert.equal(
      classifyLicenseFileText(
        'Custom Acme Proprietary License v4. Note: unlike Atlassian Developer Terms, redistribution requires separate written approval from Acme Corp.'
      ).status,
      'UNKNOWN'
    );
  });

  it('rejects additional unresolved sibling legal files (LICENSE-component / OFL) and missing licenses', () => {
    // 1. Sibling LICENSE-component with custom/OFL terms MUST fail closed even when main LICENSE is MIT!
    const siblingDir = makeTempFixture((dir) => {
      writeJson(path.join(dir, 'package.json'), { name: 'demo-app', version: '1.0.0', license: 'MIT' });
      writeJson(path.join(dir, 'package-lock.json'), {
        name: 'demo-app',
        lockfileVersion: 3,
        packages: {
          '': { name: 'demo-app', version: '1.0.0', license: 'MIT' },
          'node_modules/multi-legal-pkg': { version: '1.0.0' },
          'node_modules/ofl-pkg': { version: '1.0.0' }
        }
      });
      writeJson(path.join(dir, 'node_modules/multi-legal-pkg/package.json'), {
        name: 'multi-legal-pkg',
        version: '1.0.0',
        license: 'MIT'
      });
      fs.writeFileSync(
        path.join(dir, 'node_modules/multi-legal-pkg/LICENSE'),
        'The MIT License\nPermission is hereby granted, free of charge...',
        'utf8'
      );
      fs.writeFileSync(
        path.join(dir, 'node_modules/multi-legal-pkg/LICENSE-component'),
        'Custom Component Non-Commercial Terms v1.0 — commercial redistribution prohibited.',
        'utf8'
      );
      writeJson(path.join(dir, 'node_modules/ofl-pkg/package.json'), {
        name: 'ofl-pkg',
        version: '1.0.0',
        license: 'MIT'
      });
      fs.writeFileSync(
        path.join(dir, 'node_modules/ofl-pkg/OFL.txt'),
        'SIL OPEN FONT LICENSE Version 1.1',
        'utf8'
      );
    });
    try {
      const res = auditPackageTree(siblingDir, { requireLockfile: true });
      assert.equal(res.passed, false);
      assert.equal(res.findings.missingOrUnknown.length, 2);
    } finally {
      fs.rmSync(siblingDir, { recursive: true, force: true });
    }

    // 2. Clean reconciled tree with MIT, SPDX ISC file, dual-licensed MIT/GPL file, and Atlassian Terms passes
    const cleanDir = makeTempFixture((dir) => {
      writeJson(path.join(dir, 'package.json'), { name: 'demo-app', version: '1.0.0', license: 'MIT' });
      writeJson(path.join(dir, 'package-lock.json'), {
        name: 'demo-app',
        lockfileVersion: 3,
        packages: {
          '': { name: 'demo-app', version: '1.0.0', license: 'MIT' },
          'node_modules/spdx-isc-pkg': { version: '1.0.0' },
          'node_modules/dual-pkg': { version: '1.0.0' },
          'node_modules/@forge/sample': { version: '1.0.0' }
        }
      });
      writeJson(path.join(dir, 'node_modules/spdx-isc-pkg/package.json'), {
        name: 'spdx-isc-pkg',
        version: '1.0.0'
      });
      fs.writeFileSync(
        path.join(dir, 'node_modules/spdx-isc-pkg/LICENSE'),
        'SPDX-License-Identifier: ISC\n',
        'utf8'
      );
      writeJson(path.join(dir, 'node_modules/dual-pkg/package.json'), {
        name: 'dual-pkg',
        version: '1.0.0'
      });
      fs.writeFileSync(
        path.join(dir, 'node_modules/dual-pkg/LICENSE.md'),
        'Dual licensed under the MIT or GPL licenses.\nPermission is hereby granted, free of charge...',
        'utf8'
      );
      writeJson(path.join(dir, 'node_modules/@forge/sample/package.json'), {
        name: '@forge/sample',
        version: '1.0.0',
        license: 'SEE LICENSE IN LICENSE.txt'
      });
      fs.writeFileSync(
        path.join(dir, 'node_modules/@forge/sample/LICENSE.txt'),
        'Use of this package is governed by the Atlassian Developer Terms (https://developer.atlassian.com/platform/marketplace/atlassian-developer-terms/).\n',
        'utf8'
      );
    });
    try {
      const res = auditPackageTree(cleanDir, { requireLockfile: true });
      assert.equal(res.passed, true);
      assert.equal(res.findings.permissive.length, 3);
      assert.equal(res.findings.atlassianTerms.length, 1);
    } finally {
      fs.rmSync(cleanDir, { recursive: true, force: true });
    }
  });
});
