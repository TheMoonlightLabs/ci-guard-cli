import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { auditWorkflowFile } from '../src/audit.mjs';
import { toSarif } from '../src/sarif.mjs';

const execFileAsync = promisify(execFile);

describe('ci-guard workflow auditor & SARIF', () => {
  it('passes a well-configured workflow with zero findings', () => {
    const yml = `
on:
  pull_request:
    paths-ignore:
      - '**.md'
concurrency:
  group: ci-\${{ github.ref }}
  cancel-in-progress: true
jobs:
  test:
    runs-on: ubuntu-latest
    timeout-minutes: 15
    steps:
      - uses: actions/checkout@v4
      - run: npm test
`;
    const res = auditWorkflowFile('.github/workflows/ci.yml', yml);
    assert.equal(res.ok, true);
    assert.equal(res.findings.length, 0);
  });

  it('catches secret leaks in run/GITHUB_ENV (CIG001) and pull_request_target (CIG002)', () => {
    const yml = `
on:
  pull_request_target:
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - run: echo "TOKEN=\${{ secrets.NPM_TOKEN }}" >> $GITHUB_ENV
`;
    const res = auditWorkflowFile('.github/workflows/bad.yml', yml);
    assert.equal(res.ok, false);
    const ids = new Set(res.findings.map((f) => f.ruleId));
    assert.ok(ids.has('CIG001'));
    assert.ok(ids.has('CIG002'));
    assert.ok(ids.has('CIG003'));
    assert.ok(ids.has('CIG004'));
  });

  it('catches broad write-all permissions (CIG006) and unpinned third-party actions (CIG007)', () => {
    const yml = `
on:
  pull_request:
    paths-ignore:
      - '**.md'
concurrency:
  group: ci
  cancel-in-progress: true
permissions: write-all
jobs:
  test:
    runs-on: ubuntu-latest
    timeout-minutes: 15
    steps:
      - uses: actions/checkout@v4
      - uses: thirdparty/unpinned-action@v2
`;
    const res = auditWorkflowFile('.github/workflows/test.yml', yml);
    assert.equal(res.ok, false);
    const ids = new Set(res.findings.map((f) => f.ruleId));
    assert.ok(ids.has('CIG006'), 'should catch CIG006');
    assert.ok(ids.has('CIG007'), 'should catch CIG007');
    assert.equal(res.summary.errors, 1);
    assert.equal(res.summary.warnings, 1);
  });

  it('emits valid OASIS SARIF v2.1.0', () => {
    const res = auditWorkflowFile('my dir/ci.yml', 'on:\n  push:\njobs:\n  test:\n    runs-on: ubuntu-latest\n');
    const sarif = toSarif([res]);
    assert.equal(sarif.version, '2.1.0');
    assert.equal(
      sarif.$schema,
      'https://docs.oasis-open.org/sarif/sarif/v2.1.0/errata01/os/schemas/sarif-schema-2.1.0.json'
    );
    assert.equal(sarif.runs[0].results[0].locations[0].physicalLocation.artifactLocation.uri, 'my%20dir/ci.yml');
  });

  it('CLI runs end-to-end with --format json', async () => {
    const tmp = path.join(os.tmpdir(), `ci-guard-test-${process.pid}.yml`);
    fs.writeFileSync(tmp, 'on:\n  push:\njobs:\n  t:\n    runs-on: ubuntu-latest\n', 'utf8');
    const cliPath = new URL('../bin/ci-guard.mjs', import.meta.url).pathname;
    const { stdout } = await execFileAsync(process.execPath, [
      cliPath,
      tmp,
      '--format',
      'json',
      '--fail-on',
      'none',
    ]);
    const parsed = JSON.parse(stdout);
    assert.equal(parsed.ok, true);
    assert.ok(parsed.totalWarnings >= 2);
  });
});
