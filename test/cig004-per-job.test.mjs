import test from 'node:test';
import assert from 'node:assert/strict';
import { auditWorkflowFile } from '../src/audit.mjs';

test('CIG004 flags job missing timeout-minutes even when another job or step sets it', () => {
  const yml = `
on: [push]
concurrency:
  group: ci-\${{ github.ref }}
  cancel-in-progress: true
jobs:
  lint:
    timeout-minutes: 10
    runs-on: ubuntu-latest
    steps:
      - run: echo ok
  test:
    runs-on: ubuntu-latest
    steps:
      - run: npm test
        timeout-minutes: 5
`;
  const res = auditWorkflowFile('.github/workflows/ci.yml', yml);
  const cig004 = res.findings.filter((f) => f.ruleId === 'CIG004');
  assert.equal(cig004.length, 1);
  assert.match(cig004[0].message, /Job "test"/);
});
