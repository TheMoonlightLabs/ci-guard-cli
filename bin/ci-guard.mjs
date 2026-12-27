#!/usr/bin/env node
import fs from 'node:fs';
import path from 'node:path';
import { auditWorkflowFile } from '../src/audit.mjs';
import { toSarif } from '../src/sarif.mjs';

function printHelp() {
  console.log(`ci-guard v0.1.0 — GitHub Actions CI Cost & Secret-Leak Auditor

Usage:
  ci-guard [path] [--format text|json|sarif] [--fail-on error|warn|none]

Defaults:
  path       .github/workflows
  --format   text
  --fail-on  error`);
}

function collectYamlFiles(targetPath) {
  if (!fs.existsSync(targetPath)) return [];
  const stat = fs.statSync(targetPath);
  if (stat.isFile()) return [targetPath];
  if (stat.isDirectory()) {
    return fs
      .readdirSync(targetPath)
      .filter((f) => f.endsWith('.yml') || f.endsWith('.yaml'))
      .map((f) => path.join(targetPath, f));
  }
  return [];
}

const args = process.argv.slice(2);
if (args.includes('--help') || args.includes('-h')) {
  printHelp();
  process.exit(0);
}

let target = '.github/workflows';
let format = 'text';
let failOn = 'error';

for (let i = 0; i < args.length; i++) {
  const a = args[i];
  if (a === '--format' && args[i + 1]) {
    format = args[++i];
  } else if (a === '--fail-on' && args[i + 1]) {
    failOn = args[++i];
  } else if (!a.startsWith('-')) {
    target = a;
  }
}

const files = collectYamlFiles(target);
if (files.length === 0) {
  console.error(`No workflow YAML files found at: ${target}`);
  process.exit(2);
}

const results = files.map((f) => auditWorkflowFile(f, fs.readFileSync(f, 'utf8')));
const totalErrors = results.reduce((s, r) => s + r.summary.errors, 0);
const totalWarnings = results.reduce((s, r) => s + r.summary.warnings, 0);

if (format === 'json') {
  console.log(JSON.stringify({ ok: totalErrors === 0, totalErrors, totalWarnings, results }, null, 2));
} else if (format === 'sarif') {
  console.log(JSON.stringify(toSarif(results), null, 2));
} else {
  for (const r of results) {
    console.log(`\n${r.file} (${r.summary.errors} errors, ${r.summary.warnings} warnings)`);
    for (const f of r.findings) {
      console.log(`  [${f.severity.toUpperCase()}] ${f.ruleId} (line ${f.line}): ${f.message}`);
    }
  }
}

if (failOn === 'error' && totalErrors > 0) process.exit(1);
if (failOn === 'warn' && (totalErrors > 0 || totalWarnings > 0)) process.exit(1);
