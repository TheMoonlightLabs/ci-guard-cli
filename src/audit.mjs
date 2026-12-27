export const RULES = {
  CIG001: {
    id: 'CIG001',
    name: 'SecretLeakInRun',
    severity: 'error',
    shortDescription: 'Secret interpolated in run step or written to GITHUB_ENV/GITHUB_OUTPUT.',
  },
  CIG002: {
    id: 'CIG002',
    name: 'PullRequestTargetCheckout',
    severity: 'error',
    shortDescription: 'pull_request_target combined with actions/checkout risks untrusted code execution with secrets.',
  },
  CIG003: {
    id: 'CIG003',
    name: 'MissingConcurrencyCancel',
    severity: 'warn',
    shortDescription: 'Missing concurrency.cancel-in-progress: true allows coding-agent PR spam to burn CI minutes.',
  },
  CIG004: {
    id: 'CIG004',
    name: 'MissingJobTimeout',
    severity: 'warn',
    shortDescription: 'Missing timeout-minutes on job (default 360m hang burns runner budget).',
  },
  CIG005: {
    id: 'CIG005',
    name: 'MissingPathsIgnore',
    severity: 'warn',
    shortDescription: 'Missing paths-ignore for docs/markdown on push/pull_request triggers.',
  },
};

export function auditWorkflowFile(filePath, content) {
  const findings = [];
  const lines = String(content).split(/\r?\n/);

  const hasConcurrency = /^\s*concurrency\s*:/m.test(content);
  const hasCancelInProgress = /cancel-in-progress\s*:\s*true/m.test(content);
  const hasPullRequestTarget = /^\s*pull_request_target\s*:/m.test(content);
  const hasCheckout = /uses\s*:\s*actions\/checkout@/m.test(content);
  const hasTimeoutMinutes = /^\s*timeout-minutes\s*:/m.test(content);
  const hasPushOrPr = /^\s*(push|pull_request)\s*:/m.test(content);
  const hasPathsFilter = /^\s*(paths|paths-ignore)\s*:/m.test(content);

  // CIG001: Secret leak risk in run/echo/GITHUB_ENV
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    if (/\$\{\{\s*secrets\.[A-Za-z0-9_]+\s*\}\}/.test(line)) {
      if (/\b(echo|printf|cat|tee)\b|GITHUB_ENV|GITHUB_OUTPUT/i.test(line)) {
        findings.push({
          ruleId: 'CIG001',
          severity: 'error',
          line: i + 1,
          message: 'Secret interpolated in shell output or GITHUB_ENV/GITHUB_OUTPUT; risk of leaking secret into public CI logs.',
        });
      }
    }
  }

  // CIG002: pull_request_target + actions/checkout
  if (hasPullRequestTarget && hasCheckout) {
    findings.push({
      ruleId: 'CIG002',
      severity: 'error',
      line: 1,
      message: 'pull_request_target combined with actions/checkout; untrusted PR code can access repository secrets.',
    });
  }

  // CIG003: Missing concurrency.cancel-in-progress: true
  if (!hasConcurrency || !hasCancelInProgress) {
    findings.push({
      ruleId: 'CIG003',
      severity: 'warn',
      line: 1,
      message: 'Missing concurrency with cancel-in-progress: true; rapid coding-agent PRs will queue and burn CI minutes.',
    });
  }

  // CIG004: Missing timeout-minutes per job under jobs:
  const jobsIdx = lines.findIndex((l) => /^jobs\s*:\s*(#.*)?$/.test(l));
  if (jobsIdx !== -1) {
    let jobIndent = null;
    const jobs = [];
    for (let i = jobsIdx + 1; i < lines.length; i++) {
      const l = lines[i];
      if (!l.trim() || /^\s*#/.test(l)) continue;
      const indent = l.match(/^(\s*)/)[1].length;
      if (indent === 0) break;
      if (jobIndent === null) jobIndent = indent;
      if (indent === jobIndent && /^\s*[A-Za-z0-9_-]+\s*:/.test(l)) {
        const name = l.trim().split(':')[0];
        jobs.push({ name, line: i + 1, hasTimeout: false });
      } else if (jobs.length > 0 && indent > jobIndent && indent <= jobIndent + 4) {
        if (/^\s*timeout-minutes\s*:/.test(l)) {
          jobs[jobs.length - 1].hasTimeout = true;
        }
      }
    }
    for (const job of jobs) {
      if (!job.hasTimeout) {
        findings.push({
          ruleId: 'CIG004',
          severity: 'warn',
          line: job.line,
          message: `Job "${job.name}" is missing timeout-minutes; a hung step defaults to 360 minutes.`,
        });
      }
    }
  } else if (!hasTimeoutMinutes) {
    findings.push({
      ruleId: 'CIG004',
      severity: 'warn',
      line: 1,
      message: 'Missing timeout-minutes on job; a hung step defaults to 360 minutes.',
    });
  }

  // CIG005: Missing paths-ignore
  if (hasPushOrPr && !hasPathsFilter) {
    findings.push({
      ruleId: 'CIG005',
      severity: 'warn',
      line: 1,
      message: 'Missing paths or paths-ignore filter; docs/markdown edits trigger full CI runs.',
    });
  }

  const errors = findings.filter((f) => f.severity === 'error').length;
  const warnings = findings.filter((f) => f.severity === 'warn').length;

  return {
    file: filePath,
    ok: errors === 0,
    summary: { errors, warnings },
    findings,
  };
}
