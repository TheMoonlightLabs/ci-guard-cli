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
  CIG006: {
    id: 'CIG006',
    name: 'BroadWriteAllPermissions',
    severity: 'error',
    shortDescription: 'permissions: write-all grants broad write access across all scopes; use least-privilege permissions.',
  },
  CIG007: {
    id: 'CIG007',
    name: 'UnpinnedThirdPartyAction',
    severity: 'warn',
    shortDescription: 'Third-party GitHub Action referenced by branch/tag (not commit SHA); supply chain tamper risk.',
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

  // CIG004: Missing timeout-minutes
  if (!hasTimeoutMinutes) {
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

  // CIG006: Broad permissions: write-all
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    if (/^\s*permissions\s*:\s*write-all\b/i.test(line)) {
      findings.push({
        ruleId: 'CIG006',
        severity: 'error',
        line: i + 1,
        message: 'permissions: write-all detected; grants excessive permissions across repository scopes. Specify explicit minimal permissions.',
      });
    }
  }

  // CIG007: Unpinned third-party actions
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    const match = line.match(/^\s*-\s*uses\s*:\s*([A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+)@([^\s#]+)/);
    if (match) {
      const actionName = match[1];
      const ref = match[2];
      // Exclude first-party 'actions/' and docker:// actions
      if (!actionName.startsWith('actions/') && !actionName.startsWith('docker://')) {
        // If not a 40-char full git sha
        if (!/^[0-9a-f]{40}$/i.test(ref)) {
          findings.push({
            ruleId: 'CIG007',
            severity: 'warn',
            line: i + 1,
            message: `Third-party action '${actionName}@${ref}' is not pinned to a full commit SHA; pin to SHA for supply chain integrity.`,
          });
        }
      }
    }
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
