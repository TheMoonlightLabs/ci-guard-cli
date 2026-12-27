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

const RE_CONCURRENCY = /^\s*concurrency\s*:/;
const RE_CANCEL_IN_PROGRESS = /cancel-in-progress\s*:\s*true/;
const RE_PULL_REQUEST_TARGET = /^\s*pull_request_target\s*:/;
const RE_CHECKOUT = /uses\s*:\s*actions\/checkout@/;
const RE_TIMEOUT_MINUTES = /^\s*timeout-minutes\s*:/;
const RE_PUSH_OR_PR = /^\s*(push|pull_request)\s*:/;
const RE_PATHS_FILTER = /^\s*(paths|paths-ignore)\s*:/;
const RE_SECRET_INTERP = /\$\{\{\s*secrets\.[A-Za-z0-9_]+\s*\}\}/;
const RE_SECRET_SINK = /\b(echo|printf|cat|tee)\b|GITHUB_ENV|GITHUB_OUTPUT/i;
const RE_PERMISSIONS_WRITE_ALL = /^\s*permissions\s*:\s*write-all\b/i;
const RE_USES_ACTION = /^\s*-\s*uses\s*:\s*([A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+)@([^\s#]+)/;
const RE_FULL_SHA = /^[0-9a-f]{40}$/i;

export function auditWorkflowFile(filePath, content) {
  const cig001 = [];
  const cig006 = [];
  const cig007 = [];
  const lines = String(content).split(/\r?\n/);

  let hasConcurrency = false;
  let hasCancelInProgress = false;
  let hasPullRequestTarget = false;
  let hasCheckout = false;
  let hasTimeoutMinutes = false;
  let hasPushOrPr = false;
  let hasPathsFilter = false;

  // Single-pass line scanner with cheap substring guards + precompiled regexes
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    if (!hasConcurrency && line.includes('concurrency') && RE_CONCURRENCY.test(line)) {
      hasConcurrency = true;
    }
    if (!hasCancelInProgress && line.includes('cancel-in-progress') && RE_CANCEL_IN_PROGRESS.test(line)) {
      hasCancelInProgress = true;
    }
    if (!hasPullRequestTarget && line.includes('pull_request_target') && RE_PULL_REQUEST_TARGET.test(line)) {
      hasPullRequestTarget = true;
    }
    if (!hasCheckout && line.includes('actions/checkout@') && RE_CHECKOUT.test(line)) {
      hasCheckout = true;
    }
    if (!hasTimeoutMinutes && line.includes('timeout-minutes') && RE_TIMEOUT_MINUTES.test(line)) {
      hasTimeoutMinutes = true;
    }
    if (!hasPushOrPr && (line.includes('push') || line.includes('pull_request')) && RE_PUSH_OR_PR.test(line)) {
      hasPushOrPr = true;
    }
    if (!hasPathsFilter && line.includes('paths') && RE_PATHS_FILTER.test(line)) {
      hasPathsFilter = true;
    }

    // CIG001: Secret leak risk in run/echo/GITHUB_ENV
    if (line.includes('secrets.') && RE_SECRET_INTERP.test(line) && RE_SECRET_SINK.test(line)) {
      cig001.push({
        ruleId: 'CIG001',
        severity: 'error',
        line: i + 1,
        message: 'Secret interpolated in shell output or GITHUB_ENV/GITHUB_OUTPUT; risk of leaking secret into public CI logs.',
      });
    }

    // CIG006: Broad permissions: write-all
    if (line.includes('write-all') && RE_PERMISSIONS_WRITE_ALL.test(line)) {
      cig006.push({
        ruleId: 'CIG006',
        severity: 'error',
        line: i + 1,
        message: 'permissions: write-all detected; grants excessive permissions across repository scopes. Specify explicit minimal permissions.',
      });
    }

    // CIG007: Unpinned third-party actions
    if (line.includes('uses') && line.includes('@')) {
      const match = RE_USES_ACTION.exec(line);
      if (match) {
        const actionName = match[1];
        const ref = match[2];
        if (!actionName.startsWith('actions/') && !actionName.startsWith('docker://')) {
          if (!RE_FULL_SHA.test(ref)) {
            cig007.push({
              ruleId: 'CIG007',
              severity: 'warn',
              line: i + 1,
              message: `Third-party action '${actionName}@${ref}' is not pinned to a full commit SHA; pin to SHA for supply chain integrity.`,
            });
          }
        }
      }
    }
  }

  const findings = [...cig001];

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

  for (let i = 0; i < cig006.length; i++) findings.push(cig006[i]);
  for (let i = 0; i < cig007.length; i++) findings.push(cig007[i]);

  let errors = 0;
  let warnings = 0;
  for (let i = 0; i < findings.length; i++) {
    if (findings[i].severity === 'error') errors++;
    else if (findings[i].severity === 'warn') warnings++;
  }

  return {
    file: filePath,
    ok: errors === 0,
    summary: { errors, warnings },
    findings,
  };
}
