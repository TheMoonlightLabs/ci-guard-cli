# ci-guard

Zero-dependency Node.js 22 CLI to audit `.github/workflows/*.yml` for **coding-agent CI bill blowups** and **bot secret leaks**, with **SARIF v2.1.0** output for GitHub Code Scanning.

## Usage

```bash
npx ci-guard .github/workflows
npx ci-guard .github/workflows --format sarif > ci-guard.sarif
```

## Rules

| Rule | Severity | Description |
| --- | --- | --- |
| `CIG001` | error | Secret interpolated in `run:` output or `GITHUB_ENV`/`GITHUB_OUTPUT` |
| `CIG002` | error | `pull_request_target` combined with `actions/checkout` |
| `CIG003` | warn | Missing `concurrency.cancel-in-progress: true` |
| `CIG004` | warn | Missing `timeout-minutes` on job |
| `CIG005` | warn | Missing `paths` / `paths-ignore` filter on `push`/`pull_request` |
